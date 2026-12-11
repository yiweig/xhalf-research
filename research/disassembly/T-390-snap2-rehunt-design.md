# T-390 — the SNAP2 re-hunt: a bounded design for the review view's registered drawer

> **Edit pass 2026-12-11** after the plan-critic's review
> `research/critiques/2026-12-11-t390-rehunt-design-critique.md` @ `40f0bbc`
> (PROCEED WITH CHANGES) and the lead's answers on XHF-626: **F1–F9 applied**
> (F1 census rewrite + positive controls; F2 re-order; F3 conditional value
> filter; F4 H2 first; F5 premise re-grades; F6/F7 outcomes; F8 controls and
> stops; F9 hygiene). **No re-analysis; no hunt executed; the document remains a
> plan.** The byte facts are the prior record's; the design's own look-ups are
> still only §10's.

**Task:** XHF-626 (`T-390`), the owner-routed **design** for the SNAP2 re-hunt. **Date:** 2026-12-11.
**Owner:** disassembly-analyst. **Mode:** offline, read-only. **This is a plan, not a hunt:** no
new full analysis, no camera/USB, no build, no Linear write. Every premise is cited; the
orienting look-ups this design performed are listed in §10 and are deliberately small.

**Routing.** The owner: *"bring me the SNAP2 re-hunt design (through the critic)."* The design
goes to the plan-critic first; the owner approves it; the hunt is its own task. The trigger is
the T-387/T-389 result: the approved P6 decompression scan found **no producer-class stored
`0xF0000015`** in the whole decompressed Linux part (39,498,941 unique bytes; 30 hits, all
byte-span artifacts), which **strengthens the L2-dead hypothesis** and makes the SNAP2 side the
next candidate for the lever review's draw (T-387 §4.1; T-389 §0).

**What this design is for.** If the physical film lever produces `MSG_KEY_SNAP2` rather than
`MSG_KEY_L2`, the validated L2-site fix (T-379) is at the wrong arm. The re-hunt must find the
**review view's own drawer** — the code that paints the sub-LCD film-sim icon on the SNAP2 /
`UIMode_ViewSnapOneHold` path — name its value source, and decide whether a fix there is
review-only. This document defines the sub-hunts, their methods, their first steps, their
pre-declared outcomes, and their stop conditions.

**Order of spend (F4).** The recommended first spend is the **H2 computed-constant scan of P6**
(§2), because its positive reverses the L2-dead strengthening and moots the SNAP2 hunt, while
its negative justifies the hunt. The SNAP2 hunt (§3–§6) is the second spend, with **sub-hunt 1
as its centrepiece** (F2/F3). The owner's approval question is in §2.5 and §11.

---

## 1. State of the record (the premises this design rests on)

| # | Premise | Source | Grade |
|---|---|---|---|
| P1 | The L2 arm is `FUN_4041AB6C`'s `0x4041C8CC` arm, entered only by the wire word `0xF0000015` (`sub r3,#6` from `0xF000001B`), and its sub-LCD draw is a **direct** `BL 0x405621D4` at `0x4041CD7C` with a zeroed local context (`[buf+0x1A0]` = 0, gate `== 0x29` fails, table index 0 = `PRO.PNG`). | T-376 §2; T-383 §5; T-385 §5 | **CONFIRMED (bytes)**; "this is the lever's draw" **UNKNOWN** |
| P2 | The SNAP2 arm is `FUN_4041F930`'s `0x40420460` arm (`cmp r0,#0xF0000001`), which logs `">>>> SNAP2 S"` / `"UIMode_ViewSnapOneHold"` and calls `0x4040A6E0` (`ViewMain_Snpa1_AFC_Monitor_ThreadInit`), `0x4023226C`, `0x4043C4D4`, `0x4049F690`, `0x4044520C` (`DrawPreviewInfo`), `0x402997F8`, `0x40299674`. The **ten-callee list is an orienting look-up (§10), not a validated premise**; the arm extent `[0x40420460,0x40420600)` is assumed, not branch-derived. | T-376 §6.1; T-385 §6; **§10 look-up** | **CONFIRMED** for the arm entry/dispatch; **orienting look-up, pending the hunt script** for the callee list and extent |
| P3 | SNAP2's producers are UI mode/state transitions, not key codes: `0x4029B028` (`FUN_40203BD8()` ∈ {2,0x1C,0x1D} and `[state+2] ≠ 0`; gated by the `[+0xF]` counter that caps at 8 — T-385 §6), `0x4041E47C` (`Q[0x48]` re-post), `0x4040EE74` (`[*(0x40D6541C)+0xE8]` compared with 3 — **both `==3` and `!=3` eventually post**; `==3` takes the direct post, `!=3` the receive-gated post path, T-386 §5). | T-385 §6; T-386 §5 | **CONFIRMED (sampled, corrected)** |
| P4 | `SnapOneHold_Create` (`0x404A04F8`) has four direct callers: `0x404183B8` (`FUN_404db31c`), `0x4041899C` (`FUN_40418888`), `0x40421D14` (`FUN_40421250`), `0x404BBF78` (`FUN_404bb734`). The constructor stores no code pointer. | T-376 §3.B; T-344 | **CONFIRMED** |
| P5 | The `[node+0x20]` registration mechanism exists and is concrete for the **menu** paths: `FUN_4020E240` writes `str r2,[r4,#0x5DC]` @`0x4020E7D8` (`0x4022AAFC`, `FilmFilterSubLcdDrawer`) with the dispatcher store at `+0x5D8`; `FUN_40211F40` writes `str r3,[r4,#0xC60]` @`0x40211FAC` (`0x40208CB0`) with `+0xC5C`. **The store addresses and values are CONFIRMED; the node-layout mapping (`+0x5BC` = node+0, `+0x5DC` = node+0x20) is PROVISIONAL** (T-376 §6.2.2). The film-menu node is pushed into `0x413B5B94` on menu entry (`FUN_4021218C` → `FUN_40451438`); the IQ node's push is not asserted here. | T-376 §6.2 (C376-11) | **CONFIRMED (bytes)** / **PROVISIONAL (layout)**; review reachability **UNKNOWN** |
| P6 | The view framework dispatches `[node+0x20]` at `FUN_404E3BAC` (`ldr r3,[r2,#0x20]; blx r3`); other installers are `0x405BE2DC` (five callbacks `0x4059F110`, `0x405A5454`, `0x405A5878`, `0x405A7E98`, `0x4059F178`) and `0x405BE2C4`. | T-376 §3.C, §6.2 | **CONFIRMED** |
| P7 | The focus-ring/power input class uses a **generic key/repeat engine** (base `0x40E7ABE0` in the FocusRing instance) that posts configured press/repeat/release ids from `+0x240`/`+0x238`/`+0x23C`; the FocusRing's pair is `0xF000001A`/`0xF000001B`; no sibling configures `0xF0000015` **in the literal-base class** (scan-pattern blind spots: computed bases without the literal; MOVW/MOVT base loads; stored ids from computed values — T-386 §2). | T-385 §3; T-386 §2 | **CONFIRMED**; the sibling negative is **scoped** |
| P8 | The whole stock container contains `0xF0000015` exactly once (the APP comparator, container `0x095BF8E4`); the decompressed P6 contains no **producer-class** stored `0xF0000015` (30 byte-span artifacts); computed forms are the open blind spot. | T-385 §5; T-387; T-389 | **CONFIRMED (scoped negative)** |
| P9 | The owner's 2026-12-07 observation: current config **Classic Negative**, shoot, lever → the sub-LCD showed **PROVIA**; normal playback correct. The B/C/D live-config exclusion is conditional on (i) this observation **and** (ii) `psViewEffect` stability (not reset/overwritten) on the review path. | XHF-572; F118 2026-12-07; F120 retrospective **F2**; T-378 §5 | **CONFIRMED (owner-reported, one photo)**; stability **PROVISIONAL** |
| P10 | The fixed index covers 50.35 % of slice bytes over all body ranges; 7 of 8 formerly-unindexed `0x413B5B94` sites remain outside every record. | T-376 §1.4 | **CONFIRMED (tool)** |
| P11 | **The Silego route is closed:** no Silego key value maps to `MSG_KEY_L2` or `MSG_KEY_SNAP2`; the T-380 persisted-key target `[*(0x40D65428)+0x6C]` is `FUN_401F1210`'s 0/1 validity flag, not a key. The key-engine class (P7) is the only key route left. | T-383 §1; T-384 (60/60) | **CONFIRMED (validated negative)** |
| P12 | The candidate set (T-376 §6.3 A–H) is **PROVISIONAL as a set** (C376-14), and it omits `FUN_4066C888`'s FSIM call `@0x4066D990` (`r1 = [r4,#0xC]` when `[r4,#8]==0`; FT1/third arms follow in the same block; T-378-full §4 completeness note). | T-376 §6.3; T-378-full §4 | **PROVISIONAL (set)**; the omission **CONFIRMED** |

**The decisive unknown remains P1-vs-P2:** which message the physical film lever produces. **The
record is not symmetric:** T-342 §2.3 textually leans SNAP2/`UIMode_ViewSnapOneHold` (the only
textual lever-review match), while T-376/T-378 find a direct film-sim draw only on the L2 arm
(F120 retrospective F5). The SNAP2 hunt must not read the two directions as equally weighted.
This design does not re-open the identity; it prepares the SNAP2 half under the H2-first rule
(§2).

---

## 2. The recommended first spend — H2 computed-constant scan of P6 (sub-hunt 5)

### 2.1 Question

Can **any held byte** in P6 produce the L2 wire word `0xF0000015`? T-387/T-389 closed the
*stored-word* half; this closes the *pattern classes* of the computed half — **the
`movw`/`movt`-class scan, which T-389 §6 names the single most important residual.**

### 2.2 Prior basis

- T-387 §5 H2 and §6 blind spot 1: the word scan is invisible to `movw`/`movt`, arithmetic
  derivation, and a table indexed by a base.
- T-385 §5: the APP's own L2 dispatch derives `0xF0000015` as `0xF000001B − 6`, so a producer may
  do the same.
- T-385 §4.2 / T-386 check 6: the Linux rootfs is a connectivity companion; the 31-name AMP IPC
  registry has **no UI/key service**, and no APP relay of a received Linux word to the service-1
  UI queue was found.

### 2.3 Method (the pattern classes it covers — and the ones it does not)

1. **Decompress P6 in memory** exactly as T-387 (the same parser/coverage; no extraction, nothing
   persisted).
2. **ARM/Thumb `.text` decode.** For every decompressed rootfs ELF `.text` section, `.a` member,
   `.ko` file, and the kernel `Image`, decode ARM and Thumb-2 instructions and search for:
   - `movw Rd,#0x0015` within a window of `movt Rd,#0xF000` (both orders, any register);
   - `sub Rd,Rs,#6` where `Rs` was loaded with `0xF000001B` (the L2 arm's own form);
   - `add`/`orr` from a `0xF00000xx` base that yields `0xF0000015`.
3. **IPC-caller census.** Find the rootfs binaries that **directly** call `/dev/ipc_send` ioctl
   `0x8201` (the T-125/T-130 ampfs path); for each, decode the message-id constants it passes.
   **This route is UNPROVEN as a UI producer** (T-385 §4.2 / T-386 check 6): the 31-name registry
   has no UI/key service, and the prior that a Linux producer exists *and* uses that ioctl is
   doubly unproven. A libc ioctl wrapper, a shared-memory/ampfs channel, or a non-`0x8201` path
   is invisible to a direct-call census. The census negative is scoped to **"direct `0x8201`
   callers"**, not "Linux producers".
4. **Classify every hit** by owner/section/context, as T-387 §3 did.

**What it does *not* cover** (state it in the hunt report): `movw/movt` into *different* registers
joined by `orr`/`mov`; `add #0x15` to `0xF0000000`; subtraction from another base; a table indexed
by a base; a value assembled at runtime (`memcpy` from a data table, a loaded dispatch word). A
negative over §2.3's patterns closes the **pattern classes searched**, not the computed half
"fully". Copy T-389 §6's phrasing.

### 2.4 Cost and what it settles

- **Cost:** one session **plus the classification harness** T-387 §8 needed: ELF section
  resolution per hit, `.a` member parsing (`libabbsa.a`/`libbsa.a`), `.ko` files (`bcmdhd.ko`),
  the kernel `Image`, literal pools embedded *inside* `.text` (ARM pools decode as instructions —
  the dominant false-positive class for a `movw/movt` pattern scan), and Thumb/ARM interworking.
  Same input hash, same persist guard.
- **What it settles:** either a producer-class computed constant exists (name it) or none does
  **in the pattern classes searched** (the producer is unheld or the arm is dead). It does **not**
  settle the physical lever identity.

### 2.5 Decision rule and approval

**Decision rule (F4).** **H2 first.** H2-positive ⇒ **stop; the L2-dead strengthening is
reversed; T-379's L2 site stands; the SNAP2 hunt is moot.** H2-negative ⇒ **proceed to §3–§6**
(the SNAP2 hunt), whose result then decides re-site / keep-L2 / INCONCLUSIVE. If both H2 and the
SNAP2 hunt return positive, **H2 wins**: it decides the identity's held-bytes half; the SNAP2
drawer is then a non-lever path (unless the SNAP2 drawer is itself the L2 producer's indirect
effect — state the conflict in the report).

**Approval (a question, not an assumption):** *Owner: does a new pattern over the same P6 input,
under the same streamed/nothing-persisted discipline, need a new approval, or does the existing
P6 decompression approval cover it?* The lead does not decide this; the owner does.

---

## 3. Sub-hunt 1 — the SNAP2 arm's construction chain (CENTREPIECE; F2/F3)

### 3.1 Question

Which view/state does the `0x40420460` arm construct, which call site fires on which producer
condition, and **is the arm causal at all**? The record (T-385 §6) says the arm logs the state
rather than constructing it directly; if so, construction happens at the *producer sites'
callees* and the trace direction reverses.

### 3.2 Prior basis

- P2 (arm entry/dispatch confirmed; callee list/extent an orienting look-up).
- P4 (the four `SnapOneHold_Create` sites; none is in the arm).
- P5/P6 (the node mechanism and its dispatcher).
- The direct-draw likelihood (F3): the one proven review-style draw is a **direct `BL`**
  (`PB_DrawFilmSimuFilter` @`0x4041CD7C`) inside a message-handler arm of the same dispatcher
  family (`FUN_4041AB6C`; the SNAP2 arm is `FUN_4041F930`). The SNAP2 arm already performs direct
  `BL`s to its callees. The proven registered film drawers are **menu-only** (B/C), and the five
  proven registered callbacks reach no film drawer at depth 8 (T-376 §6.1). Direct is **at least
  as likely** as registered.

### 3.3 Method

1. **Arm extent from the dispatcher's branch structure** (not the assumed `[0x40420460,0x40420600)`
   window). The dispatcher is `cmp r0,#0xF0000001` @`0x4041F97C` → `b 0x40420460` @`0x4041F984`;
   find the arm's end (`b`/fall-through to the dispatcher's default/return) as T-376 did for L2
   (`beq 0x4041C8CC` … `b 0x4041D08C`, §2.1). Record `[arm_start, arm_end)` end-exclusive.
2. **Arm-body raw scan.** Whole-slice raw `BL`/`B`/`BLX(imm)` scan over the true extent; targets:
   the film-drawer set `{0x405621D4, 0x40561F64, 0x402294D4, 0x4022AAFC, 0x4022A5A4}`, the
   review-view constructor `0x404A04F8`, the `[node+0x20]` dispatcher `0x404E3BAC`, and the
   `0x413B5B94` push. A direct draw inside the arm is the one place the depth-8 BFS structurally
   cannot see (T-376 §6.1).
3. **Callee closure over raw bodies, including unindexed code** (49.65 % of the slice is
   unindexed; T-376 §1.4). Depth 8 **with a sensitivity statement** (F8): the L2 draw was at
   depth 0 in the arm; the menu registration is constructor→push (not a call chain); a
   producer→construction chain through the UI module (`FUN_404DB31C` family) can exceed 8. Use a
   per-target depth and state it.
4. **Producer-condition writers and the gate signal.** Enumerate writers of
   `[0x412C3018+0x14]` (`FUN_40203BD8`'s field), `[*(0x40D6541C)+0xE8]`, and `Q[0x48]`
   (`Q = *(0x40D65430)`); map each to its input thread/UI event. **This table is also the
   candidate review-only gate signal** for a shared-drawer fix (F7): if the hunt names a
   producer condition that is coextensive with the review path, that is the gate a fix would use;
   if none is, the shared sub-case is undecidable by the hunt's own outputs and must be said.
5. **Reversed causality.** If the arm's callee closure contains no construction (the
   arm-is-notification case), trace the **producer sites' callees** to construction. This is an
   informative negative about the arm's causal direction, not INCONCLUSIVE (F2.4).

### 3.4 Delta from T-376 §6.1 (stated so the owner is not funding a re-run)

T-376 §6.1's depth-8 direct-edge BFS from the SNAP2 roots is answered (264 functions; no film
drawer). This sub-hunt's delta: (a) the **arm-body** raw scan over the true extent; (b) **raw**
bodies including unindexed code; (c) the **producer-site callees** for the reversed-causality
case; (d) the **gate-signal** table. Without those, it would re-ask an answered question.

### 3.5 First steps (concrete)

1. Derive the arm extent from the dispatcher's branch structure; record `[start,end)`.
2. Whole-slice raw `BL`/`B`/`BLX(imm)` scan over the extent to the target set.
3. `locate.py callees` + raw closure over each callee's **raw** body (not the index body only).
4. Enumerate the three producer-condition writers with a stated register-tracking method and a
   residue estimate (F8).
5. If no construction in the arm: trace the producer sites' callees.

### 3.6 Output and stop

**Output:** the arm extent; the arm-body direct-draw result; the construction chain (or the
reversed-causality producer chain); the producer-condition → site → view-node table; the
candidate review-only gate signal. **Stop:** the target set is resolved (drawer named, or the
chain/negative stated), or **two consecutive targeted steps yield no new edge to the target set**
(per-target stop, F8) → INCONCLUSIVE for this sub-hunt, report.

---

## 4. Sub-hunt 2 — the registered drawer (targeted completeness check; F1)

### 4.1 Question

Which `[node+0x20]`-encoded view node is reachable from the SNAP2/review path, and what drawer
does it install? **Targeted mode (F2/F3):** once sub-hunt 1 names the node the SNAP2 state
pushes, read that node's `+0x20`; **the full census runs only if sub-hunt 1 names no node.**

### 4.2 Prior basis

- P5: the **proven encoding** is object-relative, not `[base,#0x20]`:
  - `FUN_4020E240`: `str r2,[r4,#0x5DC]` @`0x4020E7D8` (`0x4022AAFC`), dispatcher store at
    `r4+0x5D8` (`+0x1C`), handler at `r4+0x5E0` (`+0x24`); node `r4+0x5BC`.
  - `FUN_40211F40`: `str r3,[r4,#0xC60]` @`0x40211FAC` (`0x40208CB0`), dispatcher at `r4+0xC5C`,
    node `r4+0xC40`.
  - The store addresses/values are CONFIRMED; the node-layout mapping is PROVISIONAL (P5).
- P6: the other mechanism, `FUN_405BE2DC`'s `str [node+0x20]` stores (`0xE5832020`
  @`0x405BE308`/`0x405BE364`) with five callbacks.
- T-376 §3.A: the 8 `0x413B5B94` store sites (2 default-node, 3 fixed-node pushes, 2 advances,
  1 setter); none installs `+0x20`. The push is generic view machinery, not review evidence.
- The two film-drawer addresses installed as data words anywhere in the image are `0x4022AAFC`
  (`@0x4020F168`) and `0x40208CB0` (`@0x40212160`); that census is complete for the **known**
  film-drawer addresses, not for every drawer. **The census must accept any `+0x20` code pointer,
  not only the two known addresses.**

### 4.3 Method — object-relative, offset-difference census (F1)

1. **First pass: `str <code-ptr>,[rObj+disp]` for any `disp`**, where the code pointer is either
   an `LDR`-literal or a **MOVW/MOVT-built** address (the MOVW/MOVT pass is in the **first
   pass**, not a §9.2 footnote).
2. **Offset-difference filter:** keep the store iff the same `rObj` also receives a code-pointer
   store at **`disp−4`** (the `+0x1C` dispatcher) and/or stores at **`disp−0xC`/`disp−8`** (the
   `+0x14`/`+0x18` fields). Record the node as **`rObj+(disp−0x20)`**.
3. **Positive-control gate (F8):** the census **must recover** `0x412C3708→0x4022AAFC`,
   `0x412C3D8C→0x40208CB0`, **and the five `FUN_405BE2DC` callbacks** (`0x4059F110`,
   `0x405A5454`, `0x405A5878`, `0x405A7E98`, `0x4059F178`). **If it cannot, the census is
   invalid and no negative is reported from it.**
4. **Residue count:** state the filtered node count and the false-positive budget (the raw
   `[base,#0x20]` width was 385; the offset-difference filter is expected to narrow it, and the
   report must state how much) so the owner can judge the filter's discrimination.
5. **Reachability, graded (F2):** a direct-closure edge from the SNAP2 arm is **strong**; a
   condition-table edge (producer writer ↔ node push) is **weak/provisional**. Outcome (i)
   requires strong reachability, or the weak grade is stated in the outcome (and then the
   result is partial, §7(vi)).
6. **"Complete" wording (F1/F9):** "complete over the object-relative offset-difference +
   MOVW/MOVT classes searched" — never "complete view-node/installer table".

### 4.4 First steps (concrete)

1. Build the filtered node list (script; deterministic; state the residue count and the
   positive-control result).
2. Cross-reference T-376's five known callbacks/installers; add any new node to the table.
3. For each node: constructor VA, push site, message/state that reaches the push.
4. Re-run the raw closure from the SNAP2 arm to each node's push and drawer (graded strong/weak).
5. Apply §6's conditional value filter to every reachable drawer.

### 4.5 Output and stop

**Output:** the filtered node/installer table (with the positive-control gate result and residue
count); the SNAP2-reachable subset (strong/weak); for each, the drawer VA and value source; the
fix-site candidate. **Stop:** the table is complete **over the classes searched** and the
reachable subset is classified, or two consecutive targeted filters yield no new node
(→ INCONCLUSIVE for this sub-hunt, report).

---

## 5. Sub-hunt 3 — the physical trigger (engine census + review-space test)

### 5.1 Question

Which configured message-id pairs does the shared key/repeat engine hold (does **any** post into
the review message space?), and — through sub-hunt 1's writer table — what physical/UI event fires
the SNAP2 producers' conditions? **The producer-condition writers belong to sub-hunt 1 (F5); this
sub-hunt's delta is the engine census + the review-space test only.**

### 5.2 Prior basis

- P7: the engine class, the FocusRing pair, the three posts; the sibling negative is scoped.
- P11: **the Silego route is closed** by T-383/T-384 — the key-engine class is the only key route
  left; do not spend the census re-testing the Silego route.
- T-386 §2: the sibling-hunt scope (literal bases only; computed/MOVW-MOVT/stored ids blind).
- Design check §10: raw stores at each id displacement are ~50 (0x230: 51, 0x234: 49, 0x238: 47,
  0x23C: 60) — the filter width. The hunt filters to **engine instances** (a base that also
  receives `+0x240`/`+0x20C`/`+0x250`, and whose pointer is passed to
  `FUN_401241C0`/`FUN_40124330`).

### 5.3 Method

1. **Engine-instance census.** Find every call to `FUN_401241C0`/`FUN_40124330` with a base
   pointer; for each base, find the init that writes `+0x230/+0x234/+0x238/+0x23C` and record the
   id pair. A raw store scan (displacement filter) + a base-identity check.
2. **Positive control (F8):** the census **must recover** the FocusRing pair `0xF000001A`/
   `0xF000001B` via `0x40E7ABE0` **and** the three known SNAP2 posts (`0x4029B028`, `0x4041E47C`,
   `0x4040EE74`). If not, the census is invalid; no negative.
3. **Review-space test.** For every configured pair, test membership in
   {`0xF0000001`, `0xF4000030`, `0xF4000031`} (the review message space) and record any hit with
   its thread. **Cited (F5):** `0xF4000030` producers at `0x40424C88`/`0x40424D88` and `0xF4000031` at
   `0x40422ED4` (T-383 §5 producer census) — the SNAP2 arm's message family. The FocusRing pair
   `0xF000001A/1B` is known non-review and is excluded from the test set (it is the positive
   control, not a target).
4. **Statement scope:** the hunt can name **candidate** writers, not live firing (F8/checklist 2).

### 5.4 First steps (concrete)

1. List the engine instances and their configured pairs (filtered census; positive control).
2. List the writers of the three producer-condition fields (sub-hunt 1's table; do not duplicate).
3. Test the review-space membership.

### 5.5 Output and stop

**Output:** the complete configured-pair table (over the classes searched); the thread for each;
the review-space hits or the scoped negative; the producer-condition writer map (from sub-hunt 1).
**Stop:** the table is complete, or two consecutive targeted steps yield no new pair
(→ INCONCLUSIVE for this sub-hunt, report).

---

## 6. Sub-hunt 4 — the conditional value-source filter (F3)

### 6.1 Question

For every drawer found in sub-hunts 1–3, what is its **value source** — live config
(`psViewEffect`), photo PB info (`*(0x40E0F51C)+0x5E`), or constant — **classified by the caller
context first, then the drawer body**? The filter is **conditional**, not binding: the exclusion
of a live-config drawer holds only given the **joint condition** of P9 (the 2026-12-07
observation **and** `psViewEffect` stability on the review path; the stability is not directly
observed).

### 6.2 Prior basis

- P9 (joint condition; one-photo caveat).
- T-376 §6.2.3: the live-config chain `FUN_4022AAFC → FUN_4022A5A4` reads
  `psViewEffect (0x40D65418)` `[+9]`/`[+6]`/`[+7]`; the photo path uses `FUN_40561F64` →
  `*(0x40E0F51C)+0x5E` and the `[buf+0x1A0] == 0x29` gate.
- T-379 §1.1/§2.2: the converter's complete read set (`*(0x40E0F514+8)` = `*(0x40E0F51C)`,
  `+0x48`, `+6`, `+0x5E`, `+0x4C`); the L2 arm's zeroed local context; normal playback
  (`FUN_40562460`) passes a real PB context and calls the converter directly.
- T-378 §4 / T-378-full §4: normal playback is correct on the same photo.

### 6.3 Method

1. **Caller context first.** For the call site that reaches the drawer, determine what context it
   passes: **zeroed local** (L2-arm class) / **real PB** (`*(0x40E0F51C)` populated) / **none**.
   Use T-379 §2.2's whole-body read-set method on the callee to prove what the drawer actually
   reads. This is the PB_Draw case F3 names: the same drawer function is live-config,
   photo-derived, or constant depending on the caller's context.
2. **Drawer body second.** Classify by literal-pool reads:
   - **Live config:** `0x40D65418+6/+7/+9` → **NOT the review's draw given the joint condition**
     (it would have drawn Classic Negative's index 5). State the joint condition in the same
     sentence; never compress it to "binding".
   - **Photo PB info:** `*(0x40E0F51C)+0x5E` (or `+6`/`+0x48`/`+0x4C`) through `FUN_40561F64`,
     or a caller-passed PB struct → **Candidate**. **Justification (the normal-playback
     contrast):** normal playback is correct on the same photo, so the PB slot holds the still
     photo's values at draw time (T-379 §1.4); a photo-sourced SNAP2 drawer explains both
     observations, while a live-config drawer explains neither (given the joint condition).
   - **Constant / default:** a fixed index or a zeroed local context → **Candidate** (the L2
     arm's class).
3. **Branch-aware, write-general stability search.** Search the review path for **any write** to
   `psViewEffect[+6]`, `[+7]` (`nXFilterSelect`, read when `[+9]=1`), or `[+9]`, **not only a
   store of 0**, in **three forms**: the pointer slot (`*(0x40D65418)+6`), the struct base
   (`0x40E65930+6`; checkpoint 4 §1.3; T-370 §2), and an object-relative base. Record which
   branch field the write affects; a `[+9]`-only write that leaves the branched field at Classic
   Negative **does not rescue** a live-config drawer. If any write falsifies stability, the
   live-config exclusion **fails** and that drawer returns to the candidate set.
4. **One-photo caveat:** the observation is one photo/one session; state it in the candidate
   table.

### 6.4 First steps (concrete)

1. For each sub-hunt 1/2/3 drawer, resolve the **caller context** (zeroed/real PB/none) and the
   drawer's literal reads in the `0x40D65418` / `0x40E0F51C` / `0x40E0F514` slots.
2. Classify; record the joint condition and the one-photo caveat explicitly.
3. Run the branch-aware stability search (three forms; `+6/+7/+9`; any write).

### 6.5 Output and stop

**Output:** the candidate table with source class, caller context, and the joint-condition
verdict; a stability-failure note if found. **Stop:** all candidates classified, or the stability
question is found undecidable in the slice (→ state it).

---

## 7. Pre-declared outcomes (F2/F6/F7)

| Outcome | What it means | T-379 implication |
|---|---|---|
| **(i) Drawer named** | A **strongly** SNAP2-reachable drawer is named, with its installation chain and value source; the value filter passes (photo/constant, or stability fails so the live-config exclusion does not hold) | **Re-site, but a re-site requires a NEW Tier-3 proposal** (design + validation + critic + path-exclusivity and failure-mode tables for the new site); **T-379's safety case does not transfer**. If the drawer is a **shared** node/drawer, the fix must be gated on a review-only signal; the hunt's gate candidate is sub-hunt 1's producer-condition table. If no gate signal is found, the shared sub-case is undecidable by the hunt and the outcome is partial. |
| **(ii) Scoped negative** | The searched classes (the arm extent, the raw closure, the offset-difference + MOVW/MOVT census, the engine census) contain no strongly SNAP2-reachable drawer; the blind spots are stated | **Keep-L2-as-only-candidate (no build).** The identity is still UNKNOWN, so the build gate stays closed. **Keep-both** only if the negative is *partial* (a shared drawer that could be the review's) and the owner wants a dual-site fix; state the **double-draw interaction**: two patched draws on related paths can both fire, conflict, or double-draw, and a shared-node patch gated on the review mode is a **third** site, not a second. |
| **(iii) INCONCLUSIVE** | The ambiguity is named (e.g., the review view uses a mechanism outside the searched classes; the arm's causality cannot be resolved) | **No build.** Report; the next resolver is the live discriminator or a new design. |
| **(iv) Named-but-excluded** | A SNAP2-reachable drawer is found, but the **joint** value filter excludes it (live config, stability holds) | **Keep-L2 (no build); do not re-site to a shared live-config node.** The exclusion is conditional (P9); state the one-photo caveat and the stability assumption. |
| **(v) H2 positive** (from §2) | A producer-class computed constant exists in P6 | **L2-dead strengthening reversed; T-379's L2 site stands; the SNAP2 hunt is moot.** If both H2 and the SNAP2 hunt return positive, **H2 wins** (it decides the identity's held-bytes half); the SNAP2 drawer is then a non-lever path unless the report states a conflict. |
| **(vi) Partial success** | Per-sub-hunt results: a **named trigger with no named drawer** (identity support, no fix site); or a **named drawer with weak reachability**; or a **named-but-excluded** drawer | **No build.** The hunt report states the partial result and its implication; any fix needs the missing half (a gate signal or strong reachability) before a Tier-3 proposal. |
| **(vii) Arm-is-notification** | The arm's callee closure contains no construction; construction happens at the **producer sites' callees** (reversed causality) | **Informative negative, not INCONCLUSIVE.** The trace redirects to the producers (sub-hunt 1 step 5 / sub-hunt 3's writer table); the outcome is filed as a scoped result with the producer chain named. |

**No outcome authorises a build or a flash.** T-379's stage gates stand: identity closes the
build gate; the update-menu trace closes the flash gate. A re-site is a new Tier-3 proposal, not
an inherited safety case.

---

## 8. Ordering, budget, and stop conditions

### 8.1 Ordering (F4)

1. **H2 (§2) first** — one session + the classification harness. Positive ⇒ stop (L2 stands,
   SNAP2 moot). Negative ⇒ proceed.
2. **SNAP2 hunt (§3–§6)** — sub-hunt 1 (centrepiece) → sub-hunt 2 (targeted; full census only if
   no node named) → sub-hunt 3 (engine census + review-space test) → sub-hunt 4 (conditional
   filter).

### 8.2 Budget

| Sub-hunt | Concrete scope | Tooling | Effort |
|---|---|---|---|
| H2 (§2) | P6 decompression + `.text` decode (ELF/`.a`/`.ko`/Image) + direct-`0x8201` caller census + the classification harness | the T-387 parser + capstone + an ELF/ar/ko classifier | 1 session + harness |
| 1 (centrepiece) | arm extent → arm-body raw scan → raw closure → producer-condition writers + gate signal → reversed-causality producer callees | `locate.py`, capstone, the rebuilt index | 1–2 sessions |
| 2 (targeted) | the offset-difference + MOVW/MOVT census (positive-control gate; residue count); read the node sub-hunt 1 names; full census only if none | capstone, a deterministic filter script | 0.5–1 session (targeted) / 1–1.5 (full) |
| 3 | engine-instance census + positive control + review-space test (writers from sub-hunt 1) | capstone, `locate.py` | 0.5 session |
| 4 | caller-context + drawer-body classification; branch-aware stability search (`+6/+7/+9`, any write, three forms) | capstone, `xhalf` literal refs | 0.5–1 session |

**Total:** H2 first (1 + harness), then ~3.5–5 analyst sessions. Every script read-only,
hash-pinned, fail-closed, deterministic.

### 8.3 Stop conditions (per-target; F8)

- **Drawer named** (strong reachability + the joint filter) → stop, report outcome (i).
- **Named-but-excluded** → stop, report outcome (iv).
- **Scoped negative** (the searched classes are complete **over those classes** and no strong
  SNAP2-reachable drawer) → stop, report outcome (ii) with the blind spots and the residue
  count.
- **Arm-is-notification** → report outcome (vii), redirect to the producer chain; not a stop of
  the hunt.
- **Per-sub-hunt fruitless:** stop that sub-hunt when **two consecutive targeted steps yield no
  new edge to its target set** (the set is named per sub-hunt). The hunt stops only when the
  drawer question (sub-hunts 1+2+4 jointly) is closed or two sub-hunts are fruitless →
  INCONCLUSIVE (iii), report.
- **Any live/camera/build temptation** → stop; this design authorises none.

### 8.4 Writer-scan specification (F8)

- **Register tracking:** a two-step dataflow (literal → base → store) with explicit tracking
  across calls that clobber the base register; state the false-negative scope.
- **Residue estimate:** `[0x412C3018+0x14]` is a common displacement; give the raw count and the
  filtered count before the owner approves the budget. `Q` is defined as `*(0x40D65430)` (T-383
  §3); `[*(0x40D6541C)+0xE8]` uses the two-step form and T-386 §5's `==3`/`!=3` nuance.
- **Whole-slice raw target scans** for the drawer VAs and push sites; per-body index scans are the
  supplement, not the reverse (49.65 % unindexed; T-375 D1's lesson).

---

## 9. Premises, blind spots, risks

### 9.1 What the design assumes, and where it could be wrong

| Assumption | If wrong | Mitigation |
|---|---|---|
| The review view uses the `[node+0x20]` mechanism at all | Sub-hunt 2 is a clean negative | Sub-hunt 1's arm-body scan and raw closure run first; the node census is the completeness check, not the only method (F2/F3) |
| The SNAP2 arm is the lever's candidate | The whole SNAP2 hunt is moot | H2 (§2) is the first spend and is useful either way; the identity remains UNKNOWN |
| The four `SnapOneHold_Create` sites are the review-view constructors | The review may use a different constructor | Sub-hunt 1's closure and the `0x413B5B94` push census are the fallback |
| The joint condition holds (owner observation + stability) | A live-config drawer could still be the review's | Sub-hunt 4 explicitly searches for the falsifying write; the filter fails open to candidate if found |
| The P6 decompression is re-usable for the computed scan | A new approval is needed | §2.5 poses the approval as an owner question |

### 9.2 Blind spots

- **Index coverage** (50.35 %; 7/8 unindexed `0x413B5B94` sites): every closure is
  "indexed/raw, depth-bounded, direct-edge" with the target scans whole-slice raw (F8).
- **Indirect dispatch** (`BX`/`BLX Rn`, table-selected nodes): a node reached only through a
  table element is outside the direct graph; the offset-difference census is the complement.
- **Data-installed callbacks** deeper than the `[node+0x20]` field: map the full node layout
  first, then state what was not read.
- **Computed code addresses** (MOVW/MOVT, `ADR`): in the first-pass census (F1), not a footnote.
- **The lever identity** remains UNKNOWN; no sub-hunt here decides it.
- **H2 pattern classes**: the scan covers the `movw/movt`-class and the three named arithmetic
  forms; it does not cover the other computed forms (§2.3).

### 9.3 The single biggest risk in the design

**The review view may not use the `[node+0x20]` mechanism at all.** The one proven review-style
draw (the L2 arm) is a **direct** call; if the SNAP2 review is also direct, the full census is a
clean negative, and the answer comes only from sub-hunt 1's arm-body scan. **F3's judgement:
direct is at least as likely as registered** (the L2 precedent is a direct `BL` in a
same-family handler arm; the proven registered film drawers are menu-only; the five registered
callbacks reach no film drawer at depth 8). The design therefore makes **sub-hunt 1 the
centrepiece** and sub-hunt 2 the targeted completeness check. The critic should test whether the
arm-extent derivation (sub-hunt 1 step 1) is sound; if the arm extends well past the assumed
window, the direct-draw case is stronger still.

---

## 10. Orienting look-ups performed for this design (small, cited)

| Check | Result | Use |
|---|---|---|
| `FUN_4041F930` SNAP2 arm `[0x40420460,0x40420600)` BL targets (an assumed window) | `0x4000CC48`, `0x400410CC` (×3 logs), `0x4015BBB0`, `0x4023226C`, `0x4043C4D4`, `0x4049F690`, `0x4044520C` (`DrawPreviewInfo`), `0x40123CEC`, `0x402997F8`, `0x40299674`, `0x4040A6E0` (`ViewMain_Snpa1_AFC_Monitor_ThreadInit`) | §3 callee list (**orienting look-up, pending the hunt script**) |
| `FUN_40203BD8` body | `ldr r3,=0x412C3018; ldrh r0,[r3,#0x14]; bx lr` | §3 mode field |
| `FUN_4044520C` | `"==============DrawPreviewInfo==========="`; 20 callers; 2 ranges | §3 callee |
| `FUN_4040A6E0` | `"ViewMain_Snpa1_AFC_Monitor_ThreadInit"` / `..._DeInit` | §3 callee |
| Raw `str rX,[base,#0x20]` with a literal code pointer (approximate; `LDR`-literal only, no MOVW/MOVT) | **385** hits | §4 filter width / the old pattern's width |
| Raw stores to disp `0x230`/`0x234`/`0x238`/`0x23C` | 51 / 49 / 47 / 60 | §5 filter width |
| T-376 §6.2 / §3.B / §3.C, T-385 §3/§5/§6, T-386 §2/§5, T-387, T-389, T-378-full §4 | cited above | premises |

**No bytes were modified; no component was extracted; no decompression was performed for this
design** (the P6 numbers are T-387/T-389's). The §10 look-ups are not validated premises (F5:
P2's callee list is graded as an orienting look-up).

---

## 11. Self-check and handoff

1. **Every premise is cited** (§1; §10 lists the design's own look-ups, graded separately).
2. **Every method names its tool and range** (§2–§6).
3. **Every sub-hunt has a concrete first step and a per-target stop condition** (§3.6, §4.5,
   §5.5, §6.5, §8.3).
4. **Positive controls are pre-declared** for both censuses (F1: the two nodes + five callbacks;
   F8: the FocusRing pair + the three SNAP2 posts).
5. **The blind spots are stated** (§9.2), including the index-coverage qualifier, the computed-
   address pass (now first-pass), and the H2 pattern classes.
6. **The design does no hunt work** beyond the orienting look-ups in §10.

**Handoff.**
- **Report:** `research/disassembly/T-390-snap2-rehunt-design.md`.
- **Commit:** (recorded by the lead after commit.)
- **Headline (F3):** the **likeliest sub-hunt to name the drawer is sub-hunt 1** — the arm's
  construction chain (arm extent from the dispatcher → arm-body raw scan → raw closure →
  producer-site callees), because the one proven review-style draw is a direct `BL` in a
  same-family handler arm and the proven registered film drawers are menu-only; **sub-hunt 2 is
  the targeted completeness check** on whatever node sub-hunt 1 names. **The recommended first
  spend is H2 (§2)**, whose positive reverses the L2-dead strengthening and moots the hunt.
- **Single biggest risk:** the review view may use a **direct** draw (like the proven L2 arm),
  making the full node census a clean negative; the design's fallback is sub-hunt 1's arm-body
  scan, and the critic should test the arm-extent derivation.
- **What the owner is asked to approve:** the design (this document) and the **H2-first**
  decision rule; the approval question for the P6 computed-pattern scan is posed in §2.5.
