# T-390 — the SNAP2 re-hunt: a bounded design for the review view's registered drawer

**Task:** XHF-626 (`T-390`), the owner-routed **design** for the SNAP2 re-hunt. **Date:** 2026-12-11.
**Owner:** disassembly-analyst. **Mode:** offline, read-only. **This is a plan, not a hunt:** no
new full analysis, no camera/USB, no build, no Linear write. Every premise is cited; the
orienting look-ups this design performed are listed in §10 and are deliberately small.

**Routing.** The owner: *"bring me the SNAP2 re-hunt design (through the critic)."* The design
goes to the plan-critic first; the owner approves it; the hunt is its own task. The trigger is
the T-387/T-389 result: the approved P6 decompression scan found **no stored `0xF0000015`** in
the whole decompressed Linux part (39,498,941 unique bytes; 30 hits, all byte-span artifacts),
which **strengthens the L2-dead hypothesis** and makes the SNAP2 side the next candidate for the
lever review's draw (T-387 §4.1; T-389 §0).

**What this design is for.** If the physical film lever produces `MSG_KEY_SNAP2` rather than
`MSG_KEY_L2`, the validated L2-site fix (T-379) is at the wrong arm. The re-hunt must find the
**review view's own drawer** — the code that paints the sub-LCD film-sim icon on the SNAP2 /
`UIMode_ViewSnapOneHold` path — name its value source, and decide whether a fix there is
review-only. This document defines the sub-hunts, their methods, their first steps, their
pre-declared outcomes, and their stop conditions.

---

## 1. State of the record (the premises this design rests on)

| # | Premise | Source | Grade |
|---|---|---|---|
| P1 | The L2 arm is `FUN_4041AB6C`'s `0x4041C8CC` arm, entered only by the wire word `0xF0000015` (`sub r3,#6` from `0xF000001B`), and its sub-LCD draw is a **direct** `BL 0x405621D4` at `0x4041CD7C` with a zeroed local context (`[buf+0x1A0]` = 0, gate `== 0x29` fails, table index 0 = `PRO.PNG`). | T-376 §2; T-383 §5; T-385 §5 | **CONFIRMED (bytes)**; "this is the lever's draw" **UNKNOWN** |
| P2 | The SNAP2 arm is `FUN_4041F930`'s `0x40420460` arm (`cmp r0,#0xF0000001`), which logs `">>>> SNAP2 S"` / `"UIMode_ViewSnapOneHold"` and calls `0x4040A6E0` (`ViewMain_Snpa1_AFC_Monitor_ThreadInit`), `0x4023226C`, `0x4043C4D4`, `0x4049F690`, `0x4044520C` (`DrawPreviewInfo`), `0x402997F8`, `0x40299674`. | T-376 §6.1; T-385 §6; design check §10 | **CONFIRMED (bytes)** |
| P3 | SNAP2's producers are UI mode/state transitions, not key codes: `0x4029B028` (`FUN_40203BD8()` ∈ {2,0x1C,0x1D} and `[state+2] ≠ 0`), `0x4041E47C` (`Q[0x48]` re-post), `0x4040EE74` (`[*(0x40D6541C)+0xE8] == 3`, object `0x40E667A8`). | T-385 §6; T-386 check 5 | **CONFIRMED (sampled)** |
| P4 | `SnapOneHold_Create` (`0x404A04F8`) has four direct callers: `0x404183B8` (`FUN_404db31c`), `0x4041899C` (`FUN_40418888`), `0x40421D14` (`FUN_40421250`), `0x404BBF78` (`FUN_404bb734`). The constructor stores no code pointer. | T-376 §3.B; T-344 | **CONFIRMED** |
| P5 | The `[node+0x20]` registration mechanism exists and is concrete for the **menu** paths: `FUN_4020E240` writes node `0x412C3708` with `+0x20 = 0x4022AAFC` (`FilmFilterSubLcdDrawer`); `FUN_40211F40` writes node `0x412C3D8C + 0x20 = 0x40208CB0`; the film-menu node is pushed into `0x413B5B94` on menu entry (`FUN_4021218C` → `FUN_40451438`); the IQ node's push is not asserted here. | T-376 §6.2 (C376-11) | **CONFIRMED (bytes)**; review reachability **UNKNOWN** |
| P6 | The view framework dispatches `[node+0x20]` at `FUN_404E3BAC` (`ldr r3,[r2,#0x20]; blx r3`); other installers are `0x405BE2DC` (five callbacks) and `0x405BE2C4`. | T-376 §3.C, §6.2 | **CONFIRMED** |
| P7 | The focus-ring/power input class uses a **generic key/repeat engine** (base `0x40E7ABE0` in the FocusRing instance) that posts configured press/repeat/release ids from `+0x240`/`+0x238`/`+0x23C`; the FocusRing's pair is `0xF000001A`/`0xF000001B`; no sibling configures `0xF0000015`. | T-385 §3; T-386 check 2 | **CONFIRMED** |
| P8 | The whole stock container contains `0xF0000015` exactly once (the APP comparator, container `0x095BF8E4`); the decompressed P6 contains no **producer-class** stored `0xF0000015` (30 byte-span artifacts); computed forms are the open blind spot. | T-385 §5; T-387; T-389 | **CONFIRMED (scoped negative)** |
| P9 | The owner's 2026-12-07 observation: current config **Classic Negative**, shoot, lever → the sub-LCD showed **PROVIA**; normal playback correct. The B/C/D live-config exclusion is conditional on (i) this observation **and** (ii) `psViewEffect` stability (not reset to 0) on the review path. | XHF-572; F118 2026-12-07; F120 retrospective F1/F2; T-378 §5 | **CONFIRMED (owner-reported, one photo)**; stability **PROVISIONAL** |
| P10 | The L1 map / index: the fixed index covers 50.35 % of slice bytes over all body ranges; 7 of 8 formerly-unindexed `0x413B5B94` sites remain outside every record. | T-376 §1.4 | **CONFIRMED (tool)** |

**The decisive unknown remains P1-vs-P2:** which message the physical film lever produces. This
design does not re-open that question; it prepares the SNAP2 half so that, if the owner's next
discriminator says SNAP2, the drawer hunt is ready and bounded.

---

## 2. Sub-hunt 1 — what does the MSG_KEY_SNAP2 arm actually construct?

### 2.1 Question

Which view/state does the `0x40420460` arm construct, which call site fires on which producer
condition, and what does each install (the view node and its `[node+0x20]` drawer, or a direct
draw)?

### 2.2 Prior basis

- P2 (the arm's callee list, design check §10).
- P4 (the four `SnapOneHold_Create` sites; none is in the arm).
- P5/P6 (the node mechanism and its dispatcher).
- The arm's first actions (`T-385`/design check): `bl 0x4000CC48` (unknown), three log calls,
  `bl 0x4015BBB0`, `bl 0x4023226C`, `bl 0x4043C4D4`, `bl 0x4049F690`, `bl 0x4044520C`
  (`DrawPreviewInfo`), `bl 0x40123CEC` (mode getter), `bl 0x402997F8`/`0x40299674`,
  `bl 0x4040A6E0` (`ViewMain_Snpa1_AFC_Monitor_ThreadInit`).

### 2.3 Method

1. **Callee closure (direct edges).** Fixed-index `callers`/`callees` + a raw `B`/`BL`/`BLX(imm)`
   scan over each callee's body, depth 8, exactly T-376 §6.1's method. Roots: the arm's ten
   callees. Targets: `SnapOneHold_Create 0x404A04F8`, the four call sites, `FUN_404E3BAC`, and
   the `0x413B5B94` push (`FUN_40451438` / `str r0,[r3,#8]` with `r3 = 0x413B5B8C`).
2. **The mode field.** `FUN_40203BD8` is `ldr r3,=0x412C3018; ldrh r0,[r3,#0x14]; bx lr`
   (design check §10). Enumerate **all writers** of the 16-bit field `[0x412C3018+0x14]` (a
   raw store scan for displacement `0x14` with a base loaded from the `0x412C3018` literal,
   plus MOVW/MOVT), and the values 2/0x1C/0x1D. This is the producer condition's state.
3. **The `Q[0x48]` and `[0x40E667A8+0xE8]` fields.** Enumerate writers/clearers of both
   (two-step dataflow: literal → base → store). These are the other two producer conditions.
4. **Which caller fires on which condition.** Cross the field writers against the four
   `SnapOneHold_Create` sites and the `0x413B5B94` pushes; state a table of
   *producer condition → site → view node*.

### 2.4 First steps (concrete)

1. `locate.py callees 0x40420460` equivalent: scan `[0x40420460,0x40420600)` for `BL` targets
   (design check gives ten). For each, `locate.py func` + strings.
2. `locate.py callers 0x40203BD8` (28 callers) — list them; decode the field writers.
3. Scan for `strh/strb/str` to `[0x412C3018+0x14]`; map the writers to input threads (the
   T-385 §3 class) and UI events.
4. Scan for `str/strb` to `[*(0x40D6541C)+0xE8]` and `[Q+0x48]`; map the writers.
5. Re-run the depth-8 direct closure from each arm callee to the four `SnapOneHold_Create`
   sites and to `0x413B5B94`.

### 2.5 Output and stop

**Output:** a producer-condition → view-construction table; the node(s) the SNAP2 state pushes;
the exact call site(s) that fire on the lever-candidate condition. **Stop:** the table is
populated, or two of the five steps yield no new edge (→ INCONCLUSIVE for this sub-hunt, report).

---

## 3. Sub-hunt 2 — the review view's registered drawer (the data-installed blind spot)

### 3.1 Question

Which `[node+0x20]` installer (if any) is reachable from the SNAP2/review path, and what drawer
does it install? The T-375/T-376 BFS blind spot was "data-installed callbacks inside the SNAP2
view"; this sub-hunt closes it by enumerating **all** view-node installers and testing
reachability, not by BFS-from-the-arm alone.

### 3.2 Prior basis

- P5/P6: the mechanism and the five known installers/nodes.
- T-376 §6.2.2: the node layout (`+0x1C` dispatcher, `+0x20` drawer, `+0x24` handler); the two
  film-drawer addresses installed as data words anywhere in the image are `0x4022AAFC`
  (`@0x4020F168`) and `0x40208CB0` (`@0x40212160`); that census is complete for the **known**
  film-drawer addresses, not for every drawer that could paint the icon — sub-hunt 2 must accept
  any `+0x20` code pointer, not only the two known addresses.
- T-376 §3.A: the 8 `0x413B5B94` store sites (2 default-node, 3 fixed-node pushes, 2 advances,
  1 setter); none installs `+0x20`.
- Design check §10: a raw scan finds **385** literal-code-pointer stores at `[base,#0x20]` —
  the filter width. The hunt must narrow this to *view nodes*, not all function-pointer structs.

### 3.3 Method

1. **Installer census (filtered).** For every `str rX,[rY,#0x20]` whose `rX` is a literal code
   pointer (the 385 raw hits), keep the store only if the same destination base also receives:
   (a) a store at `+0x1C` with a code pointer (the dispatcher/handler), **or** (b) a store at
   `+0x14`/`+0x18` consistent with the T-376 node layout, **or** (c) a push into `0x413B5B94`
   (`str r0,[r3,#8]` with `r3 = 0x413B5B8C`). This yields the view-node set.
2. **Node → constructor → push.** For each kept node, find the function that writes it (the
   constructor), the function that pushes it into `0x413B5B94`, and the message/handler that
   calls the push. This is the "installation chain".
3. **Reachability from SNAP2.** Test each chain against the SNAP2 roots of sub-hunt 1 (direct
   edges, depth 8) **and** against the sub-hunt-1 producer-condition table. A chain is
   SNAP2-reachable if either the direct closure or a condition-to-push edge connects it.
4. **Drawer and value source.** For each reachable chain, read the `+0x20` target, decode its
   value source (sub-hunt 4's filter), and record the fix-site candidate.

### 3.4 First steps (concrete)

1. Build the filtered view-node list from the 385 raw hits (script; deterministic; cite the
   filter).
2. Cross-reference T-376's five known callbacks/installers; add any new node to the table.
3. For each node: constructor VA, push site, message/state that reaches the push.
4. Re-run the depth-8 closure from the SNAP2 roots to each node's push and drawer.
5. Apply sub-hunt 4's value-source filter to every reachable drawer.

### 3.5 Output and stop

**Output:** a complete view-node/installer table; the SNAP2-reachable subset; for each, the
drawer VA and value source; the fix-site candidate. **Stop:** the table is complete and the
reachable subset is classified, or two consecutive fruitless filters (→ INCONCLUSIVE, report).

---

## 4. Sub-hunt 3 — the lever's physical trigger

### 4.1 Question

Which configured message-id pairs does the shared key/repeat engine hold (does **any** post into
the review message space `0xF0000001` / `0xF4000030-31`?), and what physical/UI event fires the
SNAP2 producers' conditions (`FUN_40203BD8() ∈ {2,0x1C,0x1D}`, `[*(0x40D6541C)+0xE8] == 3`,
`Q[0x48]`)?

### 4.2 Prior basis

- P7: the engine class, the FocusRing pair, the three posts.
- T-385 §3.2: the engine is generic over `r0`; its post fields are `+0x240`/`+0x238`/`+0x23C`;
  the FocusRing instance is `0x40E7ABE0`.
- Design check §10: raw stores at each id displacement are ~50 (0x230: 51, 0x234: 49,
  0x238: 47, 0x23C: 60) — the filter width. The hunt must filter to *engine instances* (a base
  that also receives `+0x240`/`+0x20C`/`+0x250`, and whose pointer is passed to
  `FUN_401241C0`/`FUN_40124330`).
- T-385 §3.3: the power handler `FUN_400DF618` and the FocusRing thread are the known input
  threads; the ordinary button matrix is not yet identified by name.

### 4.3 Method

1. **Engine-instance census.** Find every call to `FUN_401241C0`/`FUN_40124330` with a base
   pointer; for each base, find the init that writes `+0x230/+0x234/+0x238/+0x23C` and record
   the id pair. A raw store scan (displacement filter) + a base-identity check (the same base
   also receives `+0x240`/`+0x20C`).
2. **Review-space test.** For every configured pair, test membership in
   {`0xF0000001`, `0xF4000030`, `0xF4000031`, `0xF0000015`, `0xF000001A`, `0xF000001B`}. State
   any hit, and its thread.
3. **Producer-condition writers.** Enumerate writers of `[0x412C3018+0x14]`,
   `[*(0x40D6541C)+0xE8]`, `[Q+0x48]`; map each writer to its input thread or UI event.
4. **Cross the two.** If an engine instance posts a review-space id, and its thread's input is a
   lever candidate, the physical trigger is named; otherwise state the scoped negative.

### 4.4 First steps (concrete)

1. List the engine instances and their configured pairs (the filtered census).
2. List the writers of the three producer-condition fields.
3. Map the writers to the T-385 input-thread class (FocusRing, power, others) and to the UI
   event queue (0xF40000xx).
4. Test the review-space membership.

### 4.5 Output and stop

**Output:** the complete configured-pair table; the thread for each; the producer-condition
writer map; the physical-trigger statement or scoped negative. **Stop:** the table is complete,
or two fruitless steps (→ INCONCLUSIVE, report).

---

## 5. Sub-hunt 4 — the value-source acceptance filter (the binding discriminator)

### 5.1 Question

For every drawer found in sub-hunts 1–3, does it read the **live config** (`psViewEffect`), the
**photo's PB info** (`*(0x40E0F51C)+0x5E`), or a **constant**? Only a drawer that does **not**
draw the live config can be the lever review's draw, given the owner's 2026-12-07 observation.

### 5.2 Prior basis

- P9: Classic Negative current, lever → PROVIA; normal playback correct. The joint condition:
  the observation **and** `psViewEffect` stability (not reset to 0 on the review path); the
  stability is **not directly observed** (F120 retrospective F2; one-photo caveat).
- T-376 §6.2.3: the live-config chain `FUN_4022AAFC → FUN_4022A5A4` reads
  `psViewEffect (0x40D65418)` `[+9]`/`[+6]`/`[+7]`; the photo path uses
  `FUN_40561F64` → `*(0x40E0F51C)+0x5E` and the `[buf+0x1A0] == 0x29` gate.
- F120 retrospective: a live-config drawer would have drawn Classic Negative's index 5; the
  exclusion fails if `psViewEffect` is reset on the review path.

### 5.3 Method (the filter)

For each candidate drawer, classify its source with the T-376 §6.2 method:

1. **Live config:** the drawer (or its callees) reads `0x40D65418+6/+7/+9`. → **NOT the review's
   draw** under P9 (it would have shown Classic Negative), *unless* the stability condition is
   falsified on that path.
2. **Photo PB info:** the drawer reads `*(0x40E0F51C)+0x5E` (or `+6`/`+0x48`/`+0x4C`) through
   `FUN_40561F64`, or the drawer's context is a PB struct. → **Candidate**, subject to the
   conversion's correctness.
3. **Constant / default:** the drawer uses a fixed index or a zeroed local context. → **Candidate**
   (the L2 arm's own class).
4. **Stability check:** for a live-config drawer, trace the review path for a write of
   `psViewEffect[+6]`/`[+9]` to 0 before the draw. If a reset exists, the exclusion fails and
   the drawer is a candidate again. This is the design's *falsifiable* half against P9's joint
   condition.

### 5.4 First steps (concrete)

1. For each sub-hunt 2/3 drawer, list its literal-pool reads in the `0x40D65418` /
   `0x40E0F51C` / `0x40E0F514` slots (the T-376 method).
2. Classify; record the joint condition explicitly.
3. Search the review path for a `psViewEffect` reset (store 0 to `+6`/`+9`).

### 5.5 Output and stop

**Output:** the candidate table with source class and the joint-condition verdict; a
stability-failure note if found. **Stop:** all candidates classified, or the stability question
is found undecidable in the slice (→ state it).

---

## 6. Sub-hunt 5 (parallel option) — the H2 computed-constant scan of P6

### 6.1 Question

Can **any held byte** in P6 produce the L2 wire word `0xF0000015`? T-387/T-389 closed the
*stored-word* half; this closes the *computed-constant* half (the same input, the same
streamed/nothing-persisted discipline).

### 6.2 Prior basis

- T-387 §5 H2 and §6 blind spot 1: the word scan is invisible to `movw`/`movt`, arithmetic
  derivation, and a table indexed by a base. This is the **single biggest blind spot**.
- T-387 §5: the proposed test is the `movt #0xF000` + `movw #0x0015` pair / `sub #6` near IPC
  post calls; or the `/dev/ipc_send` ioctl `0x8201` callers' message-id constants.
- T-385 §5: the APP's own L2 dispatch derives `0xF0000015` as `0xF000001B − 6`, so a producer
  may do the same.

### 6.3 Method

1. **Decompress P6 in memory** exactly as T-387 (the same script's parser/coverage is reusable;
   no extraction, nothing persisted).
2. **ARM/Thumb `.text` decode.** For every decompressed rootfs ELF `.text` section and the
   kernel `Image`, decode ARM and Thumb-2 instructions and search for:
   - `movw Rd,#0x0015` within a window of `movt Rd,#0xF000` (both orders, any register);
   - `sub Rd,Rs,#6` where `Rs` was loaded with `0xF000001B` (the L2 arm's own form);
   - a sequence that builds `0xF0000015` by `add`/`orr` from a `0xF00000xx` base.
3. **IPC-caller constants.** Find the rootfs binaries that call `/dev/ipc_send` ioctl `0x8201`
   (the T-125/T-130 ampfs path); for each, decode the message-id constants it passes.
4. **Classify every hit** by owner/section/context, as T-387 §3 did. No stored-word re-search
   (T-387 already did it); this is the computed-constant complement.

### 6.4 Cost and what it settles

- **Cost:** bounded. T-387's decompression covers 39.5 MB in one deterministic pass; this adds
  a linear decode pass over the `.text` sections (the largest are `libstdc++`, `libc`, the
  kernel; the rootfs is 858 files) plus a small ioctl-caller census. One task, one script,
  same input hash, same persist guard. No new approval beyond the owner's existing P6
  decompression approval, if the lead treats it as the same input and the same discipline.
- **What it settles:** the **held-bytes half of the L2-dead question, fully** — either a
  producer-class computed constant exists (name it) or none does (the producer is unheld or the
  arm is dead). It does **not** settle the physical lever identity; that remains the live
  discriminator or the SNAP2 drawer hunt.

---

## 7. Pre-declared outcomes and the T-379 implication

| Outcome | What it means | T-379 implication |
|---|---|---|
| **(i) Drawer named** | A SNAP2-reachable view node's `+0x20` drawer (or a direct draw) is named, with its installation chain and value source; the value-source filter passes (not live config, or stability fails) | **Re-site.** The L2-site patch (T-379) is at the wrong arm for the lever; the fix must be designed at the SNAP2 drawer's site. If the drawer is a **shared** node/drawer (menu + review), a fix must be gated on the review node/mode, and the owner's "review-only" requirement decides whether it is buildable. |
| **(ii) Scoped negative** | The searched classes (the enumerated node set, the engine pairs, the producer conditions) contain no SNAP2-reachable drawer; the blind spots are stated | **Keep-both-sites or keep-L2.** If the SNAP2 path has no review-specific draw, the L2 site remains the only candidate; the identity is still UNKNOWN, so the build gate stays closed. "Keep-both-sites" only if the negative is *partial* (a shared drawer that could be the review's) and the owner wants a dual-site fix. |
| **(iii) INCONCLUSIVE** | The ambiguity is named (e.g., the review view uses a mechanism outside the `[node+0x20]` class; the producer condition is unreachable in the slice) | **No build.** Report; the next resolver is the live discriminator or a new design. |

**No outcome authorises a build or a flash.** T-379's stage gates stand: identity closes the
build gate; the update-menu trace closes the flash gate.

---

## 8. Budget and stop conditions

### 8.1 The hunt's bounded scope

| Sub-hunt | Concrete scope | Tooling | Expected effort |
|---|---|---|---|
| 1. SNAP2 construction | `[0x40420460,0x40420600)` + 10 callees + the 4 `SnapOneHold_Create` sites + the 3 producer-condition fields | `locate.py`, capstone, the rebuilt index | 1 session |
| 2. View-node drawer | the 385 raw `[base,#0x20]` hits → filtered node set; T-376's five known installers; the `0x413B5B94` push | capstone, a deterministic filter script | 1–2 sessions |
| 3. Physical trigger | the engine-instance census (~50 raw stores per id displacement → filtered), the 3 producer-condition writers | capstone, `locate.py` | 1 session |
| 4. Value filter | the candidate drawers' literal-pool reads (`0x40D65418`, `0x40E0F51C`) + the stability write search | capstone, `xhalf` literal refs | 0.5 session |
| 5. H2 (parallel) | P6 decompression + `.text` decode + `0x8201` caller census | the T-387 parser + capstone | 1 session |

**Total:** ~4–5 analyst sessions, one report + one deterministic script per sub-hunt, no live
work. Every script read-only, hash-pinned, fail-closed.

### 8.2 Stop conditions

- **Drawer named** (sub-hunt 2 with the value filter, or sub-hunt 1's direct chain) → stop, report.
- **Scoped negative** (the enumerated classes are complete and no SNAP2-reachable drawer) → stop,
  report with the blind spots.
- **Two consecutive fruitless sub-hunts** (no new edge, no new node, no new pair) → **INCONCLUSIVE**;
  stop, report the ambiguity, do not expand the scope.
- **Any live/camera/build temptation** → stop; this design authorises none.

---

## 9. Premises, blind spots, risks

### 9.1 What the design assumes, and where it could be wrong

| Assumption | If wrong | Mitigation |
|---|---|---|
| The review view uses the `[node+0x20]` mechanism at all | The node census is a complete negative (the L2 path already shows a direct draw) | Sub-hunt 1 traces the direct construction chain first; the node census is the *completeness* check, not the only method |
| The SNAP2 arm is the lever's candidate | The whole re-hunt is moot | The design is conditional on the owner's routing; H2 (sub-hunt 5) is the parallel held-bytes test that is useful either way |
| The four `SnapOneHold_Create` sites are the review-view constructors | The review may use a different constructor | Sub-hunt 1's callee closure and the `0x413B5B94` push census are the fallback |
| The value filter's stability condition holds | A live-config drawer could still be the review's (if `psViewEffect` is reset) | Sub-hunt 4 explicitly searches for the reset; the filter fails open to "candidate" if found |
| The P6 decompression is re-usable for the computed scan | A new approval is needed | State it in the task request; the input and discipline are the same as T-387 |

### 9.2 Blind spots

- **Index coverage** (50.35 %; 7/8 unindexed `0x413B5B94` sites): every closure is
  "indexed, depth-8, direct-edge" unless the raw scan is used. State the qualifier.
- **Indirect dispatch** (`BX`/`BLX Rn`, table-selected nodes): a node reached only through a
  table element is outside the direct graph; the node census (data stores) is the complement.
- **Data-installed callbacks** deeper than the `[node+0x20]` field: map the full node layout
  first, then state what was not read.
- **Computed code addresses** (MOVW/MOVT, `ADR`): a drawer installed by a computed address is
  missed by the literal-store census; add a MOVW/MOVT pass to the installer census.
- **The lever identity** remains UNKNOWN; no sub-hunt here decides it.

### 9.3 The single biggest risk in the design

**The review view may not use the `[node+0x20]` mechanism at all.** The one proven review-style
draw (the L2 arm) is a **direct** call; if the SNAP2 review is also direct, sub-hunt 2 — the
design's centrepiece — returns a clean negative, and the answer would come only from sub-hunt 1's
construction-chain trace. The design mitigates this by running sub-hunt 1 first and by keeping the
value-source filter (sub-hunt 4) applicable to *any* found draw, direct or registered. The
plan-critic should test this risk: if it judges the direct-draw probability high, the design's
effort should shift from sub-hunt 2 to sub-hunt 1.

---

## 10. Orienting look-ups performed for this design (small, cited)

| Check | Result | Use |
|---|---|---|
| `FUN_4041F930` SNAP2 arm `[0x40420460,0x40420600)` BL targets | `0x4000CC48`, `0x400410CC` (×3 logs), `0x4015BBB0`, `0x4023226C`, `0x4043C4D4`, `0x4049F690`, `0x4044520C` (`DrawPreviewInfo`), `0x40123CEC`, `0x402997F8`, `0x40299674`, `0x4040A6E0` (`ViewMain_Snpa1_AFC_Monitor_ThreadInit`) | §2 callee list |
| `FUN_40203BD8` body | `ldr r3,=0x412C3018; ldrh r0,[r3,#0x14]; bx lr` | §2 mode field |
| `FUN_4044520C` | `"==============DrawPreviewInfo==========="`; 20 callers; 2 ranges | §2 callee |
| `FUN_4040A6E0` | `"ViewMain_Snpa1_AFC_Monitor_ThreadInit"` / `..._DeInit` | §2 callee |
| Raw `str rX,[base,#0x20]` with a literal code pointer (approximate; `LDR`-literal only, no MOVW/MOVT) | **385** hits | §3 filter width |
| Raw stores to disp `0x230`/`0x234`/`0x238`/`0x23C` | 51 / 49 / 47 / 60 | §4 filter width |
| T-376 §6.2 / §3.B / §3.C, T-385 §3/§5/§6, T-387, T-389 | cited above | premises |

**No bytes were modified; no component was extracted; no decompression was performed for this
design** (the P6 numbers are T-387/T-389's).

---

## 11. Self-check and handoff

1. **Every premise is cited** (§1 table; §10 lists the design's own checks).
2. **Every method names its tool and range** (§2–§6).
3. **Every sub-hunt has a concrete first step and a stop condition** (§2.4/2.5 … §5.4/5.5, §7).
4. **The blind spots are stated** (§9.2), including the index-coverage qualifier and the
   computed-address gap.
5. **The design does no hunt work** beyond the orienting look-ups in §10.

**Handoff.**
- **Report:** `research/disassembly/T-390-snap2-rehunt-design.md`.
- **Commit:** (recorded by the lead after commit.)
- **Headline:** the **likeliest sub-hunt to name the drawer is sub-hunt 2** (the filtered
  view-node/`[node+0x20]` census + reachability), because T-376 already found the concrete
  installer mechanism for the menu nodes and the review view is a view like any other; sub-hunt 1
  is its prerequisite (it names *which* node the SNAP2 state pushes). The **parallel H2 scan**
  (sub-hunt 5) is the cheap, held-bytes-closing option and should be offered to the owner
  alongside.
- **Single biggest risk:** the review view may use a **direct** draw (like the proven L2 arm),
  not the `[node+0x20]` mechanism, making sub-hunt 2 a clean negative; the design's fallback is
  sub-hunt 1's construction-chain trace, and the critic should weigh shifting effort there.
- **What the owner is asked to approve:** the design (this document) and, separately, the choice
  between the SNAP2 drawer hunt (§2–§5) and the parallel H2 computed-constant scan (§6), or both
  in that order.
