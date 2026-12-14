# The strategy options package, Rev 2 — the mission fork after the validated signature wall

**Date:** 2026-12-13. **Author:** the research lead. **For:** the owner's route decision.
**Status:** Rev 2, revised per the plan-critic's HOLD (`beaacfc`, 12 findings — ALL
accepted; the point-by-point answers in §9). It does not reach the owner until the
critic's re-review signs off.
**The risk headline, restated first as always:** for any future flash-class work, a
verifier-reject boot loop is recoverable by none of power cycle / battery pull / menu
reflash / H13. The options below are ranked partly by how far they stay from that branch.

---

## 0. The decision requested

The mission's original shape — persistent firmware modifications delivered as official-style
update images — is **cryptographically walled** (validated end to end; §1 and §8). The
owner chooses the route forward:

- **A — design a volatile behavior patch (a NEW design class, Tier-3 armed-during-use):**
  the film-sim fix as the first target IF a new design proves out; the lever-identity
  question rides it.
- **B — the staging-window route: CLOSED by validated evidence** (the record; §3).
- **C1a — authorize the OFFLINE `.brn` card-ISP mapping:** zero camera risk, no ban
  reversal; preserves the persistent-mods optionality for a later C1b decision.
- **C1b — reverse the `.brn` ban itself:** only ever after C1a, if the map supports it;
  the brick-class decision, the owner's alone.
- **C2 — UART / physical:** the no-opening rule, unchanged.
- **D — accept the wall.**

**The lead recommends A as the direction, C1a as cheap optionality, C1b deferred, D
available at any time.** The A-versus-C1b choice is a values decision about brick risk;
the technical facts are settled and stated.

---

## 1. The situation — every load-bearing fact validated, stated plainly

1. **The wall (Finding F122, validated).** The install path's content gate is an RSA-2048
   signature pre-check at staging: the trailer `V` must be a PKCS#1 v1.5 SHA-256 signature
   by Fujifilm's private key over the entire content, verified Linux-side
   (`usr/sbin/AbilityWiFi` vs `etc/.bpub.pem`). The proof was reproduced on three
   independent paths; stock verifies; our exact first-mod image fails. **No private key in
   anything we hold** (honestly scoped: the older SquashFS compressed leg, an
   obfuscated/split/seed-derived key, and the installed NAND are named blind spots). The
   first flash's refusal (Failure X115) is fully explained and closed.
2. **Beyond the wall (validated).** The post-confirm engine checks only the additive
   sum/structure (refusing **before any write** on a bad sum; the reject class at the
   DRAMPAR/late stages applies to the `.brn` ISP path, not this menu path), no signature
   re-check in the censused chain, and the next-boot legs re-derived are unkeyed — with
   the multiboot hook's own semantics still UNKNOWN, named here rather than implied —
   and unreachable, because no modified content can be staged to reach it.
3. **The staging window is closed (T-409/T-410, validated).** The only host-reachable
   write lane (`AbilityWiFi` `0x71A74`, ops `0x9040`/`0x9041`/`0x9042` — the `0x9040`
   name registration into `state+0x20`, then the `0x9041`/`0x9042` data into
   `fopen(...,"a")`) is create-if-absent /
   append-only; the menu re-stages `H:\FW_TEMP.DAT` from the card before its verify
   (validated, `28ac172`); the camera's own WiFi-OTA flow verifies with the same RSA
   check. The validator attacked the crux with its own injected unlink/truncate mutants
   — none existed.
4. **The volatile route — its HONEST record.** H12 is CONFIRMED live for **payload
   execution and reads** (the instrument arc: the boot-ROM reads, the L1 map, the
   lever-identity instrumentation). **It is NOT a proven behavior-patch mechanism:** the
   sink-logger CODE-patch attempts wedged the camera (S75–S77) and that class is closed —
   APP text writes during normal use hit the CodeSentry fence (F119:
   `[0x40001820, 0x40D5EFD0)` write-monitored). **No volatile behavior-patch design has
   ever been built or live-proven.** The candidate class is the data-pointer callback
   swap (T-363/T-370: a callback POINTER IN DATA swapped for a wrapper in the window, no
   APP code bytes written, outside the fence) — designed for a logger, never built; the
   owner declined the review-snapshot round (T-374/T-375) that would have proven its
   data-reading leg live.
5. **The validations ledger, stated straight:** four PASS chains (T-404; T-405; T-406;
   the bundled T-409/T-410) and two FAILs honestly ledgered — T-407's load-bearing claim
   refuted (Failure X116) and T-408's "session gate" semantics refuted with its
   load-bearing legs held (Failure X117). Both failures were caught by the validators'
   byte-level mutants; the mutant discipline is now standing.

---

## 2. Option A — design a volatile behavior patch (a new class, honestly framed)

**What is proven:** the H12 vehicle's execution-and-read class (§1.4).

**What is NOT proven:** changing the running APP's behavior. T-379's film-sim fix design
was a FLASH artifact (the update-image path, the backdoor sum, menu-reflash recovery) —
**dead with the wall**, and in any case its patch site sits inside the CodeSentry fence
where the code-write class wedged; its storage cave `0x40E38274` also sits outside the
`0x1027` write window entirely. A volatile delivery requires a **new design**:

- the candidate mechanism is the **data-pointer callback swap** (no APP code bytes
  written; the wrapper lives in the hook window outside the fence) — but it has never
  been built or live-proven, and the owner previously declined the round that would have
  proven its reading leg (T-374/T-375);
- the **tier is 3, not 2**: a behavior patch is by necessity **armed during normal camera
  use** (the lever press must trigger it), which is the AGENTS.md Tier-3 class — its own
  design → emulation → validation → critique → **the owner's go**, before anything runs.

**What it would deliver if the design proves out:** the mission's motivating bug (the
film-sim playback fix) as a per-session volatile patch; in principle other
behavior-level changes, each its own chain. **Not persistence** — power-off restores
stock, always.

**The open items that ride it:** the lever-identity question (the fix's precondition) —
resolvable by the on-hold UI-queue capture (its own gated design) or a lever-press
observation in a live round; and the fix design itself (new work, not a re-scope).
The T-374/T-375 record shapes the lever path: the FS-open review observation leans
nonexistent (the runtime-registered-draw blind spot included), and any discriminator
design must respect checkpoint 4 §3's decision menu — (a1) the data-pointer
draw-dispatch, (a2) a further static pass, (a3) the owner's direction, (b) an override.

**What it needs from the owner:** a Tier-3 go for the design's first live round, after
the full chain.

---

## 3. Option B — the staging-window route: CLOSED (the record)

Validated closed by T-409/T-410 plus the T-407 refutation (X116). **Why the named
INCONCLUSIVEs cannot reopen it:** the runtime session liveness and the
`0x404E0678` transfer→verify bridge only matter if some consumer could install a
delivered file ungated — and none can: the WiFi-OTA flow signature-verifies whatever it
reads (the same RSA wall), and the menu flow re-stages its own file from the card before
its verify (validated). The closure rests on the wall + the append-only lane + the
re-staging — all validated. No action exists under this option.

---

## 4. Option C — the persistent-mods path, staged (only the owner can take it)

### C1a — the offline `.brn` card-ISP mapping (zero camera risk, no ban reversal)

Map the ISP flow end to end **from the held bytes only**: the write order, the
reject-after-write conditions (scoped: the DRAMPAR/late-stage reject class, the observed
3× retry), the failure tail, the recovery analysis against H13's current state, and the
builder requirements for ISP-target images. **No `.brn` file ever exists on any card; the
ban stands untouched; nothing runs.** A decision the owner can take now to preserve
optionality at zero risk — or decline and let the persistent-mods goal rest on C1b's
later judgment call.

### C1b — reverse the `.brn` ban (the brick-class decision)

**The standing ban (owner, 2026-12-03)** exists for cause: with this unit's blank strap
name, the default `D:\firmware.brn` path routes to the generic boot loader with UNKNOWN
volatile effects (F107); a strap-named `.brn` routes to the card ISP, which **writes
flash and can reject AFTER writing** (F108 — the brick class; the current recovery map
does not cover it). The ISP accepts the FPUPDATE-container format **with no crypto —
bounded to the four held containers** (T-119's verdict; outside-images UNKNOWN), which is
why this is the **only identified path** in the held firmware to persistent unsigned
modifications. (The H13 volatile card-boot route is named and dismissed: it is a
recovery/exec path, not an install path.) Reversing the ban requires: the owner's explicit
reversal, C1a's map complete, the builder pipeline, the extended flash-readiness review,
a plan-critic review, and a Tier-3 go per exact image hash.

**The honest statement:** C1b is the only route to the original mission goal. It is
banned for good reasons. Deferring C1b costs nothing (C1a preserves the optionality);
taking it is a values decision only the owner can make.

### C2 — UART / physical

The owner's no-opening rule; a different project class; not analyzed; reopenable only by
the owner's direction.

---

## 5. Option D — accept the wall

A legitimate resting choice, not a consolation: the validated knowledge record (the
wall's complete map, the install path's full anatomy) is a genuinely thorough
deliverable; any volatile patches the owner later wants under A remain available; and
declaring D explicitly stops the strategy question from being asked again.

---

## 6. The lead's recommendation (labeled as the lead's)

**A as the direction** — entered honestly: the first volatile fix is new-design,
Tier-3, go-gated work with no live precedent in its delivery shape; the sink-logger
history is the cautionary record. **C1a as cheap optionality** — the offline map costs
nothing at risk and preserves the persistent-mods decision for a better-informed later
call. **C1b deferred** — nothing is lost by waiting, and the risk framing above is the
whole argument. **D available at any point.** The A-versus-C1b values choice is yours;
both framings above are written to make that choice honest rather than easy.

---

## 7. What each option needs from the owner

| Option | The owner's part |
|---|---|
| A | A Tier-3 go for the first volatile-fix live round — only after the design → emulation → validation → critique chain lands |
| B | Nothing — closed by evidence |
| C1a | A sentence: "map the ISP flow offline" — nothing else |
| C1b | An explicit ban reversal, then the campaign before any go |
| C2 | An explicit direction to open the camera — not anticipated |
| D | A sentence, whenever you want it |

---

## 8. The evidence map (everything cited is validated or bounded as marked)

| Fact | Record | Evidence |
|---|---|---|
| The install gate = an RSA-2048 signature pre-check; no key held (scoped) | F122 (XHF-647) | `c9a561e` map + `b7c0c25` validation |
| The gate's structure (fail branch, staging flow, order) | F121 (XHF-643) | `a1c77e2` map + `a4be367` validation |
| The first flash's refusal, fully explained | Failure X115 (XHF-640) | the round report on XHF-612 |
| Everything beyond staging is unkeyed (bounded census) | T-406 (XHF-644) | `ff2351e` + `074a014` |
| The write lane is append-only; the menu re-stages; no ungated consumer | T-409/T-410 (XHF-649/650) | `1363aa7` + `58cbc28` + `28ac172` |
| The single-op-write overclaim, refuted in validation | Failure X116 (XHF-648) | `5cd8613` |
| The "session gate" semantics refuted; the non-coupling legs held | Failure X117 (XHF-651) | `db81ed1` |
| The volatile route: execution+reads proven; the code-patch class wedged and closed | H12 (the live arc S69–S80) + F119's CodeSentry fence | the runbook + the S75–S77 wedge records |
| The film-sim fix design — a FLASH artifact, dead with the wall | T-379/T-381 | `d5c97ef` + the T-381 validation |
| The data-pointer callback swap — the candidate volatile class, unproven | T-363/T-370; the T-374/T-375 decline | the design + validation records |
| The card-ISP accepts the FPUPDATE container, no crypto — BOUNDED to held containers | T-302 B2 + T-119's bounded verdict (F105 @ XHF-514; F108; F107) | T-302 B2 (no signature/MAC/hash on the card-ISP path, re-proved under the T-311 retrofit) + T-119's verdict |
| The post-write reject class (the DRAMPAR/late stages; the 3× retry) | F108, scoped | the ISP flow records |

**Named-but-not-pursued (record completeness, no decision depends on them):** the
`0x404E0678` transfer→verify bridge; the runtime session liveness; the cross-OS `0x5152`
ordering; the server-side letter→medium map; the installed-NAND key blind spot.

---

## 9. The plan-critic's findings and the lead's answers (all accepted)

The critique: `research/critiques/2026-12-13-strategy-package-critique.md` (`beaacfc`),
verdict **HOLD**, 12 findings. Every point accepted; the applied fixes:

- **F1 (blocking) — accepted.** Option A was mis-described: T-379's design is a flash
  artifact (its site inside the CodeSentry fence; its cave outside the `0x1027` window);
  no volatile behavior-patch mechanism is proven. §2 rewritten: the new-design framing,
  the data-pointer candidate named as unproven, the wedge history stated, the T-374/T-375
  decline carried.
- **F2 (blocking) — accepted.** The tier error: a volatile behavior patch is armed
  during normal use → **Tier 3**, not the existing Tier-2 class. §2 and §7 corrected.
- **F3 (blocking) — accepted.** The fork was binary where it should be staged: **C1a**
  (the offline map, zero risk, no ban reversal) split from **C1b** (the reversal itself).
  §4 and §7 restructured; the recommendation re-framed accordingly.
- **F4 (should-fix) — accepted.** "No crypto" and "only path" bounded to the held
  containers (T-119's verdict; outside-images UNKNOWN); the H13 alternative named and
  dismissed; the boot-time UNKNOWNs carried in §1.2's bounds.
- **F5 (should-fix) — accepted.** F108's post-write reject class scoped (the DRAMPAR/late
  stages, the 3× retry) in §4/C1b and §8.
- **F6 (should-fix) — accepted.** §1.4's H12 record rewritten with the sink-logger wedge
  history; the "proven" claim limited to execution+reads.
- **F7 (should-fix) — accepted.** The lever-identity path now carries the T-374/T-375
  decline (§2).
- **F8 (should-fix) — accepted.** The `0x9040` op restored in §1.3; "the menu re-stages"
  cited (`28ac172`); the "seven chains validated" compression replaced by the honest
  ledger (§1.5: four PASS, two FAILs ledgered as X116/X117); the F105 evidence row
  re-cited bounded.
- **F9–F11 (notes) — accepted.** §3 now shows WHY the INCONCLUSIVEs cannot reopen B (the
  wall gates every consumer); the A/C risk asymmetry rebalanced (§2's honest framing vs
  §4's staged C); D reframed as a legitimate resting choice (§5).
- **F12 (note) — acknowledged.** The owner corrections (PLAY, "2.00") verified absent —
  confirmed; nothing in the package depends on them.

*Rev 2 goes back to the plan-critic for the sign-off; the owner sees it only after that
review passes, with any unresolved points traveling with it.*
