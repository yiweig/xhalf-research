# The strategy options package — the modification mission after the signature wall

**Date:** 2026-12-13. **Author:** the research lead. **For:** the owner's route decision.
**Status:** drafted for the plan-critic gate; reaches the owner after its review.
**The risk headline, restated first as always:** for any future flash-class work, a
verifier-reject boot loop is recoverable by none of power cycle / battery pull / menu
reflash / H13. The options below are ranked partly by how far they stay from that branch.

---

## 0. The decision requested

The mission's original shape — persistent firmware modifications delivered as official-style
update images — is **cryptographically walled** (validated end to end; the evidence chain is
below). The owner chooses the route forward:

- **A — the volatile route (H12 live patches):** the project's proven, fully reversible class.
- **B — the staging-window route: CLOSED by validated evidence** (listed for the record only).
- **C — reopen one of the owner's own banned routes:** the only remaining path to persistent
  modifications; only the owner can take it.
- **D — accept the wall:** the mission narrows to A's volatile world plus documentation.

**The lead recommends A.** The choice between A and C is ultimately a values decision about
brick risk, not a technical one; the technical facts are settled and stated below.

---

## 1. The situation — every load-bearing fact validated

1. **The wall (Finding F122, validated).** The install path's content gate is an RSA-2048
   signature pre-check at staging: the container trailer `V` must be a PKCS#1 v1.5 SHA-256
   signature by Fujifilm's private key over the entire content, verified Linux-side
   (`usr/sbin/AbilityWiFi` against `etc/.bpub.pem`). The proof was reproduced on three
   independent paths; the stock container verifies; our exact first-mod image fails.
   **No private key exists in anything we hold** (the rootfs, the APP/UPD/PA-0 slices, the
   four official containers — searched, honestly scoped). The first flash attempt's refusal
   (Failure X115) is fully explained and closed.
2. **Beyond the wall (validated).** The post-confirm engine checks only the additive
   sum/structure (refusing **before any write** on a bad sum), no signature re-check exists
   in the censused chain, and the next-boot legs are unkeyed. Interesting — and unreachable:
   no modified content can be *staged* to reach it.
3. **The staging window is closed (T-409/T-410, validated).** The only host-reachable write
   lane (`AbilityWiFi` `0x71A74`, ops `0x9041`/`0x9042`) is **create-if-absent /
   append-only** — it cannot replace the menu-staged `H:\FW_TEMP.DAT`, the menu re-stages
   that path from the card before its verify, and the camera's own WiFi-OTA flow verifies
   with the same RSA check. No consumer of a host-written fresh file reaches the install
   flow ungated. (The validator attacked the crux with its own injected unlink/truncate
   mutants — none existed.)
4. **The proven alternative (H12, CONFIRMED live).** A replacement-byte RAM execution route
   exists on this camera: volatile, application-dependent, gated on `EnablePTPAP` plus a
   proven trigger; **NOT a recovery route** (established earlier by live rounds). This is
   the project's most-proven capability — every earlier live success (the boot-ROM reads,
   the L1 map, the sink-logger arc, the lever-identity instrumentation) ran on it.
5. **The record's health.** Two findings on the board (F121 the gate map, F122 the wall);
   seven task chains validated (T-404..T-410); two ledgered correction lessons from the arc
   (Failures X116/X117 — the tautological-self-test class, caught both times by the
   validators' byte-level mutants); the mutant discipline is now standing.

---

## 2. Option A — volatile H12 patches (the recommended default)

**What it is:** modifications run as live RAM patches through the validated H12 vehicle —
the payload/vehicle classes already used without incident across the project's live arc.

**What it delivers:** the mission's motivating bug first — the film-sim playback fix
(T-379's design, already validated through emulation with address/base mutants) — and, in
principle, other behavior-level changes the patch-engineer can design (the mission list:
raw shooting, aspect ratios, film simulations, minor bug fixes — each its own
design → emulation → validation → critique → live-round chain, sized per change).

**What it does not deliver:** persistence. Every patch evaporates at power-off and is
re-applied per session, with the host and the `EnablePTPAP` setup each time.

**Safety/reversibility:** the best class that exists on this camera — **no flash writes at
all**; power-off restores stock, always. The standing rules stay: the `.brn` guard, the
fail-closed drivers, the go-pinning, the per-session-plan owner go's (the existing Tier-2
class: a validated vehicle + payload class used before without incident).

**Open items that ride this option:**
- The **lever-identity question** (L2 live vs dead — the film-sim fix's precondition).
  The flash-based discriminator (T-400/T-403) is dead with the wall; the identity resolves
  via the volatile route: the **live UI-queue capture** (currently on hold — its own plan
  + validation + critique + a go), or a lever-press observation during a live round.
- The **fix design re-validation** for whichever delivery shape is chosen (T-379's design
  targeted the H12 hook window already — a re-scope confirmation, not a redesign).

**What it needs from the owner:** the per-session-plan go's as usual; nothing new.

---

## 3. Option B — the staging-window route: CLOSED (the record)

Validated closed by T-409/T-410 (+ the T-407 refutation, Failure X116): the only
host-reachable write lane is append-only; the menu re-stages from the card; the WiFi-OTA
flow is signature-gated. No action exists under this option; it is listed so the record
shows the route was explored to its static limit and answered.

---

## 4. Option C — reopen a banned route (only the owner can)

### C1 — the `.brn` card-ISP flash route

**The standing ban (owner, 2026-12-03):** the camera's SD card must never hold a `.brn`
file; with this unit's blank strap name, the default `D:\firmware.brn` path routes to the
generic boot loader with UNKNOWN volatile effects (Failure F107), and a strap-named
`.brn` routes to the card ISP, which **writes flash and can reject AFTER writing**
(Failure F108) — the brick class.

**What reopening it would give:** the only remaining path to **persistent unsigned
modifications** — the original mission goal. The accepted format is the FPUPDATE.DAT
container, **with no crypto** (Finding F105): a modified container could in principle be
written permanently.

**What reopening it would require:** the owner's explicit reversal of the ban; then a full
engineering campaign before any image is offered — the ISP flow mapped end to end (the
write order, the reject-after-write conditions, the failure tail), the recovery map
re-checked against the actual failure modes (H13's state today), a builder pipeline for
ISP-target images, the flash-readiness review class extended to the ISP path, a
plan-critic review, and a Tier-3 go per exact image hash. The risk headline applies in
full: a reject-after-write is the nightmare branch, and the current recovery map does not
cover it.

**The honest statement:** C1 is technically open and operationally serious. Whether the
original mission goal justifies entering the one branch the project has spent weeks
staying out of is a values decision only the owner can make. The lead's view: the wall
makes the volatile route good enough to be worth living in first; C1 can be reopened
later without anything being lost by waiting.

### C2 — UART / physical

The owner's no-opening rule. A hardware route is a different project class entirely; not
analyzed; reopenable only by the owner's direction.

---

## 5. Option D — accept the wall

No further route work. The mission's deliverable becomes: the validated knowledge record
(the wall's complete map — a genuinely thorough result), plus whatever volatile patches
the owner chooses to run under A. D is A's resting state; choosing it explicitly just
stops the strategy question from being asked again.

---

## 6. The lead's recommendation (labeled as the lead's)

**A.** Concretely: (1) re-scope the lever-identity discriminator to a volatile live round
(its own plan + validation + critique + your go); (2) if L2 is live, deliver the film-sim
fix as the first real volatile patch (T-379's design re-validated for the delivery shape);
(3) treat further mission items (raw/aspect/film-sim menu changes) as patch-engineering
requests under the same chain, sized individually. **C1 stays closed unless you say
otherwise** — nothing is lost by deferring it, and the risk framing above is the whole
argument. **D** is yours to declare at any point.

---

## 7. What each option needs from the owner

| Option | The owner's part |
|---|---|
| A | The usual per-session-plan go's; the day-of card-state attestation; nothing new |
| B | Nothing — closed by evidence |
| C1 | An explicit ban reversal, then a campaign's worth of patience before any go |
| C2 | An explicit direction to open the camera — not anticipated |
| D | A sentence, whenever you want it |

---

## 8. The evidence map (everything cited is validated unless marked)

| Fact | Record | Evidence |
|---|---|---|
| The install gate = an RSA-2048 signature pre-check; no key held | F122 (XHF-647) | commits `c9a561e`/`b7c0c25` (map + validation) |
| The gate's structure (fail branch, staging flow, order) | F121 (XHF-643) | commits `a1c77e2`/`a4be367` |
| The first flash's refusal, fully explained | Failure X115 (XHF-640) | the round report on XHF-612 |
| Everything beyond staging is unkeyed | T-406 (XHF-644) | commits `ff2351e`/`074a014` |
| The write lane is append-only; no ungated consumer | T-409/T-410 (XHF-649/650) | commits `1363aa7`/`58cbc28`/`28ac172` |
| The single-op-write overclaim, refuted in validation | Failure X116 (XHF-648) | commit `5cd8613` |
| The "session gate" semantics, refuted; the non-coupling legs held | Failure X117 (XHF-651) | commit `db81ed1` |
| The volatile route, proven live | H12 (the live arc, S69-S80) | the runbook + the validated drivers |
| The film-sim fix design (conditional on the lever identity) | T-379 | commits `d5c97ef` (design) + the T-381 validation |
| The card-ISP facts (no crypto; reject-after-write) | F105/F108, F107 | the frozen ledgers + the H13/XHF-521-class records |

**Named-but-not-pursued (record completeness, no decision depends on them):** the
`0x404E0678` transfer-verify bridge (the WiFi-OTA verify trigger); the runtime session
liveness; the cross-OS `0x5152` ordering; the server-side letter-to-medium map.

---

*The package goes to the plan-critic before the owner sees it; the lead answers its points
in writing, and unresolved ones travel with the package.*
