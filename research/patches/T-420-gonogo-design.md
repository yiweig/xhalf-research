# T-420 — the go/no-go leg design (replacing P1) + T-417 amendments

**Task:** T-420 (Linear `XHF-661`). **Role:** `patch-engineer`. **Date:** 2026-12-14.
**Mode:** Tier 0 — **design + emulation ONLY — NO BUILD.** No payload image,
no update image, no camera, no USB, no flash, no Linear write. `firmware/original/`
untouched. Nothing in `build/payloads/` or `build/images/` was produced for
T-420; the deliverable is this design + the emulation harness
`scripts/patches/t420_emulation.py` (with the T-417 harness regression gate).
The live one-session proposal (§4) is **not** run; validation → re-critique
→ owner follow.

**Corrected scope (the reason this task exists).** P1 is **DEAD**: per the
T-418 validation (`research/validation/T-418.md` @ `44da578`) / Failure
`X118`, the Cortex-A7 has **no external SCU registers** (DDI0464F:
CBAR is the GIC base; `PERIPHBASE+0x0000` Reserved; SMP bring-up is
`ACTLR.SMP=1` + cache enable only; §7.2 SCU is ACE/L2 logic with no SW
map). T-419's census (`research/disassembly/T-419-scu-census-and-branch.md`
@ `de3a56d`, G1 PASS / G2 CONFIRMED) re-derived the sound settling
evidence: the CPU0-readable fastboot-branch reads. **This document
designs that leg** (§2), applies the critic's T-417 amendments (§3),
and states the composed one-session ask (§4).

**Grades** use CONFIRMED / PROVISIONAL / UNKNOWN / DETECTED. "Designed"
here means Tier-0 specified (payload spec, interpretation table, go rule,
abort set) + emulated — it does **not** mean live-proven or
validation-passing. Nothing here is represented as working on a camera.

> **Small amendment (2026-12-14, absorbing the T-419 independent
> validation `research/validation/T-419.md` @ `f1f1f1b`, B5/B6, PASS with
> one non-load-bearing correction).** (B6) Row-5 precedence is applied
> **FIRST** (§2.3); `gate=0&result=1` and `result∉{0,1}` map
> **explicitly to AMBIGUOUS** (§2.3); the quiescent-snapshot timing is
> stated (§2.3). (B5) The six addresses' `AP=001` gloss is
> **PL1 RW / PL0 no access** under the measured `AFE=1` (T-290 standing
> note; never PL0 RW) (§2.1). Harness 75 PASS lines (74 meaningful
> E-blocks + regression gate; 3 vacuous placeholders removed; nested
> 65/65). Small E3/E4/E5 pass (2026-12-14, re-critique `1aa5a34`): "pre-declared
> sets" struck for the concrete any-non-`0x308`-means-no-B rule (§2.3),
> "(see §2.6)" fixed to §2.5 (§2.2), counts cited honestly (§6), stability
> double-read logged as executed in the order model (§2.2/E5). NO BUILD.

## 0. Verdict in one line

The go/no-go leg is a **CPU0-only read of six PL1-RW addresses whose
values name the live boot branch and the live CPU1 `ACTLR` provenance**;
all six need **no remap and no faulting read is expected** (live L1
`0x40E`/`0x5FC` = `|0x15406`), the leg runs **LAST** in a separate buffer
with fault-as-fault discipline, and the go rule is the A7's own semantics
(**live CPU1 `ACTLR.SMP` bit 6 + CPU0's + the target's shareable/cacheable
attributes** — no SCU bit exists to read). **PASS (design + emulation) /
INCONCLUSIVE (live)** — the leg plus the scan together license the scan
and settle go/no-go in one sitting; they license nothing else.

## 1. Provenance and pinned inputs

| Input | SHA-256 / commit | Citation |
|---|---|---|
| T-419 facts (`de3a56d`) | script `95e1b509…` | `research/disassembly/T-419-scu-census-and-branch.md` (G1 PASS, G2 CONFIRMED) |
| T-418 validation (`44da578`) | — | `research/validation/T-418.md` (V1–V4 CONFIRMED, V5/V6 FAIL on P1; Failure X118) |
| T-417 design revised (`67888a8`) | validated PASS @ `6f8161d` | `research/patches/T-417-key-swap-design.md` (65/65 emulation) |
| Critic review (`fa7bb22`) | — | `research/critiques/2026-12-14-keyswap-package-critique.md` (HOLD: F1–F7) |
| APP slice (2.00) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | checkpoint 3 §6.3 |
| F99 live L1 map | `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae` | T-419 §3.5; harness E2 re-derives |
| T-420 harness | `61fdd0dc503642f4c8e3ec837ce5002aa3a6377bef1fed78845be8dfa22f7197` (E3/E4/E5 pass) | §6 — **75 PASS lines (74 meaningful E-blocks + regression gate; 3 vacuous removed; nested 65/65), all PASS** |

## 2. Part 1 — the go/no-go leg design

### 2.1 The six addresses (re-derived from bytes, not copied)

Each address below was re-derived in harness E1 from APP words (pool
literals + load/store offsets + `xhalf.branch_target` + DRAM-global
arithmetic, Capstone-agreed). End-exclusive sizes. **All six are
PL1-RW identity-mapped on CPU0's live L1 — no remap needed; no faulting
read expected** (T-419 §3.5; harness E2: `0x40E15406` / `0x5FC15406`).
**AP gloss (B5 fix): `AP=001` = PL1 RW / PL0 no access under the
measured `AFE=1`** (T-290 standing `AGENTS.md` note: short-descriptor
`AP` under `AFE=1` decodes `AP[2:1]={bit15,bit11}` with bit10 as AF;
`0x15406` has bits 15/11 = 0, AF = 1) — **not** PL0 RW. The no-remap
finding is unaffected: the payload runs at **PL1**.

| Address | Size | Field | Re-derivation (APP bytes) |
|---|---|---|---|
| **`0x40E48C2C`** | 4 B | gate `[base+0x20]` | pool `0x40007478 = 0x40E48C0C`; `0x400073B0 ldr r3,[r4,#0x20]` (`E5943020`); `cmp r3,#0`; `beq`; `bl 0x40007D80` (recomputed) skips iff 0 |
| **`0x40E48C30`** | 4 B | result `[base+0x24]` | `0x400073D0 streq r3,[r4,#0x24]` (`05843024`); bootm pool `0x40003424 = 0x40E48C30`; `1` iff gate≠0 and release returned 0 |
| **`0x40E48D20`** | 4 B | blob A ACTLR `[0x40E48C60+0xC0]` | pool `0x40007FA8 = 0x40E48C60`; `0x40007F60 ldr r3,[r3,#0xC0]` (`E59330C0`); `0x40007F64 mcr p15,0,r3,c1,c0,1` (`EE013F30`) |
| **`0x40E48D58`** | **1 B** | state byte | literal `0x400085C4 = 0x40E48D58`; state dispatch table; **read as a byte** (state `1` is shared storage, not unique B evidence by itself) |
| **`0x5FC04000`** | 4 B | shared AMP mailbox | globals `[0x40D5DC40]=0xFC`, `[0x40D5DC44]=0x100` (APP words); `((0xFC+0x100)<<20)+0x40000000+0x4000` |
| **`0x5FC041B0`** | 4 B | blob B ACTLR `[0x5FC04100+0xB0]` | blob B base `+0x4100 = 0x5FC04100`; `0x4000835C ldr r3,[r4,#0xB0]` (`E59430B0`); `0x40008360 mcr ACTLR` (`EE013F30`) |

Gate writer / blob producers are **UNKNOWN** (no held writer found;
scoped negative, T-419 §3.2) — the live values must be read. Optional
corroboration (not required, also LAST, separate buffer):
blob A entry `[0x40E48C60+0x10]`, blob B entry `[0x5FC04100]`.

### 2.2 Payload spec (H12-class one-shot read vehicle)

**Vehicle class (CONFIRMED, unedited here).** The validated H12 hook
delivery (`+0x890` FreeNode `blx`, or k=1 `0x124A` zero-pop) executing a
T-367-style table-driven one-shot reader: **callee** (preserve
`r4–r11`, `sp`, return via `lr`); **counter guard before `cpsid`**
(`n==2` no-op touching no CP15/table word); CPSR save + IRQ/FIQ mask;
**MMU pins** (`TTBR0 0x3F00404A` whole-word, `TTBCR 0x21`, `DACR 1`,
**L1 full-word** `0x40E15406` / `0x5FC15406` checks, base included);
**layout-B budgets** (code from `0x40E4EF10`, output at `0x40E4EB00`,
~0x200 B code / 0x160 B output per round); **never write window
`[0x000,0x400)`** (COLDDATA); **hook RMW restore + verify before
reseat**; **NOTHING-COPIED sentinel** (driver pre-fills output with a
non-zero sentinel; sentinel-intact ⇒ ANOMALY, never zeros).

**Leg read sequence (unconditional — the payload never decides the
branch).** Six reads, in order gate → result → blob A → state (1 B) →
mailbox → blob B, each `len ≤ 4` with `len` honored exactly (the 1 B
state read must not overshoot into the next word). Output layout
(**separate buffer from the §10 sweep buffer** so a hang here cannot
precede or destroy §10 evidence): six result words + count/magic/state
words (battery/sentinel discipline as T-367). Any descriptor/MMU pin
mismatch ⇒ refusal code, **no further read**, CPSR restore, tail-call.

**Session order (the leg is LAST).** Composed session order:
**R0 baseline → R1..Rn sweep → R-final (context/neighbours) →
restore/verify → GO/NO-GO leg (six addresses, separate buffer) →
final stability double-read.** The critic's F4 rule — *run any risky
read LAST* — is applied even though no faulting read is expected on
the held map: the leg's fault (if the gap appeared) can then only
destroy the leg's own harvested six words, never the §10 evidence
already captured. A leg hang is a **defined abort** (power cycle;
hook cleared by reboot; register/sweep data already harvested as
per-round captures with their own sentinel state).

**Fault-as-fault discipline.** A fault is a fault, **never evidence of
absence**: a faulted leg read is reported as `FAULT / probe-failed /
INCONCLUSIVE`, **not** as `SMP=0`, **not** as `SCU-off`, **not** as
branch evidence. The fork after a fault is the same as after an
ambiguous read: **P2** (see §2.5), still open. The payload records the
faulting VA and the pre-fault sentinel state.

### 2.3 Interpretation table (folded in — T-419 §3.6, B6-corrected)

**Quiescent-snapshot assumption (B6).** The six reads are a **point-in-time
snapshot**, not atomic. The session takes it when the **boot is
quiesced and the update flow is not mid-flight** (CPU1 parked, no
`0x20B`/`0x208` post or ack-poll in flight, no menu staging). The
interpretation below **assumes that timing**; an in-flight transient
mid-read can produce a stale/contradictory mix and must be treated as
AMBIGUOUS, never forced to a row.

**Usage precedence (B6 fix — Row 5 FIRST).** Apply **Row 5 before Rows
1–2**: Rows 1 (`result==1` → A) and 2 (`mailbox==0x308` → B) **overlap**
at both-markers (`result==1 & mailbox==0x308` satisfies both); adding rows
in printed order without this precedence would misclassify that state as
A (or B). The numbered list below states the *labels*; the *application
order* is: check Row 5's explicit AMBIGUOUS gates **first**, then Rows
1–4. Record **all six raw words** verbatim in the session log regardless
of the label.

| # | Six-word pattern | Label | CPU1 `ACTLR` provenance |
|---|---|---|---|
| **5 first** | **impossible/corrupt gates, checked first:** both markers (`result==1` **and** `mailbox==0x308`); **`gate==0 & result==1`** (impossible under the static model — `result==1` requires gate≠0 at write time; **never infer NORMAL from it**); **`result∉{0,1}`** (corrupt/uninitialized word unwritable by the held code); any mailbox value other than `0x308` is not B evidence (the mailbox is a reused protocol word; the executable rule is: **any non-`0x308` mailbox = no B**) | **AMBIGUOUS** | **no inference** — record raw, NO-GO (see §2.4). Neither impossible state may fall through to a default row |
| 1 | **`result == 1`** (and not Row-5) | **RESTORE-A** (ack path completed; gate≠0 and release returned 0, no-timeout poll saw `0x30B`) | live value at **`[0x40E48D20]`** (read in the same session); inspect **bit 6** |
| 2 | **`mailbox == 0x308`** (and not Row-5) | **RESTORE-B** (B writes `0x308` at `0x400082E0` before its CP15 restore) | live value at **`[0x5FC041B0]`**; inspect **bit 6** |
| 3 | **`gate != 0` and `result == 0`**, no B marker | **RELEASE-FAILED** (loader failure or zero blob entry; once `0x20B` is posted the poll has no timeout and can only return 0) | none — check B markers only; no restore proven |
| 4 | **`gate == 0` and `result == 0`**, no B marker | **NORMAL** (restore A skipped by the gate) | **static** `ACTLR=0x6040` (`SMP=1`) from the normal activation helper at `0x40001440` — a static normal-path fact, **not** a CPU0-read CPU1 `ACTLR` |

Non-evidence rules (pre-declared to prevent the F3 misread): **`state
== 1` alone never implies RESTORE-B** (shared boot-state storage;
mailbox `0x308` is the direct marker). **Mailbox reuse is named**: the
mailbox word serves normal boot (`0x200/0x201/0x202/0x302/…`) and can
overwrite `0x308`/`0x30B` after the branch; a later write can stale
either marker, and no held code clears the gate/result fields. If the
mailbox has been overwritten since boot, B can be missed — that
failure mode degrades to rows 3/4, never to a false A. Restoration
proof boundary (carried from T-419): result=1 proves the release poll
observed `0x30B`, written by restore A **before** its CP15 restore;
the ACTLR inference assumes the restore sequence completes as written.

### 2.4 Go rule (per the A7's own semantics — DDI0464F)

**There is no SCU bit to read.** On the Cortex-A7, DDI0464F §2.5/§2.5.1:
SMP bring-up is **`ACTLR.SMP=1` + data-cache enable per core**; Table
4-60 (§4.3.31): bit 6 `SMP` **enables coherent requests** (SMP mode;
`0` disables — loads to cacheable memory are not cached, certain
Load-Exclusive forms precise-abort; must be set before caches/MMU,
only cleared during power-down); §7.2: the SCU is ACE/L2 coherency
logic with **no software register map**; §8.2.1: `PERIPHBASE+0x0000`
Reserved; CBAR is the **GIC base**. `0x6040` = bit 6 = 1, bits
[14:13] (`L1PCTL`) = `0b11`, all else 0.

> **GO iff** the live CPU1 `ACTLR`'s **bit 6 = 1** (provenance from the
> §2.3 table: live blob field for A/B, static `0x6040` for NORMAL) **AND**
> CPU0's `ACTLR` bit 6 = 1 (measured `0x6040`) **AND** the target
> mapping is **cacheable and shareable** (T-417/T-416: CPU0 Linux window
> Normal WB-WA `S=1`, CPU1 lowmem `writealloc` `S=1`) **AND** caches are
> enabled. **NO-GO otherwise** (any bit 6 = 0; non-shareable/non-cacheable/
> Device target; or AMBIGUOUS/FAULT — record raw, NO-GO).

`ACTLR.SMP=1` alone does not make non-shareable, non-cacheable or Device
memory coherent. The branch evidence (the six words) **settles the live
ACTLR's provenance**; the live field value itself (A/B) must be read and
bit 6 inspected — never assumed `0x6040`. Harness E4 models the rule
(Both-cores × attributes × ambiguity); E3 models the table including
the bit-6 inspection and the both-markers ambiguity.

### 2.5 P2's status (fallback, named — not designed here)

The live CPU1-visibility proof (**P2** — a branch-independent
end-to-end proof that a CPU0-written, PoC-cleaned byte is observed by
CPU1) **remains the heavier DECISIVE alternative**. It is the fallback
if the branch facts leave the go rule unsatisfied (AMBIGUOUS or FAULT
in §2.3/§2.4). **It is not designed here beyond its naming and its risk
class:** P2 is a **write-class Tier-3** (Linux-memory write + a
later CPU1 observation through the real verify path), requiring its
own design → emulation → validation → critique → go cycle if ever
needed. No P2 payload, output layout, or read sequence is specified
in this task. (P3 — a CPU1 agent path — was correctly not recommended
by T-418: no CPU1 agent path is held.)

### 2.6 Session constraints (watchdog, auto-off, CodeSentry)

| Constraint (critic N2/N3, T-417 §9 carry) | Design consequence for this ONE session |
|---|---|
| **Watchdog / sweep duration.** A 124 MiB in-payload sweep at payload speed is bounded in rounds with a resume index; watchdog timing for the sweep remains **unmodeled** (T-417 §9) — record per-round wall-clock (host timestamps) in the session log; total session budget is **auto-off bounded** (see below). Per-round timeout aborts to the next resume rather than hanging the driver. | Log start/end + per-round timestamps; cap the sweep at the driver-precomputed round list (no blind extension); pause-for-owner if the budget would exceed, never auto-extend. |
| **Auto-power-off (owner 2026-12-13, 1 min concern).** The auto-off countdown **does not touch the scan** (N3), but the bounded window still binds the sitting: keep PTP/USB traffic active so idle never accumulates, owner at the camera throughout, abort the session (hook restored) rather than idle-wait. | Record the countdown state at session start; continuous-driver pacing; total sitting wall-clock pre-declared in the session card. |
| **Swap→unplug→menu-install window** (must beat auto-off/eviction, T-417 F7) | **Noted here for the future swap leg's card, not this ask** (N3). This ONE session captures state only; it does not start any install window. |
| **CodeSentry / fence.** Linux-data reads lie **outside** the APP fence `[0x40001820,0x40D5EFD0)` (T-413 §4.4); no CodeSentry event is expected for Linux/branch reads. Record the fence scope in the session log; a fault is handled by §2.2, not treated as a Sentry signal. | Fence scope logged; no inference from absence of a Sentry event. |
| **`.brn` / hooks / restoration.** Pre-flight `.brn` guard + C-3 re-guard, day-of card attestation (`EnablePTPAP.txt` at root, no `.brn` of any name), hook RMW restore + verify every round, drivers fail-closed, `SESSION_APPROVED` set by the lead only for this session's plan. | As T-417 §10; leg reuses the same restoration (separate output buffer does not change the hook discipline). |

### 2.7 Failure / abort table (leg)

| Failure | Effect | Recovery |
|---|---|---|
| Descr/MMU pin mismatch or refusal code | No six-word read; ANOMALY | Abort session; no write occurred |
| `NOTHING-COPIED` sentinel intact | No data copied (the m4c X113 class) | ANOMALY; never zeros; abort |
| Leg fault (hypothetical on held map: all six are PL1 RW) | Hook hangs; §10 evidence already harvested | **Power cycle** (hook cleared by reboot); record as **INCONCLUSIVE**, never as negative; P2 still open |
| AMBIGUOUS (§2.3 row 5) | Raw recorded, NO-GO | P2 fallback (§2.5), not a re-read in the same sitting |

## 3. Part 2 — T-417 amendments (critic F2/F6/F7, as a delta)

The T-417 design (`67888a8`, validated PASS @ `6f8161d`) is **amended**
by the delta below (reference lines, not a rewrite; the lead applies
the delta to the §5/§10 text in the session card). Each delta carries
its critic citation. **The "settles everything" / "no further scanning"
claim is removed** (replaced by the re-verify rule) — the quoted phrase
appears in the amended text only as the *removed/does-not-hold* form.
R-final.b is **demoted to confirmatory** (the VAs are not fixed in
advance; sweep hits supply the functional PAs de facto; residency/LRU
is not promised as go-critical proof). The heap classification rules
are declared below. The read-only wording is made precise. The
both-layer deviation is labeled as a design decision. The probe
recommendation is labeled as the analyst's/lead's with P2 alive.

### 3.1 Delta to T-417 §5 ("one session settles everything")

**Delete:** §5's "the swap go (a later session) needs no further scanning."
**Insert (replacement paragraph):**

> The one-session scan captures **all §10-listed facts** — the key
> page's physical address / `L1` index / residency class, the
> fragment-cache state, the neighboring structures. It does **not**
> settle the swap: PAs, `L1` indices and residency are **per-boot
> volatile**, so the **future swap session RE-VERIFIES its own
> per-boot-volatile PAs in-session** — an in-payload re-locate or
> re-verify of **both** copies (page-cache copy and fragment span)
> against the scan-captured PAs before any remap. A stale PA fails
> closed (safe refusal) but wastes the swap session and invites a
> blind re-scan under pressure; the re-verify requirement closes
> that gap. The "settles everything" framing overstates what one
> boot's reads can close and is removed for the reasons above.

### 3.2 Delta to T-417 §10 (session card)

**(a) R-final.b demoted to confirmatory.** The targeted pointer reads
(`msblk+0x10` fragment-cache array, inode-mapping flags, zone/mount
diagnostics) name **no fixed VAs in advance** (validator W6 item 2,
carried unchanged); the working PAs come from the sweep hits de facto.
R-final.b is therefore **confirmatory only** — it corroborates the
sweep-derived residency class and is **not a go-critical proof**.
The swap go rests on the sweep-derived hit PAs plus the swap-session
re-verify (§3.1), not on a promised residency/LRU pointer proof.

**(b) Heap hit classification declared (critic F6).** Pre-declared
before the session; the sweep reports **all** hits but classifies by
surroundings, and only `PAGE`/`FRAGMENT` hits are swap targets:

| Hit class | Classification rules (pre-declared) |
|---|---|
| **PAGE** (page-cache copy) | 451 B at offset 0 of one 4 KiB page; surroundings are page-cache metadata, **not** the 130 KiB fragment-continuation |
| **FRAGMENT** (fragment-cache copy) | 451 B at fragment offset 86846 inside a 130,658 B plaintext block of fragment-0 contents (64-file surroundings); preceding 64 B / extent consistent with a 128 KiB decompressed block |
| **HEAP (stale — excluded)** | freed 1 MiB heap buffer retains the PEM bytes after each verify (T-416 copy #6). Surroundings are allocator/freelist content, neither page-cache nor fragment headers. **HEAP hits are recorded, never selected** as swap targets; a session whose only hits are HEAP is an abort (inconclusive scan) |
| **OTHER/UNKNOWN** | recorded and never selected; >4 total hits or any OTHER hit with no PAGE+FRAGMENT pair → abort (ambiguous) |

**(c) "Read-only" wording made precise (critic F7a).** Insert verbatim:

> The session writes only the vehicle hook slot + output buffer
> (proven H12 mechanics), reads only otherwise, and restores/verifies
> every round. "Read-only" in this ask means **no Linux / APP / flash
> writes**, not "no writes at all".

**(d) Both-layer deviation labeled (critic F7b).** Insert verbatim
(in the delivery summary and §5): the owner's original sketch was **page-only**;
the design's **both-layer** choice (page + fragment) is a **design
decision with its justification** (T-416 F1: a page-only swap is reverted
by eviction, because the fragment cache re-serves the original; both-layer
is required for any durable window).

**(e) Recommendation labeled (critic F7c).** The combined ask (§4) is
the **analyst's/lead's recommendation, with P2 alive**. The owner chose
the *route* (key-swap), not the *probe*; the six-address leg is the
analyst's recommended gate, not the owner's instruction.

**(f) N4 line (validator §13.7 wording residual).** After §4's straddler
sentence, append verbatim: **no two-section fallback is used** — a
straddling fragment span aborts pre-write; the design never splits the
451 B span across two remapped sections.

### 3.3 Critic F2/F6/F7 — point-by-point application

| Critic | Applied in |
|---|---|
| **F2** "settles everything" overclaim | §3.1 replacement paragraph (claim removed; swap-session re-verifies PAs in-session); §3.2(a) R-final.b demoted to **confirmatory** (sweep hits supply functional PAs de facto; no residency/LRU go-critical proof promised); reworded ask in §4 ("captures all §10-listed facts; the swap session re-verifies PAs in-session") |
| **F6** heap/stale-copy false positive | §3.2(b) classification table with HEAP-exclusion (stale heap copies recorded, never selected) |
| **F7** wording (a/b/c) | §3.2(c) precise read-only sentence; §3.2(d) both-layer deviation labeled as a decision with justification; §3.2(e) recommendation labeled analyst's/lead's with P2 alive; §3.2(f) N4 no-two-section line |

## 4. Part 3 — the composed one-session Tier-3 ask (for re-critique)

**The ask (one sitting, nothing armed afterward, no writes).** The owner
is asked for **ONE owner-gated, read-only Tier-3 session** comprising:

1. **The validated §10 scan** (T-417 `67888a8`, revalidated PASS @
   `6f8161d`): the key page's PA / `L1` index / residency class, the
   fragment-cache state, the neighboring structures (with the §3.2 amendments
   applied — R-final.b confirmatory, heap classification, precise
   read-only wording);
2. **The designed go/no-go leg** (§2 above): the **six-address read**
   (`0x40E48C2C`, `0x40E48C30`, `0x40E48D20`, `0x40E48D58` (1 B),
   `0x5FC04000`, `0x5FC041B0`) in a **separate buffer, LAST** after
   restore/verify, interpreted by the §2.3 table and the §2.4 go rule.

**What the ask licenses, and what it does not.** The ask **licenses the
SCAN** and **settles the GO/NO-GO** (SMP-on go, SMP-off no-go,
ambiguous/inconclusive → P2), and **licenses nothing else**: no
descriptor write, no key write, no remap, no flash, no arming during
normal use, nothing left armed after the session (hook restored and
verified every round; nothing persists except the host-verified log).
The ask states in the owner summary verbatim: *"This ONE session
captures all §10-listed facts plus the six-address branch evidence
(gate/result/blob-A/state/mailbox/blob-B, last, separate buffer; live
CPU1 ACTLR bit 6 decides go/no-go per the A7 rule — no SCU bit exists).
The swap session would re-verify its per-boot-volatile PAs in-session.
It licenses the SCAN and settles the GO/NO-GO; it licenses nothing
else."*

The ask's Tier-3 gates: owner's explicit go (exact payload/driver
hashes pinned per the go-pinning rule; a camera-side change voids the
go), day-of card-state attestation (no `.brn` of any name;
`EnablePTPAP.txt` at root), owner at the camera, pre-flight `.brn`
guard + C-3 re-guard, `SESSION_APPROVED` set by the lead only for this
session's plan, fail-closed drivers, nothing armed afterward.

## 5. Critic F1–F7 — point-by-point answers

| Critic | Answer |
|---|---|
| **F1** P1 undisigned/unvalidated laundering | **Withdrawn, not completed.** P1 (CBAR→PERIPHBASE→SCU) is DEAD for the A7 (T-418 `44da578` + Failure X118 + T-419 G1 + DDI0464F: no external SCU registers, `+0x0000` Reserved, CBAR is GIC). The six-address leg (§2) takes its place as a **designed + emulated** Tier-0 spec in this document; it requires the same independent validation → re-critique cycle before it rides along, and is **not** presented co-equal with the validated §10 scan until that cycle lands. T-418 is cited as **analyst verdict, not validated** wherever its history is mentioned. |
| **F2** "settles everything" overclaim | Answered by the §3 delta: the claim is **removed**, the swap session **re-verifies** PAs in-session, and R-final.b is **confirmatory** (sweep hits supply the functional PAs). |
| **F3** P1-positive misread under fastboot | **Mooted by P1's death** and closed by the branch-conditioned go rule: the six-word table (§2.3) conditions SMP on **which branch ran** (A/B/normal/failed) and inspects the **live** blob field's bit 6; P1-positive no longer exists. |
| **F4** P1 risk understated / ordering missing | The six addresses are all **PL1 RW with no fault expected** on the held map, but fault-as-fault is designed anyway: leg **LAST**, **separate output buffer**, **hang abort entry** (power cycle; hook cleared by reboot; §10 data harvested), **fault ≠ negative** (INCONCLUSIVE, P2 still open). |
| **F5** P2 buried / SCU-programmer paradox / cheaper offline step | Fork presented honestly: **six-address gate → P2 if inconclusive** (P2 named §2.5 as the heavier DECISIVE write-class fallback, not designed beyond naming/risk). The paradox is stated plainly as history (a positive P1 would have implied an unheld programmer — now moot). The cheaper offline step was **executed** (T-419 G1: zero SCU-window stores; 6-address branch evidence) before any Tier-3 ask. |
| **F6** heap classification missing | Answered by §3.2(b): page-vs-fragment-vs-heap rules declared, heap excluded. |
| **F7** decision-boundary wording | Answered by §3.2(c)–(e): precise read-only sentence, both-layer deviation labeled, recommendation labeled. |

Notes N1–N4: **N1** (A7 register-map sourcing) is **moot/superseded** —
the P1 map is dead; the DDI0464F "no register map" fact (T-418 §8) is the
sourcing. **N2/N3** (watchdog/auto-off) are embodied in §2.6 and the
session card. **N4** (`no two-section fallback is used`) is carried as
§3.2(f).

## 6. Emulation harness — what was proven, with counts

`scripts/patches/t420_emulation.py` — stdlib + `xhalf` + Capstone.
**75 PASS lines (74 meaningful E-blocks + regression gate; 3 vacuous
placeholders removed per E4; nested 65/65), all PASS, exit 0**
(SHA `61fdd0dc…`; T-420 PASS lines carry no key bytes). It **re-derives**
the six addresses from APP bytes (own decoder + Capstone), re-derives L1
readability from the held capture, models the §2.3 table (Row-5-first +
explicit AMBIGUOUS rows) and the §2.4 go rule, and checks the §3
amendments exist as specified text. Every compare/load-selected
branch carries an address/base mutant that must fail:

| Block | What it proves | Mutants that bit |
|---|---|---|
| **E1** re-derivation (25 meaningful) | pool literals, load/store words, BL target, DRAM-global arithmetic, full six-set (1 vacuous removed per E4) | gate `+0x24`, blob `+0xB0`, global `0xFD`, pool `+4` |
| **E2** L1 readability (13) | `0x40E15406`/`0x5FC15406` full-word, section/AP001/XN0 decode under `AFE=1` (**PL1 RW / PL0 no access**), containment | neighbour idx, Linux-RO desc, `0x1D406` RO control |
| **E3** interpretation (17 meaningful) | Row-5-first precedence, both-markers/gate=0&result=1/result∉{0,1} → AMBIGUOUS, A/B/NORMAL/FAILED rows, state≠B, `0x30B`≠B, wrong-field (1 vacuous removed per E4) | row-order mutant (rows 1/4 overlap), explicit-AMBIGUOUS gates, blob field swap (A vs B SMP) |
| **E4** go rule (7 meaningful) | both-cores + shareable/cacheable, no-SCU arm, `0x6040` bit 6 (1 vacuous removed per E4) | `0x6000` SMP=0 |
| **E5** fault discipline + order (5) | R0→sweep→Rfinal→RESTORE→GONOGO→DOUBLEREAD as executed; leg LAST among new-address reads; fault → INCONCLUSIVE never negative | fault==SMP0 misjudgment |
| **E6** amendment predicates (8) | §3 deltas' required commitments present (re-verify, confirmatory, heap classification, both-layer decision, precise read-only, P2 fallback, two-section line, settles removed) | missing-commitment would fail |
| **REGRESSION** (1) | T-417 harness still 65/65 PASS | — |

> The harness proves the **models and the byte derivations**, not the
> camera. It does not prove TLB/MMU behaviour on silicon, CodeSentry
> masking, watchdog timing, CPU1 snooping, or the live branch — those
> are the residual UNKNOWNs the session amends (the six live values
> are **UNKNOWN** until read).

## 7. Handoff and result

**Single best next experiment (offline, smallest):** independent
validation of this design — re-derive the six addresses from the APP
bytes with fresh address/base mutants (gate `+0x24`, blob `+0xB0`,
global `0xFD`, pool `+4`) and re-run E1–E5's interpretation/go-rule
models on an independent decoder, plus the T-417 regression gate. It
settles whether the composed one-session ask (§4) may proceed to the
re-critique with the six-address leg on the same footing as the
validated §10 scan.

**Result: PASS (leg designed + amended + harness green) /
INCONCLUSIVE (live).** The go/no-go leg is designed with its
precedence-corrected interpretation table and go rule (+ B5 AP gloss
and B6 quiescent-snapshot fixes); the T-417 amendments are applied as
a delta (§3); the composed ask (§4) is stated. Live readiness depends
on the six live values (branch UNKNOWN until read), the future
validation + re-critique, and the owner's Tier-3 go — none of which
this pass ran. **NO BUILD:** no payload bytes, no update image,
nothing deployed were produced; `tests/` write-denial deviation is N/A
(harness lives at `scripts/patches/t420_emulation.py`,
SHA `61fdd0dc…`; the T-417 harness is unchanged as the regression gate).

*Offline, read-only. Report defects; do not fix. The lead owns
canonical grades and the Linear record.*

