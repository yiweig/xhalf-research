# The strap-block read — the session plan (T-300 when approved; PREPARED, NOT RUN)

Prepared 2026-12-03 per the owner's direction (after T-297/T-298, and T-299 +
its validation @ 4b13f1f). **Nothing in this plan has run; nothing is armed; no
live round is authorized by this document.** **AMENDED + THE GO ACTIVE (the owner, 2026-12-03):** round 1 narrowed to
[0x10004054,0x10004058) + [0x100040B4,0x100040C4) — the COMPLETE first-stage
in-block read set (no other in-block offset is read by the held first stage),
width-matched — and round 2 to [0x10001300,0x10001308); §2's per-field
trustworthiness corrected (0x10001300 = the handoff write; the 0x10004054
masked bits = the boot RMW); the native load widths recorded and the reads
width-matched; **the card attestation received** ("I attest the card root is
.brn-free", the owner, 2026-12-03); RawCBoot stays ON HOLD. **Corrected again before the build finalizes (the
owner, 2026-12-03):** round 1a = ONE LDRH at 0x10004054 only (0x10004056
dropped — no held code reads it); round 2 covers BOTH 0x10001300 and
0x10001304 (the gate reads 0x1304 too) — **the final tweak: 0x10001304 is
read with its native LDRB (the gate's wait-loop width), not a word — every
read in the session is now width-matched to its native access.** The tooling build (§4) is the
offline work now in progress; the session (§5) still requires the owner's
explicit session go on the day.

## 1. The objective

Two bounded, read-only memory reads at the APP's steady state, using the
proven k1 memread round class, banking the cold-boot strap configuration:

1. Round 1 — the strap words, WIDTH-MATCHED to the first stage's native
   accesses (the amended shape):
   - **[0x10004054, 0x10004056)** read as **1 × LDRH** — the native halfword
     (the accessor `0x4006B194` and the `0x4006B1A4` RMW both use LDRH). The
     second halfword 0x10004056 is DROPPED — no held code reads it (the
     owner's correction; T-297/T-299's site tables name no +0x56 access,
     and the targeted offset scan agrees).
   - **[0x100040B4, 0x100040C4)** read as **16 × LDRB** — every first-stage
     read in this range is a byte load: the strap byte +0xB4, the key-gate
     descriptor +0xB5..B8, the strap filename +0xB9..C3.
   The complete first-stage read census of [0x10004000,0x10004100) is exactly
   these offsets (T-297's site tables: the decision's accessor +0x54; the
   strap/descriptor bytes +0xB4..B8; the path build +0xB9..C3; the only
   in-block held write is the +0x54 RMW) — **no other in-block offset is read**.
2. Round 2 — both gate words, each at its native width: **0x10001300** read
   as **1 × LDR** (the writers' word STR width — the gate's written value)
   and **0x10001304** read as **1 × LDRB** (the gate's own wait-loop width,
   `ldrb [0x10001000,#0x304]` at 0x4000021C — the auth input).

Both reads are volatile (RAM reads through the resident L1[0x100] mapping);
nothing is written to the camera; the session ends with the camera stock (the
standard restore+verify per round).

## 2. The safety basis (validated: T-299 @ c0fdd89 + the validation @ 4b13f1f, 79/0)

- **The mapping:** L1[0x100] = 0x10010417 — Shareable Device, XN/PXN, AP=001,
  PL1-readable, non-speculative (the F99/§41 decode, field-decoded and
  confirmed by the independent validation). The reads execute at PL1 in the
  measured hook context.
- **The no-new-risk test passes:** the running firmware itself reads
  0x10004054 routinely (4 APP sites; 26 direct-BL callers + 3 indirect, the
  bit table verified at every site). ZERO APP/kernel accesses exist for
  0x10001300 and [0x100040B4,0x100040C4) — but those bytes are
  unheld-populated and NEVER rewritten by any held store after boot (the
  T-299 byte map, byte-exact under the validator's independent resolver):
  the strap bytes [0x100040B4,0x100040C4) are unheld-populated and NEVER
  rewritten by any held store — a live read IS their cold-boot value.
- **The per-field trustworthiness (corrected per the owner's amendment):**
  **0x10001300 is NOT a cold value — it is OVERWRITTEN AT THE BOOT HANDOFF**
  (the loader stub's gate, dest == 0x40000000, writes 0x88888888 on an auth
  pass; the APP's own copy writes 0x12345678) — the read shows the LAST GATE
  WRITE, which decodes WHICH gate ran and THAT the auth passed. **The
  0x10004054 bits [6:4] (and the other RMW-mask bits) are rewritten at
  boot** by the 0x4006B1A4 RMW (masks 0x70/0x82/0x0C/0x04 across its 4
  callers): the read shows the POST-RMW value for the masked bits; the
  unmasked bits are the pre-RMW state.
- **The width note (final, per the owner's tweak):** every read is
  WIDTH-MATCHED to its native access — LDRH at +0x54 (the halfword only;
  0x10004056 dropped, no held reader), LDRB at +0xB4..C4, word LDR at
  0x10001300 (the writers' STR width), and LDRB at 0x10001304 (the gate's
  own wait-loop width). No read is wider than any native access to the same
  byte.
- **The hazard class** (the validation's wording): an address error into a
  live NAND/system register — not the mapping. Mitigations: exact-range
  admission (the variant refuses every src outside the two declared ranges,
  fail-closed, the refusal path reachable and emulated) and single-register
  LDR-only loads (Device memory forbids LDM/LDRD; the memread image class is
  already LDR-only — verified, zero LDM/STM/LDRD words).
- **The standing `.brn` rule is enforced twice:** the driver's fail-closed
  pre-flight guard (committed @ 5df4f34, in force) + the owner's card-state
  attestation (§6) — the authoritative half. A power-on during a session that
  landed on the card path with a `.brn` present would flash; the guard and
  the attestation close that compound hazard.

## 3. The tooling: the m2s strap-mode variant (the smallest change)

The existing mode-2 image CANNOT be used as-is: its admission bounds src to
the F88-measured 64-KB window at 0x3F000000 (the payload's own guard; the
committed tool refuses the strap addresses — verified twice). The smallest
change, modeled on the existing T-288 m2w whitelist variant (which already
replaced the TTBR0/TTBCR/L2[0] pre-checks with a whitelist loop):

- A new SELECTABLE image variant (**m2s**), NOT the default: the whitelist
  loop with exactly FOUR width-tagged entries —
  (0x10004054, 2, LDRH), (0x100040B4, 16, LDRB), (0x10001300, 4, LDR), and
  (0x10001304, 1, LDRB) — refusing every other src, every other length,
  and every other width. Every read is width-matched to its native access.
- **No L2 pre-check** (the strap reads go through the resident L1[0x100]
  mapping; the 0x3F-window L2 machinery does not apply).
- The read loop inherited unchanged: single-register LDR per word.
- The same request/result block, counter, restore+verify, and read-back
  contract as the proven m2 rounds.

## 4. The gate pipeline (all OFFLINE, before any live arm — the standing §4 rule)

1. The m2s image built; its audit (a new t300 audit: the field-math
   extraction primary, capstone optional per the established environment
   rule).
2. The §4 instruction-level emulation at the live address (0x40E4EF10) for
   EVERY session request (the two strap reads) PLUS a non-matching one (an
   out-of-range src must refuse), with negative controls.
3. The build validation with the lineage pins moved in lockstep
   (TOOL/AUDIT/EMU/DRIVER as applicable).
4. The full battery green (the current 16 suites + the new members).
5. The independent validation pass on the variant (one validator).
6. The strap-read session driver: the t294 driver's round class + the `.brn`
   guard + round 0 (the m2 re-pin) + the two m2s rounds + the capture
   writing.

## 5. The session shape (the owner's go required; NOTHING runs before it)

- The exclusivity preconditions: quit Image Capture/Photos; `SIGTERM icdd`;
  the clientless idle check.
- The live driver under `.venv/bin/python -u -I` (pyusb); analysis under
  `python3 -I`.
- Round 0: the m2 re-pin (PASS required — the strict free-head contract,
  never pinned).
- Round 1a: (m2s, arg0 0x10004054, arg1 2 — read as 1×LDRH) — the boot-flags
  halfword; the read-back MATCH required; restore+verify.
- Round 1b: (m2s, arg0 0x100040B4, arg1 16 — read as 16×LDRB) — the key-gate
  descriptor + the strap filename; the read-back MATCH required;
  restore+verify.
- Round 2a: (m2s, arg0 0x10001300, arg1 4 — read as 1×LDR) — the gate
  value word; the read-back MATCH required; restore+verify.
- Round 2b: (m2s, arg0 0x10001304, arg1 1 — read as 1×LDRB) — the gate's
  own auth-input byte, at its native wait-loop width; the read-back MATCH
  required; restore+verify.
- The captures: `research/captures/t300-strap-block-<date>.txt` (the committed
  rendering; the `.bin` local-only, SHA-pinned in the record).
- The stops unchanged: any refusal or ANOMALY stops the session (the
  read-only recovery rule first, no writes); no blind retries; the stop is
  recorded and the owner decides.

## 6. The owner's pre-declared decode (committed BEFORE the session)

- **0x100040B9..C3 (the filename):** all-NUL/zero ⇒ the first stage takes the
  DEFAULT card name `D:\firmware.brn` (the `.brn` card-ISP class — the
  standing rule's reason), and the T-297 row-6 automatic volatile route is
  NOT live on this camera. A non-zero NUL-terminated 8+3 string ⇒ the strap
  name is LIVE — record it exactly; it is the decisive datum for the H13
  card-boot demonstration design (a known-good image under that name,
  non-`.brn`, entered via the key gate).
- **0x100040B4..B8 (the key-gate descriptor):** zero ⇒ no key gate (the boot
  callback registered unconditionally); non-zero ⇒ the key gate is ARMED (the
  button-state check active at cold boot).
- **0x10004054:** bit 7 ⇒ the card-path skip force; bits [6:4] the
  boot-source selector (the 0x4006B1A4 RMW's masks); bits 0/1/2/9 per the
  accessor census — each decoded against the T-299 bit table.
- **0x10001300 (the LAST GATE WRITE at the boot handoff — NOT a cold
  value):** 0x88888888 ⇒ the UPD's gate ran (the loader stub,
  dest == 0x40000000, the auth check passed); 0x12345678 ⇒ the APP's own
  gate copy ran (the same handoff semantics); 0x00000000 ⇒ no gate ever
  wrote — inconsistent with every measured boot reaching the APP (record and
  treat as an anomaly); ANY OTHER VALUE ⇒ record it and STOP (no
  interpretation beyond the record).
- **0x10001304 (the gate's own AUTH-INPUT byte — read at its native
  wait-loop width, LDRB):** unheld-populated and never written by any held
  store ⇒ the read IS its cold value. != 0 ⇒ the gate's auth arm 2 was
  satisfiable at boot; == 0 ⇒ the auth passed via the 0x10401D18[6] arm
  (or the gate never ran — cross-decode with the 0x10001300 case).
- **0x10004054 (split by the RMW masks):** the masked bits — [6:4] (the
  boot-source selector) and the 0x82/0x0C/0x04 mask bits — reflect the
  BOOT-TIME RMW writes; the unmasked bits are the pre-RMW state; bit 7 (read
  by the decision at 0x400009E0/E4) is decoded against the mask table — each
  bit's trustworthiness stated per the mask table.
- The rest of the block is banked raw; the interpretation follows the
  T-299 byte map (the trustworthy bytes vs the rewritten) and its
  validation.


> **Correction note (2026-12-04, per the owner's item-D direction; Failure F107 / XHF-521, upheld by
> T-310 XHF-526):** section 6's first bullet -- "all-NUL/zero => the first stage takes the DEFAULT
> card name `D:\firmware.brn` (the `.brn` card-ISP class -- the standing rule's reason)" -- carries
> the OVERTURNED routing model. With a blank strap name (this unit, T-300), the default file goes to
> the generic boot loader `0x4000F270`: a **volatile boot whose effects are UNKNOWN**, not the card
> ISP. The card-ISP route requires a strap-supplied name with a `.brn` extension and can reject a
> container after writing (F108 / XHF-522). The standing `.brn` rule is unchanged and remains
> stricter than either routing. Section 6's body is preserved unchanged as the historical record;
> the corrected decode follows under T-314 (XHF-530).

## 7. The risk class and the NOT-RUN status

Read-only; volatile; the proven round class; nothing persistent; nothing
armed after the session; the camera stock. **This plan is prepared only:**
the build (§4) + the session (§5) begin on the owner's go.
