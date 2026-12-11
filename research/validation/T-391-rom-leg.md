# T-391 — ROM-leg completion of the executed verifier (companion to the T-377 flash-readiness review)

**Task:** T-391 (Linear `XHF-627`), independent-validator. **Date:** 2026-12-11.
**Mode:** offline, read-only; no decompression beyond the already-hold
readbacks; no camera/USB; no Linear write; no modification of existing
files. The lead records. Readiness is restated below.

**Question:** does modelling the ROM services from the held PA-0 readback
close the flash-readiness review's INCONCLUSIVE boot verdict?

**Answer: the ROM reads are held (code yes, device state no); the verdict
stays INCONCLUSIVE.** This report records that feasibility step, the service
decode, and the honest bound.

---

## 1. Artifact provenance — the readback is located and verified

- `firmware/extracted/t326-pa0-readback-2026-12-05.bin` — **20,128 B**
  ([0x160,0x5000)), SHA `cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf`.
- `firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin` — **45,056 B**
  ([0x5000,0x10000)), SHA `94aafee6f81ee6ac45fb511c29b79da4b2b58ad3411d0937659bdcc3e3e2212e`.
- `firmware/extracted/pa0-page-composed-2026-12-05.bin` — **65,536 B**,
  SHA `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211`.

All three sizes/SHAs re-verified here against the checkpoint-3 record
(`tests/checkpoint3-validation.py` pins); they hold
`0x00004E34` in the low window (T-326's m4c2 vehicle, 58 owner-gated rounds
per Finding F111's record). The artifact-hunt step succeeds: **no
substitute was improvised.**

## 2. Service decode (held PA-0 bytes, own capstone)

- **0x4E34 (the reach leg):** `push {r4–r8,sb,sl,fp,lr}; mov fp,r3; ldr
  r3,=pool` (pool `@0x5034 = 0x3F00C514`, the driver struct);
  descriptor reads `[r3,#0x20]` / `[r3,#0x1C]` (device RAM at
  `0x3F00C530/0x3F00C534`); call-arg reads `[fp,#0x20]`, `[fp,#0x18]`,
  `[fp,#0x14]`; `lsr r6, … #9`, boundary multiply/compare — a
  **descriptor-read + boundary-math reader** returning values derived from
  those words.
- **0x4D78 (sibling):** `ldr r5,[r3,#0x1C]; ldr r8,[r3,#0x24]; … blx r8` —
  an indirect dispatch through the same struct (`0x3F00C514` again), the
  prior work's "vtable" note.
- **0x5040+ (continuation):** present in the hi window; the `0x5018/0x5028`
  span decodes as continuation/epilogue code of the same family.

**Semantics:** the services are block/region readers that compute their
return from the **device descriptor struct `0x3F00C514`** (function
pointers + NAND-type descriptors read at call time) and from block-range
args. The APP verifier's `blx ip = 0x4E34` return therefore feeds the
`cmp r0,r1`-ward path (`0x400004D4`) and then the `0x88888888`/`0x8E05`
compares. **The descriptors at `0x3F00C530/0x3F00C534` are device RAM
state, not image bytes** — no held image supplies them.

## 3. Executed model extension (same discipline)

`tests/t391_rom_model.py` re-runs the unchanged
`tests/t377_verifier_emulation.py` (the APP's own code, captured NAND
header): **stock == candidate** on every image-driven leg, **including the
summed leg** (negative control bites: in-range flipped byte moves the
ROM-entry accumulator `0xDEFaf5 → 0xDEFBA2`). Modeling the ROM legs from
held bytes dead-ends at their descriptor words — exactly where the review
named the residual. The honest bound is therefore unchanged: **the final
accept/reject depends on ROM returns driven by device descriptor state
that these images cannot supply.**

## 4. Re-stated readiness (candidate `4f99be99…`)

**Still NOT READY** — the boot verdict stays **INCONCLUSIVE** (ROM-dominated),
for the same reason; the T-377 executed-model corrections (loop entered;
range `[0x40020000,0x40040000)`; equality + biting control) stand as the
evidence for the image side. **What would close it, exactly:** (i) a held
model of the `0x4E34` descriptors over the same captured state (or
on-device evidence that the installed candidate passes with those
descriptors — the same header state per the review's note); the
plan gates (owner hand check; version-comparison task) are unaffected.
The updater's flash-time recomputation of the authoritative header
checksum (T-339 op 3/4 evidence) is the reason this remains a *dependency*
rather than a known-fatal: the flashed bytes' checksums are computed from
the media as flashed — but proving that covers the edit region is itself
part of (i).

*Offline, read-only. Report defects; do not fix. The lead owns canonical grades and the Linear record.*
