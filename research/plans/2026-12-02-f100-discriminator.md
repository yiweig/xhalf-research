# The F100 discriminator round plan — PREPARED, NOT RUN (T-288; the go PENDING)

**Status:** prepared per the owner's 2026-12-02 direction ("Prepare the F100
discriminator round (bring me the plan for a go)"). Nothing has run. The camera
is stock; nothing is armed. **Zero card pops** — every round uses the zero-pop
trigger (formally validated T-286; live-proven 25/25 + the T-287 session's 11/11).

**The question:** read the loader's own record after a normal boot and decide
whether the APP loader (a) wrote the resident block on the measured boot — the
one PROVISIONAL edge in Finding F100. The **static pre-declaration is already
committed** (`2802245`): all four loader-record ranges ship as ZEROS in the APP
image, so the decision table below is fully pre-determined — no post-read
interpretation.

**The session (one connection, ~6 armed rounds, minutes):**
- **Round 0 — the re-pin (the ORIGINAL mode-2 image):** one window read
  (`src=0x3F006400, len=0x10`). The unchanged image's TTBR0/TTBCR/L2[0]
  pre-checks re-verify the boot state live, exactly as the 11 T-287 rounds did.
- **Rounds 1-5 — the whitelist variant (the NEW image, its own pin
  `55844b9f…`, the audit `tests/t288-m2w-image-audit.py` 37/37):** the loader's
  own record, exactly your four ranges, each chunk within a single range:
  `1: [0x40000AD0,+0x10)` the gate outputs AD0/AD4/AD8/ADC ·
  `2: [0x40000C40,+4)` the ADC snapshot word ·
  `3+4: [0x40000C80,+0x200)` the staged-window snapshot (two chunks) ·
  `5: [0x40000E80,+0x24)` the second snapshot.
  The variant does NOT widen the mode-2 range check — the whitelist loop and its
  table replace the freed window/TTBR/L2-check region IN PLACE (the image length
  unchanged at 424 B; every existing branch target valid by construction; the
  pass branch lands on the copy loop; exhausted → the 0xE1 refusal).
- **Every round:** the P0 `0x123A` strict free-head check (`saved_r1 ==
  free_head`), n==2, restore-verify, no blind retries. Same session rules as
  T-287 (the drain rule; quit Image Capture/Photos; `SIGTERM icdd`).

**The pre-declared decision table** (evaluated by the driver against
`research/disassembly/T-288-predecl.json`, printed before you see any raw bytes):
1. **runtime == static (all zeros) at all four ranges** ⇒ the loader's
   snapshot/gate did NOT run this boot ⇒ **(a) is NOT the measured-boot writer;
   the writer question REOPENS.**
2. **runtime differs AND the window snapshot parses as a descriptor whose
   +0xC/+0x14/+0x1C reproduce AD0/AD4/AD8 with AD4 ≠ 0** ⇒ the gate ran on a
   real header ⇒ **(a) CONFIRMED; T267-S1n flips.**
3. **runtime differs AND the window snapshot == the APP blob's first 0x200 bytes
   (sha `db7af8d5…`)** ⇒ **(b)** — the T-284 §5.3 loophole is real.
4. **Anything else** ⇒ **ANOMALY**; stop and record.

**Aborts:** any `0x1027` code ≠ `0x2001`; any verdict ≠ PASS; any n ≠ 2;
`saved_r1` ≠ the P0 free head; any restore-verify failure. A refusal
(REFUSED) is a clean outcome — no table write happened; record, do not retry.

**Driver:** `scripts/disassembly/t288_discriminator_session.py` — `--plan`
deterministic (the printout above); `--run` owner-gated. The capture:
`research/captures/f100-discriminator-2026-12-02.bin` (0x238 bytes) + SHA-256.

**NOT in this session:** the C' PA-0 read (a separate decision), any write
beyond the armed slot's transient state, any B3 register work.
