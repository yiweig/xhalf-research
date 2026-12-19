# The rescue-day readiness package — the T-465/T-466 reconciliation (the lead, 2026-12-18)

The two independent verification layers AGREE on every load-bearing claim and CORRECT each other's
edges. The merged verdict, for the owner's review before rescue day. THE HOLD STANDS — nothing here
opens the camera; the gear's arrival + the owner's go remain the gates.

## The verified command card (both layers, byte-for-byte)

```text
r l 0x40000b94 4          # expect: 00008e05  (the <size> is BYTES — reads exactly one word)
w l 0x40000b94 0x0000da0e # the width spec MUST be lowercase 'l' — 'w L ...' writes ONE BYTE
r l 0x40000b94 4          # expect: 0000da0e
j 0x40000200              # the preferred entry (the trampoline re-run; NOT a bare 0x40000338 jump)
```

**The traps, pinned (any one of them silently fails or kills the rescue):**
- The `0x` prefix is mandatory on `r`, `w`, `j` (base-0 parsing; unprefixed hex parses as decimal).
- `l` = 4 bytes; `w` = 2 (the width table is case-sensitive — the uppercase-`L` one-byte trap).
- `r`'s `<size>` is in BYTES (the handler's loop arithmetic — zero element ambiguity).
- `cpuwb` is the safe explicit flush if ever needed; **`cpuinv` must NEVER follow `w`** (fails safe, dead-ends the rescue); `cachef` is safe but unnecessary for a data word.
- **`loadfw` is STRUCK as a fallback (T-465's correction — both the notes and T-464 §4d were wrong):**
  `loadfw` (`0x5208`) reads the first `0x40000` bytes, checksums them, then calls the APP's own
  `+0x200` verifier INSIDE the command — it cannot cleanly reload-and-return; it would re-fail the
  same assert. **Avoid it.**
- `uartld` is a write primitive (not a reader); `usbld` is stateful and host-dependent — neither is
  part of the rescue.

## The state at the prompt (both layers)

- The failed verifier run writes ONLY its AD record `[0x40000AD0, 0xAE0)` plus stack — the header,
  the context, the range table, the expected word, the trampoline, and the APP body all intact.
- **The accept tail after `0x40000598` has NO second checksum or verifier gate** (both layers walked
  it independently; `0x6C4 b 0x724` skips `0x6C8..0x720`; `0x3F00E000..0x3F00E700` zeroed, not
  copied) — the rescue's boot path is clean after the one patched compare.
- `[0x40000B94]` sits below every summed/copied range (both layers) — the patch changes what the
  verifier EXPECTS without changing what it COMPUTES.

## The watchdog / time-safety (reconciled)

- The reset clear is CONDITIONAL on `[0x10000838]` and clears 16 channels through `0x10000AF0`
  (the notes' "zeroes ..0xA70 at reset" FAILS as worded); the UPD startup clears all 16 timer
  controls before the APP load.
- The watchdog armer has THREE call sites: `0xB90` (dead code — no callers, no table entry),
  `0x134C` (the ROM-load-failure sub-path — NOT the C1 path), and `0x1094` — **reachable under the
  first-stage model because the UPD's `+0x200` stub returns** (T-465's correction to T-466's
  dead-code-only reading) — but the timers are cleared before the APP load and timer 3 is OFF
  under the model.
- **The net answer: no software timeout or power-off exists at the prompt — the bench's time limit
  is the BATTERY.** Residual INCONCLUSIVE (both layers): the watchdog regs' hardware reset values —
  settled by the listen-only idle capture at the bench.

## The bench order (merged; each step settles a named residual)

1. **Battery out** for all disassembly/probing setup (the standing discipline).
2. **Measure the UART0 RX pad voltage/idle FIRST** — PA-0 configures NO UART0 pull/pad (T-465's new
   answer; `0x13A8` is GIC init, not pin-mux) — the bench owns the line's idle level; never assume
   3.3 V (T-085's standing caution).
3. **Listen-only capture** before driving anything: confirms the banner, the `(1)ASSERT:load failed`
   line, and the `SPBoot>` prompt — and settles the named residuals: the 8N1 framing (unprogrammed
   in ROM — a bench assumption until this capture), the watchdog regs' idle state, and the IRQ
   residual (the GIC quiesce + the APP's uninitialized runtime — a taken IRQ is UNKNOWN, not a
   proven no-op; the idle capture shows the truth).
4. **Only then** drive RX through the 1 kΩ series — the four commands above, exactly as written.

## The FCC / pad picture (T-466)

- **C2** (the 3 large solder-wetted pads) = **probe first**; **C3** (the 4 small pads) =
  footprint-plausible; **they are DISTINCT groups** (the notes' same-group hypothesis refuted).
- **C1** = the teardrop bead, PROVISIONALLY an NTC thermistor (the "2-pin plug" reading FAILS) —
  not a UART candidate either way; the Fluke settles its identity.
- The "Pads 2–4 / TP1–TP4" designators have **no provenance in the committed record** — the
  substance answered (the SD card is a separate sub-board covering no main-board pad) — **the lead
  action: the owner supplies the bench photo/pad map naming them.**

## The residuals, honestly held

The 8N1 framing (bench-confirmed); the watchdog regs' reset values (bench idle capture); the
IRQ-taken UNKNOWN (the same capture); the pad voltage (bench measurement); the TP provenance (the
owner's map). Everything else is byte-verified by two independent layers.

## The standing rules

THE HOLD: no live work until the gear arrives AND the owner reviews this package AND gives the
rescue go. The camera stays closed. No `.brn`, no H13/card paths, nothing near the forbidden boot
routes. The no-opening rule reverses only on the owner's word for this rescue.
