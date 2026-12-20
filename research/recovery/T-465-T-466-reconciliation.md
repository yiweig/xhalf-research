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

---

## Addendum (2026-12-20): the T-467 console-gating verdict — UNGATED IN SOFTWARE, BOTH CONSOLES

The owner's question (is the console accessible-but-GATED?) answered from the bytes (@ `e3bc26f`,
`research/recovery/T-467-console-gating-evidence.md`, 357/357):

- **The assert-path `SPBoot>` console: UNGATED. The print-only RX trap is NOT SUPPORTED by the
  bytes** — the register semantics refute it structurally: `0x2D38` writes one enable pair
  (`0x10000914=468`, `0x10000910=1`, `0x10000901|=1`) with NO separate RX/TX enable — the same pair
  serves both directions (the UPD's and APP's own UART code write the same pair and read status
  bit 1 on `0x1000091C`). **The banner printing proves the receiver is enabled.** The call graph
  confirms it: every media-loader path reaching the APP verifier runs `0x2D38` via `0xD9C`'s
  dispatch tree; the UPD startup separately calls `uartInit(0,115200,0,0)` before the boot
  decision. No flag/strap/GPIO/NAND/RTC read between the assert tail and the first getc.
- **All 32 commands swept: no password/login/auth/secret/unlock strings anywhere in PA-0**; the
  dispatcher calls handlers directly; `etfdump`'s `0xC5ACCE55` is the CoreSight hardware unlock
  constant (not an operator gate); **no debug/console-enable strap exists** (the strap census: 55
  loads, all media/controller, none in the prompt path).
- **The APP-side console: FOUND and UNGATED** — a `"Cmd"` thread over UART0 (the line reader at
  `0x401EF994`), created on BOTH boot-mode branches (`cmdTaskInit` and `appInit`), no auth gate; a
  separate `"DEAD>"` fault console exists too. **A lasting asset: after the stock UI boots, `help`
  + Enter should print the APP's own command list over UART0.**

**The bench-read guidance (reading the capture live, per the bytes):**
- Banner + prompt + the first typed `r l 0x40000b94 4` returning `..dump[40000b94]sz0x4` +
  `00008e05` -> the console fully live; proceed with the four commands.
- Banner + prompt but NO echo/response to the typed command -> **the bytes say it is NOT a
  software gate**; redirect to the RX pad voltage/continuity and the Bus Pirate TX->camera RX path
  (the 1 kOhm) — the hardware side.
- A command replying not-found/help -> check the syntax and case (lowercase `l`; the `0x` prefix)
  rather than assuming auth.
- After the stock UI boots: `help` + Enter -> the APP command list (the ungated APP console).

**The only remaining gate candidate is HARDWARE (the RX pad's electrical condition)** — exactly
what the bench's measure-first + listen-only sequence resolves. THE HOLD STANDS.
