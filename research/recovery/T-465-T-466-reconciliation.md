# The rescue-day readiness package — the T-465/T-466 reconciliation (the lead, 2026-12-18)

The two independent verification layers AGREE on every load-bearing claim and CORRECT each other's
edges. The merged verdict, for the owner's review before rescue day. THE HOLD STANDS — nothing here
opens the camera; the gear's arrival + the owner's go remain the gates.

## The verified command card — CORRECTED TO THE 3-WORD FORM (T-468 @ `e1e7249` independently validates the owner's audit: patching ONLY `0x40000B94` leaves `thrMboot` hanging at stage 28; the card below covers the entry, stages 28/29, and the final check passes unpatched)

```text
r l 0x40000b94 4          # 1. expect 00008e05 (entry / stage 9; the <size> is BYTES — one word)
r l 0x40000ba0 4          # 2. expect 0000d350 (stage 28 — the C1 site's 3 bytes)
r l 0x40000ba4 4          # 3. expect 00009677 (stage 29 — the V2/V3 bytes)
r h 0x3f000044 2           # 4. expect 8b36 (live sanity: the Sitting-2 updater wrote checksum2 at the NAND header +0x44)
w l 0x40000b94 0x0000da0e # 5. RAM-only patch (lowercase 'l' — 'w L ...' writes ONE BYTE)
w l 0x40000ba0 0x0000d2e6 # 6. RAM-only patch
w l 0x40000ba4 0x0000966b # 7. RAM-only patch
r l 0x40000b94 4          # 8. verify 0000da0e
r l 0x40000ba0 4          # 9. verify 0000d2e6
r l 0x40000ba4 4          # 10. verify 0000966b
j 0x40000200              # 11. the trampoline re-run -> passes the entry + ALL SIX stages -> boots the UI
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
- **The accept tail after `0x40000598` has NO second checksum or verifier gate BEFORE THE APP HANDOFF
  at `0x4000078C` (`blx 0x40000000`)** (both layers walked it; `0x6C4 b 0x724` skips `0x6C8..0x720`;
  `0x3F00E000..0x3F00E700` zeroed, not copied). **AFTER the handoff, `thrMboot` (`0x4000F064`,
  spawned by `0x4000F39C` from `sysAppInit`) checks FIVE MORE STAGES (`11, 23, 28, 29, 32` at
  `[0x40000B98..0x40000BA8]`) via the hooks `0x40029E04`/`0x4002A174` plus a FINAL whole-APP check
  against the NAND header `+0x44`** — the 3-word card above covers all of them (stages 11/23/32
  match stock on the signed image; the final passes unpatched, the updater having written
  checksum2 `0x8B36` at header `+0x44` during the install). **NOTE: `V2`/`V3` alone (without the
  C1 site) would fail stage 29** — the version-scheme words are inside stage 29's range.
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


---

## Addendum (2026-12-21): the owner's audit correction — T-468 CONFIRMED (@ `e1e7249`), the record updated

**The owner's separate audit caught the record's third gate-class miss: the single-word rescue was
incomplete — `thrMboot` checks five more stages after the APP handoff, and THREE expected-sum words
differ on the signed image** (`0x40000B94` the cave; `0x40000BA0` stage 28 the C1 site; `0x40000BA4`
stage 29 the V2/V3 bytes). **T-468 (fresh code, no prior-script imports, the address/base index
mutants failing on record) independently confirms every number**: the spawn chain, the stage mask
`{9,11,23,28,29,32}`, the stage-11 hole, every signed-stock delta (`0/0/-0x6A/-0xC/0`), the final
`checksum2 0x3FA3/0x8B36` with FW1's op-3 write and the `+0x44` consumer, the survival chain (the
six read-only literals, the reset path's non-writes, ROM `0x0788`'s `c7,c14,2` flush immediately
before the handoff), and the byte-correct `r h 0x3f000044 2` sanity read. **Two precisely-scoped
gaps, neither blocking:** the per-stage ABSOLUTE values for 23/28/29/32 have D-band tails beyond
the pinned artifacts' extents (the delta round-trip covers the rescue; closing them needs the
beyond-`.DAT` NAND bytes or the on-camera stage prints); the `[0x3F000044]=8B36` bench read rests
on the Sitting-2 install observation (the read itself confirms it live).

**The bench diagnostic readout added:** if ONLY `0x40000B94` were patched, the boot passes the
entry verifier and then prints `chksum: d2e6 != d350` -> `stg28 chksum err` and hangs at
`0x4000F290`; **a battery pull cleanly returns to `SPBoot>`** (the patch is volatile).

**The single-session bench usability checklist (the volatile-patch discipline):** the 3-word patch
is RAM-only — the ENTIRE sequence (the patch, the boot, the stock revert) must run in ONE powered
session. The battery, the SD card, the rear LCD, and the buttons all remain usable while wired:
after step 11 boots the UI, lift ALL probes and wires completely (do NOT power off), insert the
verified stock card (the standing `.brn` rule: no `.brn`/`firmware*` of any name; the on-card stock
SHA `3c1c6629…`), run the standard update menu (`2.00 -> 2.00`; the mod's running `2.00.00` passes
the gate directly, NO key-swap), hands off for ~5 minutes to the completion screen, power off, and
the camera boots byte-for-byte stock on its own.

**The T-463 future-build rule WIDENED:** any future flashed mod must recompute and update ALL SIX
expected-sum words `[0x40000B94..0x40000BA8]` (not just `0x40000B94`) — plus the final header
`+0x44` (checksum2) — over the full decoded ranges. The notes to T-463 and T-293 carry the same
correction at their files.
