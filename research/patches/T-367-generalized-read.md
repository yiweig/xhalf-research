# T-367 — generalized read payload (XHF-600)

**Status: ARTIFACTS ONLY — no camera, no live work.** The hard prerequisite
for the T-363 snapshot round: the proven memread-c image is constrained
to the `0x3F000000` 64 KB page (T-366 caveat); snapshot VAs span four
regions. This package generalizes it to a **per-round declared address
table** with MMIO reads cited-or-excluded per the owner's discipline.

**Artifacts (git-ignored `build/payloads/`):**
- `t367_read_code.bin` (360 B, SHA `00012a3c…` — code+pool; table appended
  per round by the driver)
- `t367_example_round.bin` (396 B, SHA `7aa1b514…` — round-1 image)
- `t367_manifest.json` (SHA `f25d4761…` shares T-354's manifest file name
  namespace — no: `t367_manifest.json` is this package's, pins code/example/table VA)
**Builders/gates:** `scripts/patches/t367_build.py`, `t367_read.s`,
`t367_gates.py` — **20 checks, 0 failures**.
**Driver:** `scripts/disassembly/t367_read_driver.py` (one session, 12
invocations, go `OWNER-GO-T367-SNAPSHOT`; self-test 9/9, dry-run clean).

## 1. Payload design (address table + refusal)

T-289/T-354 one-shot shape (counter guard, CPSR save/mask, verify,
tail-call), read core parameterized by the **per-round table in the
image's data area** (TABLE_VA `0x40E4F078`): header `[magic "TGR1",
count, total_bytes]` + entries `[base, len, expected_descriptor_full_word]`
+ zero terminator. The copy loop **walks the table and reads nothing
outside it**: per entry it descriptor-checks (L1 entry at
`TTB+(base>>20)*4` vs the full expected word — base bits included, so
cross-section base mutants break it), checks `len ≤ 352`, then
byte-copies `[base, base+len)` to the output data area (byte loop:
MMIO-safe for unaligned bases, exact-length — no overshoot reads into
excluded registers). Refusal (`0xE0`, no status-1) on any mismatch;
partial copies on late refusal are discarded per status (fail-closed).
**Read-only by construction:** every emulator store lands in the output
area (gates asserts the full store log); COLDDATA untouched; slot
restore is driver-side (`_zp_restore` after each invocation — the read
payload, like memread, tail-calls without self-restoring).

**Span math (honest):** code 360 B + worst table (3 entries + header +
terminator = 64 B) = 424 B ≤ 432 B. Snapshot = **12 invocations,
2465 B**: R1 global 4 B, R2 descriptor 64 B (@live VA from R1),
R3–6 `0x413D1C28` 1376 B, R7–8 `0x413D228C` 576 B, R9–10 siblings
320 B, R11 OSD 64 B, R12 CodeSentry 61 B. (T-363's ~16/2592 B included
status/hit registers now excluded — re-derived, not copied.)

## 2. MMIO inclusion/exclusion (first round)

| Range | Verdict | Citation |
|---|---|---|
| Region base/size/masks/enable `[0x10015873,0x100158A0)` (45 B) | **INCLUDED** | Firmware readers proven: dump `FUN_400052D8` reads enable (`ldrb [..#0x873]`), base/size/masks (region loop `ldr`/`ldrh` @ `0x10015888+8k` family, T-364 §1.2) — reads performed by firmware's own code, no ack semantics attached |
| Alias masks `[0x3F00F840,0x3F00F850)` (16 B) | **INCLUDED** | `FUN_40004F4C` reads `[0x3F00F844]/[0x3F00F848]` (T-364 §1.2) |
| Status/ack `[0x10015800]` + companion `[0x10015804]` | **EXCLUDED** | Ack is by **WRITE 1/2**; dump reads it, but read-perturbation (clear-on-read before the dump's ack → lost hit record) is plausible and uncited. Fence line needs regions only — status answers hit *history*, not layout. Honest exclusion per the owner's rule. |
| Hit addr/info `[0x100158A0,0x100158AC)` | **EXCLUDED** | Meaningful only with status bits; stale history without them |
| Alias status `[0x3F00F800]` | **EXCLUDED** | Mirror of the excluded status |

## 3. Gates (20/20)

Dual decode · write-set (read code: no r4–r11/sp dest) · S4 emulation
(round-1 copy byte-exact, count/status/magic, ABI preserved, canary
placement intact, all stores in output area, COLDDATA untouched) ·
sentinel (len-0 round copies nothing) · MMIO device-descriptor round
(45 B byte-exact) · **mutants bite:** cross-section base ⇒ refusal,
descriptor low-bit ⇒ refusal, length 400 ⇒ refusal; within-section
base mutant documented as host-side pin (table SHA), not payload-
detectable (payload trusts its declared table by design).

## 4. Handoff

- **MMIO inclusion:** region block + alias masks (cited firmware readers).
  **Exclusion:** status/ack + hit registers + alias status (honest, §2).
- **Payload SHAs:** code `00012a3c…`, example `7aa1b514…`.
- **Validator should re-derive first:** (1) the per-entry descriptor
  full-word check (base bits ⇒ cross-section mutants bite); (2) the
  MMIO citation table against T-364 §1.2 dump/reader bytes; (3) the
  12-round / 2465 B arithmetic against the 352 B budget.
- **Single best next check:** re-run `.venv/bin/python3
  scripts/patches/t367_gates.py` + `t367_read_driver.py --self-test`.

*No live work was performed. The lead owns round sequencing and Linear
integration; nothing here is promoted.*

---

## Addendum — T-368 validation fixes (2026-12-08)

Three plan-blocking bugs found by T-368 validation (all fail-closed,
none an unsafe read), fixed and re-gated (22/22):

1. **Length bound `bhs` → `bhi`** at both length sites (total +
   per-entry `cmp #352`): exactly-352 entries now PASS, 353 refuses.
   Gates extended: 352-B entry PASS (status=1, count=352), 353 refuses.
2. **Image padding:** per-round images padded to 16-B multiples with
   inert zeros (payload walk terminates on the zero terminator before
   the padding; padding is never interpreted — cleaner than the
   tail-RMW form for a read payload whose trailing bytes don't matter).
   Driver self-test extended with image-length vs block-rounded span
   checks (11/11).
3. **Alias descriptor:** expected word corrected to **`0x3F006401`**
   (F101 L2 page-table pointer at `L1[0x3F0]`), and `desc_for` in the
   driver now reads **every** expected descriptor from the held L1 map
   JSON (not the section formula — the formula is wrong for L2-pointer
   indices like `0x3F0`).

New SHAs: code `854a8f96…`, example `89a8d43c…` (400 B, padded).
Driver `cf95165b…` (self-test 11/11). No camera.
