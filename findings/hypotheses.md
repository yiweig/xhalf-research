# Hypotheses — unverified claims and falsifiable next checks

Grades per `AGENTS.md`. Nothing here may be cited as established. Each entry names the check that would promote or kill it. Sources: T-001 `research/firmware-format/container-map.md`, T-002 `research/icatch/hardware-evidence.md`, T-003 `findings/validation.md`.

## H1 — Version labels 1.01 / 1.20 / 1.30 / 2.00 — CLOSED as a labeling question (2026-11-11)
The owner has confirmed the directory labels are the authoritative firmware versions (promoted to `confirmed.md` item 6, with each folder's `SHA256SUMS` verified). What remains true and worth recording: T-001 searched for an *in-file* release identifier and found none (`0.001.000` in trailers of 1.20+ is a container-format version; `SIDC_DEVICE_VERSION`/`VISION_ID` are templates) — so any future byte-level version check must not expect one. No further check is required for labeling; an in-file identifier, if ever needed, would require a release string/structure that varies monotonically with the labels.

## H2 — Fitted SoC is an iCatch V50-family part; specifically V50A — family PROVISIONAL, variant UNKNOWN
Byte facts are CONFIRMED (`confirmed.md` §5): the images contain iCatch-attributed strings and a five-entry variant-name table (`V50M/V50A/V50MS/V50AS/V38A`). T-003 C5-interpretation confirms the *negative*: a support/dispatch table listing five mutually exclusive parts cannot identify the fitted one, and this SDK image references parts certainly not in this camera. No CPU architecture may be inferred from the family name. *Falsifiable checks (any one):* (a) readable SoC laser marking + package size + board designator in FCC internal photos (T-006 satisfied 2026-11-11; delegated as T-008); (b) static evidence of an OTP/chip-ID read selecting one variant branch (requires the executable-region work in T-005, not yet started, and extraction approval T-007); (c) an iCatch primary datasheet for the exact part matched to observed package/marking.

## H3 — The file is a 512-byte header + flat flash image with sizes carried in the FAT BPBs — PROVISIONAL (strong)
Supported by validated C1–C3 arithmetic (see `confirmed.md`), but the end-to-end test has not been run. *Falsifiable check:* parse volume A's FAT/root directory from the BPB at `0xA3D20` only; a valid root containing `RO_RES` (and `USER_RES` in volume B, which would also settle the A:/B: mapping, currently PROVISIONAL) confirms; an inconsistent FAT chain falsifies. Requires extraction approval if any bytes are copied out (T-007 proposal).

## H4 — The 0x500 trailer (1.20+) is an authenticity/signature envelope — PROVISIONAL
Structure validated (C4); a 256-byte opaque blob + recorded length 256 at `T+0x154` is consistent with a 2048-bit signature, but all plain-digest tests (SHA-256/MD5/SHA-1/CRC32/adler32 over `[0,T)` and `[0x200,T)`) FAILED (T-001 §6.1), and 1.01 has no trailer at all. *Falsifiable check:* verify against a genuinely obtained corresponding public key; failure with a correctly extracted key kills H4. No key search, brute force, or forgery is authorized.

## H5 — Image sensor is Sony IMX283 — PROVISIONAL (strong, firmware-only)
`IMX283` ×3 per file in driver-context strings; only `IMX[0-9]{3}` token present; a 3:4 crop of 5472×3648 gives exactly Fujifilm's published 3648×4864 / 17.74 MP (T-002 §2.1). Alternative IMX183 (same format) is excluded by firmware naming only, and SDK code can reference unused parts (see H2 caveat). *Falsifiable check:* sensor/flex marking in FCC Part 3 photos (now present; in scope for T-008), or sensor init-table register values matched against an IMX283 primary datasheet.

## H6 — RAM is LPDDR3-based (possibly in-package), contradicting the fcc-notes DDR3L candidate — PROVISIONAL, contradicted candidate noted
Validated byte facts: only `LPDDR3` (×1, in an SDK path `EVB_LPDDR3_4G_MDP_400MHz.prm`) appears; `DDR3L`/`Nanya` appear 0×. This *contradicts* the `2× Nanya NT5CC256M16ER-EK = 1 GiB DDR3L` candidate in `hardware/fcc-notes.md` §3.2, but absence of strings in a shared SDK image is weak evidence about fitted hardware, and the `A`-suffix-implies-external-DRAM convention (third-party) is in unresolved tension with it. Do not build a memory map on either version. *Falsifiable check:* count/mark DRAM packages adjacent to the SoC in FCC photos (zero external DRAM ⇒ in-package variant) (now present; in scope for T-008).

## H7 — 2.00 is a full payload regeneration vs a re-layout of 1.30 — PROVISIONAL
1.30↔2.00 share only 18/156 1-MiB windows (mostly erased regions) vs 114–124 shared among 1.01/1.20/1.30 (T-001 §§7.3, 9 H3). *Falsifiable check (T-004):* test whether a near-uniform offset shift (candidate `+0x7000` on plaintext-string anchors) aligns 2.00 to 1.30; a constant shift falsifies "regeneration".

## H8 — Bulk payload is scrambled/bit-packed rather than encrypted — PROVISIONAL (weak)
A ≈7.92 bits/byte plateau over ~29 MiB repeats across versions, below ciphertext-like ≈7.99+, while plaintext strings/code exist near the front (T-001 §7.2). Entropy alone proves neither compression nor encryption (C-status INCONCLUSIVE in T-001). *Falsifiable check:* only after executable bytes are identified (T-005): locate any transform applied to that region, or show structured decodable content without a key. Do not attempt decryption or key search.

## H9 — Executable code exists at [0x200,0xA2C00) and at the header-0x1C target — DETECTED, not yet PROVISIONAL
Repeated 32-bit branch-table-like patterns were observed (T-001 §9, deliberately not claimed as an ISA; T-003 noted the `0x1C` target pattern is present in all four files). No architecture is asserted. *Falsifiable check (T-005, gated):* branch-target arithmetic landing on in-range aligned boundaries plus a real disassembler pass identifying a consistent instruction set — or failure thereof, which must be recorded.
