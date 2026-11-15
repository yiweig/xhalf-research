# T-123 — Fujifilm X half firmware integrity, authentication and update safety

**Date:** 2026-11-15. **Scope:** offline architectural and feasibility research only. No installation
experiment, modified package, payload, activation action, camera interaction, key recovery, forgery,
authentication bypass or persistent device modification was performed or proposed.

This document consolidates T-117–T-121 after independent T-122 validation. The paused native-RAW
record (T-113–T-116, H14) is preserved unchanged for later resumption.

## 0. Evidence, grades and boundary of proof

| Task | Result | Evidence commit |
|---|---|---|
| T-117 | trailer characterization and cross-version comparison | `8db19e3dc069d8174461e2a106c0b287d1d20996` |
| T-118 | bounded crypto capability inventory | `8db19e3dc069d8174461e2a106c0b287d1d20996` |
| T-119 | official update validation/write architecture | `b1b4705704954e7f8188b560786aeb5786caab63` |
| T-120 | public chronology and ecosystem research | `1f4b0dca855226c133d6e973122ea74273457bf7` |
| T-121 | reusable checksum regression | `3bc282d6febc8ea0159da9e27027a95eaf39ae47` |
| T-122 | independent validation of all consequential claims | `3234bcdd94f01180e8f33f4171a9672939bb1e76` |

The four original files' pinned hashes remain unchanged. T-122 used independent A32 and container/checksum
parsers, Capstone cross-checks and a separate Perl implementation: 106 trailer/checksum tests, 96 ARM tests
and 12 Perl tests, all passing on lead rerun after independent sealing. Where below a behavior is described
as **CONFIRMED**, it is specific to held 2.00 APP/UPD or four original packages and the stated searched paths.
**PROVISIONAL** identifies inference; **UNKNOWN** explicitly leaves the question open.

Two corrections required by T-122 apply throughout:

* MD5 has **four caller sites in three functions**, including unindexed `0x40671D70` whose struct-field input
  is not shown to be a stack string. The previous “two callers, both stack strings” statement is withdrawn.
  No site demonstrates MD5 of firmware bytes.
* Negative crypto conclusions are **bounded-search conclusions**, not whole-image impossibility proofs:
  unindexed code, computed calls, obfuscation/runtime generation, UTF-16 strings, runtime hooks, WiFi peer
  firmware and earlier stages are outside the demonstrated negative.

## 1. Annotated 0x500 trailer-format specification

For 1.20, 1.30 and 2.00, define `T = little-endian u32 at absolute file offset 0x10`. File size minus `T`
is exactly `0x500`. Version 1.01 has `T == file size` and no trailer. `T ≡ 2 (mod 4)` in all versions:
there is **no inter-record alignment padding**, and scalar fields align relative to `T`, not absolute file
addresses. A grid shifted by two bytes does not recover the descriptor.

| Relative range (end-exclusive) | Size | Observed content | Interpretation and grade |
|---|---:|---|---|
| `[+0x000,+0x100)` | 256 B | per-version opaque value `V` | CONFIRMED bytes; purpose UNKNOWN. Not necessarily an RSA signature. |
| `[+0x100,+0x120)` | 32 B | fixed descending sequence `0x20,0x1F,…,0x01` | CONFIRMED template; role UNKNOWN. |
| `[+0x120,+0x130)` | 16 B | `"0.001.000"` + seven NULs | CONFIRMED string; format-version label PROVISIONAL. |
| `[+0x130,+0x134)` | 4 B | zero | CONFIRMED value; role UNKNOWN. |
| `[+0x134,+0x138)` | 4 B | `T` | CONFIRMED identity; covered-content-end/length label PROVISIONAL. |
| `[+0x138,+0x13C)` | 4 B | 1 | CONFIRMED value; flag/type/count UNKNOWN. |
| `[+0x13C,+0x150)` | 20 B | five zero u32 slots | CONFIRMED zero slots; role UNKNOWN. |
| `[+0x150,+0x154)` | 4 B | `T` again | CONFIRMED identity; start-offset-of-`V` label PROVISIONAL. |
| `[+0x154,+0x158)` | 4 B | 256 | CONFIRMED relationship to length of `V`; no other algorithm meaning. |
| `[+0x158,+0x15C)` | 4 B | 1 | CONFIRMED value; role UNKNOWN. |
| `[+0x15C,+0x160)` | 4 B | 1 | CONFIRMED value; role UNKNOWN. |
| `[+0x160,+0x170)` | 16 B | four zero u32 slots | CONFIRMED zero slots; role UNKNOWN. |
| `[+0x170,+0x174)` | 4 B | 1 | CONFIRMED value; role UNKNOWN. |
| `[+0x174,+0x500)` | 908 B | all zero | CONFIRMED zero fill/reserved area; actual purpose UNKNOWN. |

The u32 interpretation is the preferred relative-grid reading, but `+0x154 = 00 01 00 00` also admits a
u16-value-plus-zero interpretation. That ambiguity does not change any result. There is no stored
`0x500` trailer length and no key, key ID, OID/ASN.1 algorithm identifier, PEM armour, certificate or
self-describing signature block inside the record.

For 2.00 specifically, absolute ranges are: trailer `[0x9E1D16A,0x9E1D66A)`, `V`
`[0x9E1D16A,0x9E1D26A)`, and zero fill `[0x9E1D2DE,0x9E1D66A)`. T-117 supplies matching absolute ranges
for all versions. The `0x500` bytes immediately before `T` are byte-identical in all four images, including
untrailered 1.01: this is a **pure append**, not a change to the content tail.

The additive-checksum domain ends exactly at `T`, so the entire trailer—including `V` and descriptor—is
**outside** the settled checksum. Appending it does not alter the checksum result. It carries no independent
additive or polynomial checksum of `V` that would serve as another established integrity rule.

## 2. Cross-version trailer comparison and interpretation hypotheses

### 2.1 Field/payload comparison

| Metric | 1.20 | 1.30 | 2.00 |
|---|---|---|---|
| `T` | `0x9C2428A` | `0x9C0C96A` | `0x9E1D16A` |
| Whole-trailer SHA-256 | `94b77dfa…688d` | `501c6fbf…a7b2` | `5dba09a0…69c3` |
| `V` SHA-256 | `65ec6a7c…fc9b` | `0911f72c…f07d` | `035fbbd0…d9f` |
| `V` empirical Shannon bits/byte at n=256 | 7.1330 | 7.1575 | 7.1775 |
| Distinct byte values | 157 | 158 | 164 |
| Big-endian integer bit length | 2043 | 2048 | 2048 |

Except `V` and the two `T` fields, all structural bytes are identical. Normalizing those two fields yields a
common descriptor hash `6907a5385ec543ec417f97368e383610920c189e23ee8f1671181aa3240174c4`.
Pairwise `V` Hamming distances are 1062/1040/1016 of 2048 bits and 256/255/255 bytes differ. T-122's precise
comparison found that 1.20 and 2.00 share byte `V+0x36`; hence the exact 1.20↔2.00 difference range is
`[0x000,0x036) + [0x037,0x100)`, not a literal full range. This is immaterial to interpretation.

The distribution is consistent with opaque or asymmetric-cryptographic output **and equally with random data**.
Small-sample statistics do not distinguish signatures, encryption, keyed values or an opaque per-build ID.
`V` occurs once across the four images, is not a standard plain MD5/SHA-1/SHA-256/SHA-512 digest of the
enumerated obvious ranges, and has no internal 16-byte repeats. The fixed 32-byte countdown is not embedded
in either approved code slice; generated constants are not excluded.

### 2.2 Competing purposes

| Hypothesis | What supports it | What prevents confirmation | Required discriminator |
|---|---|---|---|
| Signature/authenticity envelope | 256-byte opaque value; relative `{0,T}` and `{T,256}` pairs are compatible with covered-range/payload descriptions; later releases retain same format | No key, verifier, key ID, format, signed-range or enforcement. Raw signature padding is not visible until a public key is applied | Correct public key and valid encoding/digest after a public-key operation, or an identified device verifier |
| MAC/keyed digest | Relative metadata can describe covered content | 256 bytes is far wider than typical MACs; no key ID or keyed-hash consumer | A keyed-hash routine over the appropriate range and output length |
| Encrypted metadata/ciphertext | Uniform output, exactly 16×16 bytes | No algorithm/plaintext length/decrypt routine; countdown does not establish an IV/key | Structured plaintext from a legitimate decryption path or identified consumer |
| Proprietary noncryptographic per-build data | No self-describing crypto fields; generic envelope and reserved zeros | Offset/length pair and high per-build variation are also compatible with cryptography | Exhausted consumer search or behavior proving opaque metadata treatment |
| Composite generic envelope | Stable template with version/count-like fields and a fillable payload slot accommodates all preceding options | Purpose cannot be resolved by envelope shape alone | Identify the consumer and its interpretation of each field |

**H4 remains PROVISIONAL.** It is specifically the hypothesis that this added record has an authentication
purpose—not the false claim that a signature has been verified. Both confirmation and refutation are still
missing. No offline manufacturer-firmware authentication can be constructed with the present key/format set.

### 2.3 Public chronology and significance of the frozen updater

Official documentation anchors: 1.01 (2025-06-13, no trailer), 1.20 (2025-07-22, first supplied trailered
build), 1.30 (2026-01-06, same structure), and 2.00 (2026-09-30, same structure). The official 1.20
release notes name pairing changes, a freeze fix and a **wireless-security** note concerning apps/printers;
they do not describe a signature, a container change or verification. The reason for the trailer's introduction
is therefore **UNKNOWN**.

The updater `[0x200,0xA2C00)` is byte-identical in every release, SHA-256
`4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`. Thus any trailer consumer in
that component must be presence-tolerant, or the consumer is elsewhere. Because untrailered 1.01 was an
accepted update, a from-launch mandatory-signature interpretation would require extra assumptions—for example
late provisioning—not supplied by public evidence. Later-generation V55/V57 secure-boot material concerns
other silicon/products and their advertised ECC primitives are not an X-half verifier or format. The
256-byte-versus-ECC-width tension is capability-only evidence, not disproof.

## 3. Cryptographic capability inventory (bounded to approved artifacts)

| Capability / artifact | What was independently found | Update relevance and limit |
|---|---|---|
| RSA, ECC, public-key verification | No key, cert, P-256/secp25519 parameters, parse or modexp-format code identified by constant/string/bindings searches. Indexed mul-long total 325, maximum 9/function; whole-UPD upper bound 44 (includes data) | No offline public-key verification can be built. Unindexed code, computed bignum methods, external stage and runtime hooks remain UNKNOWN |
| AES / block ciphers | No listed S-box/padding/library pattern found | Not whole-image absence; no update-use binding found |
| SHA-family / HMAC / standard crypto libraries | No full known K/H0 tables, exact SHA set, standard symbols, OIDs, DigestInfo or keyed update binding found | No evidence for SHA-authenticated update path. Constants can be split/generated and strings need not be ASCII |
| MD5 | Real non-update implementation in APP. Four MD5-of-string callsites in three functions (4B5C6C, 4051406C, 405140A0, 40671D70); last is outside index | No caller demonstrated hashing firmware bytes. Do not repeat “both stack strings” |
| CRC32 | Reflected table implementation in APP at `0x40648B34`; table appears twice | Non-cryptographic error detection only; no direct-BL caller found in raw APP scan; indirect use UNKNOWN |
| Additive u32 checksum `0x4006B130` plus u16 byte helper | Six verified call sites in UPD including container engine and RawC | Used in actual update integrity control, not authenticity |
| Container/section magic compare | `SUNP/ICAT BURN FILE`, `DRAMPAR3`, `RawCBoot`; `DRAMPARA sign err` is not digital-signature evidence | Recognition/structural integrity, not authenticity |
| Post-write read-back | Source and second-buffer compare after writes, gated by `+0x22C` | Transfer correctness, not proof of original identity; not mandatory |
| Certificates / ASN.1 / PEM | None found | No embedded manufacturer public key established |
| WiFi FW verification | Delegated through APP IPC (`0x40583FC0`) | Peer implementation UNKNOWN; not evidence for whole-firmware auth |
| Firmware trailer | No consuming verifier or signed encoding found in APP/UPD | Missing verifier stage/key/range; H4 remains untestable offline |

**Conclusion:** there is strong basis to reject claims of already-understood cryptographic verification in
these two images. There is no equivalent basis to assert no such mechanism exists in a boot ROM or other
unavailable stage.

## 4. Graded official update architecture

### 4.1 Update entry, recognition and model/version boundary

```text
Official SD/app flow (partial; product UI shown in APP)
  APP sees D:\FPUPDATE.DAT / H:\FW_TEMP.DAT
    → 0x20-byte SUNP header / FFSD_BRN: signature offset scan
    → compares project code KC36D10; success status 2 required before update prompt
    → parses three version fields, but no installed-version ordering check shown
    → path to actual writer is bounded outside inspected UI
        (public phone-app transfer exists too, exact trust path UNKNOWN)

UPD card path or in-memory wrapper
  card open/read with reduced-capacity or full prefix possible
    → 0x40016758: descriptor + first 0x200 header
       SUNP/ICAT BURN FILE + HDR1/2/3 recognition; HDR2/3 XOR-0x7A RAM decode
    → 0x4001831C: additive 32-bit u32 sum over [0, word@0x10)
       nonzero → return code 9; no demonstrated subsequent write
       zero    → continue, not epilogue
    → storage-type string gate + prepare/geometry fit check
       detection/prepare side effects remain UNKNOWN
```

The APP's project check prevents a mismatch before the update prompt, but `KC36D10` occurs 228 times in
APP and **zero in UPD**: it is not an updater-writer authentication gate. Model compatibility and downgrade
rejection should not be claimed beyond these bounds. Container magic/project recognition is not crypto.

### 4.2 Stages, persistence and read-back

```text
checksum+type accepted
  → backup-directory creation/save (optional, demonstrated write-shaped FS path)
  → conditional header-checksum repair/metadata
  → device prepare/geometric fit (actual op-0 side effects UNKNOWN)
  → Firmware1 worker [parser+0x1C != 0]
  → Firmware2 worker [parser+0x234 == 1]
  → resource file write/read-back
  → disk-image sector write/read-back
  → rawC: existing RawCBoot magic + 0x1000 additive check
  → DRAM: DRAMPAR3 magic + device op 7 after writes
  → reconciliation → optional power-off/restart actions
  ↳ post-storage stage block may retry up to three times
```

Firmware1 executes before the Firmware2 guard is read. A failure in Firmware2, a resource, disk, rawC or
DRAM therefore happens **after earlier writes** with no rollback. Stage guards depend on the input container;
there is no impartial proof that a custom/no-write container would be accepted. Driver targets behind
`[fd+0x60]` and `0x400433BC` remain runtime unknowns. Calls are described as write-shaped; no physical
NAND/eMMC/eSD/SPI outcome is inferred.

Read-back is controlled by container field `+0x22C`: clearing it skips the second-buffer compare for firmware,
rawC, DRAM, resource and backup verification. This supersedes “every chunk is verified.” The 16-bit source
sum passed to a later driver's op 3 is also distinct from source authentication. The rawC `0x4001C840`
location is an internal handler label, not a cryptographic endpoint/function entry.

MMIO stores after success/failure may cause restart/power control, but exact register semantics and next
image selection remain unknown.

### 4.3 Update-time versus boot-time verification

APP multiboot staging uses a separate list to copy stage pieces toward `0x40000000`, then reads hook table
`0x40000BC0..0x40000BD0`. All four shipped words are zero. Their reader behavior is:

| Slot | Null behavior | Meaning |
|---|---|---|
| `+0`, `+4`, `+8` | silent skip | missing pre/stage checks can be bypassed by absence in structure, not evidence of auth |
| `+0xC` | error path | per-stage/final `chksum err` and fail-closed behavior; reboot only for sentinel `0x12345678` |

The installer and algorithm are UNKNOWN: only four literal reads were found; no static writer was identified
by literal/MOVW-MOVT scans. Computed stores and earlier-stage setup remain unexcluded. `sigMbootLoad`-type
labels relate to signal/thread machinery, not a signature key. Installed-firmware cryptographic
authentication cannot be asserted from the hook names or error strings.

## 5. Firmware integrity and authenticity evidence matrix

| Submission claim | Static evidence | Established status |
|---|---|---|
| A checksum exists and has a reproducible algorithm | Confirmed independently on all four originals with exact delta/correction arithmetic | **CONFIRMED** |
| The additive checksum is compared to zero by update engine | Yes, in UPD `[0x1831C,0x18420)`; nonzero sum returns code 9 | **CONFIRMED for traced updater** |
| The trailer is covered by that checksum | It starts exactly at end-of-checksum `T` | **CONTRADICTED: outside domain** |
| The trailer is a signature | 256-byte per-build opaque value and generic envelope | **PROVISIONAL only, H4** |
| The manufacturer image can be authenticated offline with supplied material | No key, verifier or signature format | **UNKNOWN / unavailable** |
| An original code path performs cryptographic update authentication | None found in traced APP/UPD | **Bounded failure to identify; globally UNKNOWN** |
| Code rejects invalid checksum before writing | No engine continuation before pass; earlier parser/backup partial-capacity steps are read/copy only | **CONFIRMED at control-flow level for guarded engine** |
| All rejection necessarily precedes physical persistence | Driver/probe effects and actual persistent medium unresolved; later partial writes exist | **UNKNOWN / not general** |
| Model is rejected before update prompt | Hardcoded APP `KC36D10` status gate; not present in UPD | **CONFIRMED only for APP UI path** |
| Downgrade is rejected | No version ordering found in inspected windows | **UNKNOWN** |
| Installed firmware is authenticated at boot | Boot hook table is zero and implementation external/unresolved | **UNKNOWN** |
| Partial update can occur after subsequent-stage failure | Sequential FW1/FW2/resources/disk/rawC/DRAM, retry but no rollback | **CONFIRMED structurally; medium outcome UNKNOWN** |

## 6. Reusable checksum regression

Run:

```sh
python3 scripts/firmware-format/t121_checksum_regression.py
```

Algorithm: `T = u32LE(file+0x10)`; sum all little-endian u32 words over `[0,T)` modulo 2³²;
include the stored correction at `0x1FC`; zero-pad the partial tail (2 bytes in every release); require zero.
For 1.20+, the sum excludes `[T,T+0x500)`. For 1.01, `T == EOF`.

The tool checks pinned size+SHA-256 before arithmetic, requires expected extent/stored/trailer relationships,
and verifies full hashes before and after. It implements exact signed-delta controls for data and correction
field mutations in isolated memory, recomputed correction restoration, truncation/mis-sized scope failures,
and algorithm discriminants. Its 76/76 checks and T-122's independent implementations reproduce:

| Version | Extent `T` | Correction at `0x1FC` | LE sum |
|---|---|---:|---:|
| 1.01 | `0x9ABCE8A` | `0x17A50ADE` | 0 |
| 1.20 | `0x9C2428A` | `0xBD97FB5C` | 0 |
| 1.30 | `0x9C0C96A` | `0x7D95B06C` | 0 |
| 2.00 | `0x9E1D16A` | `0x03B263C0` | 0 |

T-013 and T-117's big-endian negative-control numbers differ because they use different tail conventions:
BE zero-extended tail versus BE complete words only. The exact `+0x10000` difference is independently
reproduced. The declared little-endian result is unaffected. Validity here means **one numeric invariant**,
never producer authenticity.

## 7. Update rejection and incomplete-update risks

**Early rejection behavior is real but limited.** For a recognized container, a nonzero additive sum prevents
all later stages of the traced CardUpdate engine. Storage-type mismatch and size-fit failures also reject
before the demonstrated firmware writes. Parser recognition failures precede them. A pure read/copy/helper
call before a gate must not be conflated with a discovered persistent write.

**The update is not transactional.** After the gates pass, success may be followed by backup changes,
metadata/checksum repair, geometric/device methods, Firmware1, Firmware2, resources, disk, rawC and DRAM
parameters. A later failure can leave earlier modifications. Three retries can rewrite partial stages but
do not undo completed earlier changes. The exact persistent result depends on unresolved runtime driver
methods. Read-back is optional, not a universal postcondition.

**No adoption advice follows.** The established additive algorithm permits verification of existing packages,
not prediction that an altered package—even with a correct checksum—would be accepted. Any unavailable
trailer verifier, boot check or downloader stage could change the trust model. No physical test or modified
package should be attempted on this evidence.

## 8. Updated H4 classification and interpretation limits

**H4 — “The 1.20+ `0x500` trailer is an authenticity/signature envelope”: PROVISIONAL.**

Why not CONFIRMED: there is no verification key, consumer, signed-range proof, padding-format check,
manufacturer statement, official update enforcement or stock-image verification. Why not CONTRADICTED: the
256-byte payload and relative offset/length metadata remain compatible with an opaque envelope, and absence
of visible key/framing is expected for some raw asymmetric formats. The untrailered accepted 1.01 and frozen
updater constrain rather than eliminate a phased or outside-component mechanism.

Why the general trailer remains UNKNOWN: signature, MAC, encrypted metadata, arbitrary per-build value and a
generic composite envelope have not been discriminated. A 256-byte size is not an RSA finding.

## 9. Missing artifacts and unresolved questions

1. **Boot ROM/pre-updater verifier:** the stage that would consume the trailer before official updates.
2. **Correct public key/certificate, algorithm and signed range:** required to verify stock images offline.
3. **Boot-verification implementation:** installer and target for `0x40000BC0..0x40000BD0`, including null-slot semantics and any computed writes.
4. **Runtime storage drivers/methods:** `[fd+0x60]` / `0x400433BC`, device op-0 prepare and op-6/7 side effects; needed for persistent-write ordering.
5. **Boot-time self-check on installed versus malicious images:** no execution experiment is contemplated; algorithm must come from bytes/documentation.
6. **V50A/V50AS security documentation:** datasheet portal gated; would establish capability, not enforcement.
7. **X-half software-security exhibit:** FCC `W2Z-02100008`, long-term confidential; possibly documents the purpose but unavailable.
8. **WiFi peer verification:** `0xFC000200` IPC target result and mechanism are unknown.
9. **Reason for first trailer at 1.20:** official docs remain silent; candidate A (Fuji-wide rollout), B (iCatch provisioning), C (nonsecurity packaging) and D (updater/app authorisation) all lack primary proof.

## 10. Three highest-value next investigations

### 1. Resolve boot-hook installer with whole-slice data flow

Extend beyond literals and indexed call edges to computed values/stores and pointer arithmetic that reaches
`0x40000BC0..0x40000BD0`. T-122 demonstrated real callers outside the index. If a target is installed,
identify its body: additive sum/CRC, SHA, asymmetric or other. Stop at a named earlier-stage writer if the
approved slices cannot supply it.

### 2. Resolve actual update write stages and side-effect ordering

Identify initialization and `[fd+0x60]` / `0x400433BC` methods selected for this camera's storage type.
Determine operations 0/2/6/7 semantics, first mutating call, persistent medium and what—if anything—rollback or
failed-update boot logic does. This is required for a genuine before-persistence conclusion, not a write-shaped
call census alone.

### 3. Obtain a specific verifier/key/document artifact

In priority order: boot ROM/pre-updater bytes; a public key with signed range/format; V50A/V50AS datasheet
security section (capability only); X-half FCC software-security exhibit. Only then run legitimate offline
verification of original manufacturer bytes, never key recovery or forgery. A structural check of another
Fujifilm image from the 2025-07-22 wave may separately test corporate-rollout versus iCatch-specific packaging
if a new owner-supplied artifact is approved.

## Final answers

- **Is firmware integrity verification established? CONFIRMED.** The non-cryptographic additive rule is solved,
  all four original images satisfy it, and the traced updater enforces it before writes. This excludes the trailer.
- **Is cryptographic firmware authentication established? UNKNOWN.** No verifier/key/format is established in
  the approved slices or public X-half evidence; global absence is not claimed.
- **Is authentication enforcement during official updates established? UNKNOWN.** The traced engine has an
  additive gate, not crypto. Enforcement by any unavailable earlier stage or boot-time hook is unproven.
- **Is installed firmware authenticated at boot? UNKNOWN.** The multiboot code has runtime-installed integrity
  hooks whose algorithm and installer are not supplied.
- **Is rejection before persistent storage modification established? PROVISIONAL.** Container magic,
  additive-sum, storage-type and size rejection demonstrably precede the engine's identified writes. Actual
  persistent effects of runtime methods, prepare/probe side effects and earlier stages remain unknown;
  later sequential writes can fail without rollback. No global before-persistence or incomplete-update-safety
  guarantee is established.
