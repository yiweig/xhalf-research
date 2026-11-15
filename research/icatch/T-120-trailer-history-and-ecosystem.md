# T-120 — Public history of the 0x500 trailer and related firmware-trust mechanisms

**Task:** T-120 · **Owner:** chipset-researcher · **Date:** 2026-11-15
**Question:** why does the 0x500 trailer first appear in X half firmware 1.20, and what
public evidence explains its authentication/trust purpose?
**Scope:** documentary only. Public textual sources retrieved 2026-11-15. No firmware,
package, code or repository artefact was downloaded, opened, extracted or executed; no
device interaction; `firmware/original/` was not read by this task. Structural facts about
the trailer are taken from sealed T-117 and `container-map.md` §6, not re-derived here.
**Prohibited source:** `yiweig/fujifilm-firmware-playground` — not accessed, not cited.
**Output owner:** this file only. Notion task status, hypothesis grades and confirmed
findings remain the research lead's; nothing here is a promotion.

---

## 0. Result in one paragraph

**The introduction of the trailer at 1.20 is not explained by any public document.** Every
official Fujifilm artefact retrieved describes 1.20 as a *functional* release (smartphone
pairing procedure changed; an occasional power-cycle freeze fixed; a wireless-security
note that concerns the phone app and instax printers, not firmware signing). No Fujifilm
page retrieved says that X half firmware is signed, verified, encrypted or version-locked,
and no page mentions a container-format change. The only public statements that Fujifilm
firmware is now "digitally signed" concern **other** Fujifilm platforms (X-Processor 5
bodies) and are third-party or second-hand; the only public statements that the relevant
**iCatch** silicon has secure boot concern **later** iCatch generations (V55/V57), not the
X half's V50-class part. The 1.20 trailer therefore remains **UNKNOWN in purpose**, with a
strong new *constraint*: 1.01 (2025-06-13) was a trailer-less build that the same camera
accepted, so whatever the trailer is, it was **not required for installation at launch** —
which is awkward for a fuse-enforced secure-boot reading and consistent with either a
phased rollout, a post-launch packaging-pipeline change, or a non-security record. (Caveat:
the factory 1.00 image is not owner-supplied, so its own trailer status is **UNKNOWN**; the
constraint rests on 1.01, which is the earliest build available here.)

---

## 1. Verdict against the delegated deliverables

| Deliverable | Verdict | Where |
|---|---|---|
| Chronology as supported, X-half-specific dates | **PASS** — 1.01 2025-06-13, 1.20 2025-07-22, 1.30 2026-01-06, 2.00 2026-09-30 (§2) | §2 |
| Direct evidence separated from inference | **PASS** — every claim carries a source type and an explicit grade | throughout |
| Related product / trailer-authentication formats documented | **PASS (bounded)** — one directly documented appended-signature format (ESP32 SBv2) and one vendor-family capability line (iCatch V57/CR5A/V77A, V55 device) | §4, §5 |
| Contradictions and search absences recorded | **PASS** | §7 |
| X-half evidence separated from siblings | **PASS** — source ledger carries an "applies to" column | §9 |
| Is the 1.20 introduction explained? | **FAIL to explain / INCONCLUSIVE** — four candidate explanations, none supported by a primary source; falsifiers named | §6 |
| V55 secure-boot analogy's non-probative scope assessed explicitly | **PASS** | §7.2 |
| Best next specific document/artifact | **PASS** — one named gated datasheet + one named FCC exhibit + one cheap structural check | §8 |

---

## 2. Chronology (X-half-specific, sourced)

| Date | Event | Trailer in that build | Source | Grade |
|---|---|---|---|---|
| 2025-05-22 | X half announced; on sale from 2025-06-12 (AU release date) | — | S15 (Fujifilm news release / Fujifilm Australia) | CONFIRMED (product dates) |
| 2025-06-13 | Ver.1.01 released, days after first stock. Notes: Film Camera Mode deactivation bug; abnormal thumbnail with GRAIN EFFECT | **absent** (owner image 1.01; T-117 §1) | S5 (FujiAddict 2025-06-13); S1 | CONFIRMED (date: press; absence: bytes) |
| 2025-07-22 | Ver.1.20 released, in the same wave as six other Fujifilm bodies. Notes: smartphone pairing procedure changed; occasional freeze on power off/on fixed; wireless-security precautions about the X half app and instax printers | **present** (owner image 1.20) | S2 (Fujifilm news 2025-07-22); S1 | CONFIRMED (date); trailer presence CONFIRMED (bytes) |
| 2026-01-06 | Ver.1.30 released. Notes: instax Evo/LiPlay printing, AF-frame swipe, frame-advance during recording, movie icon in 9-frame playback, pairing UI redesign, Direct Print icon, develop-flow change, seven bug fixes | **present**, byte-identical structure to 1.20 outside `V` and the two T fields (T-117 §3.1) | S4 (dc.watch 2026-01-09, states publication on 6 Jan); S3 (Fujifilm UK page "Last Updated: 06.01.2026") | CONFIRMED (date); structure CONFIRMED |
| 2026-09-30 | Ver.2.00 released. Notes: SOFT GLOW filter, 12/24-frame Film Camera Mode, responsiveness ("Startup time when turning on the power is reduced"), minor bug fixes | **present**, same structure | S1 ("Last Updated 09.30.2026") | CONFIRMED |

Two documentary observations that matter for the question:

1. **The trailer's arrival is not announced anywhere.** None of the four release-note
   blocks mentions packaging, container format, signing, verification, integrity or a new
   update mechanism. 1.20's only "security" text is an instruction to update the phone app
   and instax printer firmware "to enhance the wireless communication security" — a
   *wireless pairing* change, not a firmware-trust change. *(Direct reading of S1/S2.)*
2. **The change is durable, not a one-release anomaly.** 1.30 and 2.00 keep a trailer whose
   structure is identical 3/3 outside the opaque value and the two content-length fields
   (T-117). That is the signature of a *pipeline* change (the packer or post-processor
   started emitting a record), not of a per-release experiment.

**Date-quality caveat.** The official pages expose only the *current* "Last Updated" date
(2.00: 2026-09-30) plus a regional snapshot showing 1.30 at 2026-01-06; 1.20's date comes
from Fujifilm's own news post (S2) and 1.01's from contemporaneous press (S5). Third-party
aggregators (e.g. GearPulse/updatemystuff listings surfaced in search) give contradictory
"first seen" dates — one shows 1.30 (Jan 2026) *before* 1.20 (Jul 2026) — and were
therefore **not** used for the chronology.

---

## 3. What official Fujifilm documents do and do not say

All quotes are from the X half firmware page (S1) unless marked; retrieval 2026-11-15.

| # | Official statement | Bearing on the trailer |
|---|---|---|
| F1 | Install path is `SETUP > USER SETTING > FIRMWARE UPDATE` from a card; a phone-app path also exists (S6, support article 000008589, 2026-01-29) | Shows two ingress routes, no statement about authenticity checking |
| F2 | "If firmware updating fails, the camera may no longer operate correctly in some cases." | Acknowledges update risk; no mechanism |
| F3 | "You can update the firmware from old version directly to the latest one." | Officially only forward/latest; says nothing about older images being rejected |
| F4 | "Once the firmware has been updated, some data of the previous version cannot be restored." | Ambiguous: *data* non-restoration, not necessarily image rollback refusal. (A Korean regional page of the same release, surfaced in search, instead says "never downgrade"; see §7 contradiction C-3.) |
| F5 | Licence Art. 3: "You shall not, or shall not have any third party, reverse-engineer, decompile, or disassemble FIRMWARE." | Explains *why documentation is absent*; not evidence about the trailer |
| F6 | Error-message table (Fujifilm-wide generic page, S7): "The firmware upgrade on the Memory card is not for this camera." / "The camera cannot read the firmware upgrade file on the Memory card." / "The firmware upgrade … is no newer than the firmware currently on the camera." | Official evidence that the camera performs **pre-install validation** (at least model/readability/version). Does **not** say what is validated or whether a signature exists |
| F7 | Recovery table on the same generic page (S7): "Firmware update failed. No update firmware is found in the memory card and the camera cannot be restored." / "The update firmware in the memory card is not for the camera concerned." | Implies a power-on recovery flow that reads card firmware on *some* Fujifilm models. Generic page, **not** X-HF1-specific; not evidence of an X half recovery stage (see T-064 C2) |

**Nothing in F1–F7 states or implies that the X half verifies a cryptographic signature,
that a 0x500 record exists, or that 1.20 changed the trust model.** That is the central
documentary negative of this task.

---

## 4. The iCatch side: capability in the family, not use by this camera

The trailer sits in a **`SUNP BURN FILE`** container (`container-map.md` §3), i.e. iCatch /
Sunplus-lineage packaging, so the vendor's own security-feature history is the most
relevant* documentary *context — and it is a capability context only.

| Source | Part / generation | Security content (verbatim sense) | Applies to X half? |
|---|---|---|---|
| S11 (iCatch V50M brief, 2019, as read by T-064) | **V50M** (same V50 family, different variant) | Capabilities only: dual Cortex-A7 ≤800 MHz, 4 Gb LPDDR3 in package, NAND/SPI/SD/eMMC/USB. **No security section, no secure-boot text, no crypto list** | **Variant-level only.** Not V50A; a 2019 document cannot describe a 2025 build's provisioning |
| S12 (iCatch V57A product brief, 2023-03-08) | V57A | "security boot, hardware programmable security level for peripheral interfaces, data encryption … cypher coding engines, TRNG, OTP"; feature list: AES/DES/3DES, **ECC-256, ECC-384**, SHA-224…512, 4 kbit OTP | **No** — later generation |
| S13 (iCatch V77A / CR5A briefs, 2023-09-07) | V77A, CR5A | "Security Engine … secure boot, … AES … SHA-256/512, **ECDSA P-256/P-384**, TRNG, 4K-bit OTP" | **No** — different parts |
| S14 (distributor page, imagelink) | V50 vs V57 described side by side | V50 paragraph lists ISP/CODEC/CEVA DSP, **no security engine**; V57 paragraph adds "a security engine that supports the boot process and data encryption/decryption … protects system firmware and user data" | **No** — but it is the cleanest public statement that the vendor's advertised boot-security capability arrived **after** V50 |
| S15b (Browning HP5 Ultra teardown, 2026-03-07/updated 2026-10-31) | **V55** in a shipped product | "The ARM-processor-based iCatchTek V55 SOC … supports a feature designed to prevent unauthorized firmware … the binary … is cryptographically 'signed' during production … the SOC … checks this signature and aborts if the signature of the new firmware does not match the one it has stored." Author is an experienced firmware modder; the claim is his inference from vendor material and behaviour | **No** — later generation, different customer, different board |

### 4.1 One analytic check that cuts against a naive "trailer = iCatch secure-boot signature"

Public iCatch security lists for the V57/CR5A/V77A generation name **AES/DES/3DES, SHA-2,
ECDSA P-256/P-384, TRNG, OTP** — no RSA. The trailer's opaque value is 256 bytes, i.e. the
natural width of **RSA-2048** and 4× an ECDSA P-256 signature (T-117 §6 length reasoning).
Two readings follow, both PROVISIONAL:

* if V50A's engine resembles the documented later engine (ECC-only), a 256-byte signature
  field is **unexpected** — either the field is not a single signature, is a wrapped/keyed
  blob, or the record is not a signature at all;
* if V50A has RSA (undocumented), the length fits, but nothing public establishes RSA in
  any iCatch part.

This is a *capability* argument from marketing feature lists, which routinely omit
implemented algorithms. It cannot decide the question; it does tell the next investigator
what to look for (an RSA/ECC verification routine, not just "crypto").

### 4.2 The 1.01 constraint

1.01 (2025-06-13) has **no trailer**; the official notes describe it as an update *from
Ver.1.00*, i.e. 1.00 was the factory build. A fuse-anchored secure boot that *requires* a
signed image cannot have been enforced when a trailer-less image was the newest available —
unless the fuses were unblown at that time and blown later (possible: some vendors provision
keys in a service step), or unless enforcement is not in the boot ROM at all. **Scope
limit:** the 1.00 image itself was not supplied to this project, so if 1.00 (unlike 1.01)
did carry a trailer, only the "first post-launch build is unsigned" half of this argument
survives. Either way the trailer's presence is compatible with *phased* provisioning, while
a "secure boot was always on" story needs an extra, unsupported assumption.

---

## 5. Comparable appended-authentication formats (structure only)

| Format | Appended record | Self-describing? | Relevant difference from the 0x500 trailer |
|---|---|---|---|
| **ESP32 Secure Boot v2** (S17) | A **signature sector/block appended to the image**; RSA-PSS or ECDSA signature(s), public key or its digest, magic/version fields; the signature covers all image bytes including padding | Yes — magic, version, key material | The X half record has **no magic, no version magic, no public key, no algorithm id, no digest** (T-117 §2.5/§6). Appending is common; *this* record is not a standard self-describing signature block |
| Sunplus/iCatch `SPHOST.BRN` lineage (S19 / prior survey) | Container with header + partitions + bootloader region; no published per-image signature record | Partly (container magic) | The X half record is outside the container checksum domain and appended after `DRAM` data, i.e. a **post-packaging** append (T-117 §5) |
| Fujifilm classic X-format (S10) | 532-byte header (type, model code, version, additive checksum, device type) + bit-inverted payload. No signature field documented | Partly | Same vendor, **different container**; shows Fujifilm's historical trust model was a checksum, not a signature |

**Non-probative statement:** none of these establishes what the X half record is. They
establish only (a) appending an authenticity record after the payload is a normal design,
and (b) the X half record lacks every self-describing feature a standard scheme would
carry — which is why T-117 could not name an algorithm and why this task cannot either.

---

## 6. Is the 1.20 introduction explained? Candidate explanations, evidence and falsifiers

**Answer: no. UNKNOWN.** Four candidates survive; none has a primary source.

| # | Candidate | For | Against | Falsifier |
|---|---|---|---|---|
| **A** | **Fujifilm-wide firmware-signing rollout**, applied by the packaging pipeline; 1.20 is simply the first X half build produced after it | Third-party researcher states Fujifilm's "recent models deliberately block it with digitally signed firmware images" (S9); second-hand press repeats that X-Processor 5 bodies use signed firmware (S16); the trailer is durable across 1.30/2.00 | No Fujifilm statement; the X half does not use Fujifilm's own X-format container at all (SUNP), so a corporate signing step would have to be applied to a vendor pipeline; 1.01 (post-launch) shipped unsigned | Publish/obtain any *other* Fujifilm body's firmware of the same date and check for a 0x500 append (structural, needs owner approval of that image); or an official Fujifilm signing statement |
| **B** | **iCatch V50A secure-boot provisioning** began with the first production-signed build | iCatch V5x generation advertises secure boot (S12/S13); a shipped V55 product is reported to enforce it (S15b); the packager is iCatch's | V50M brief has **no** security section (S11, T-064); documented iCatch crypto is ECC/AES/SHA, not RSA-width (S12/S13, §4.1); 1.01 shipped unsigned (§4.2) | Identify V50A's security block in the datasheet, or a verification routine reachable before the main app. A device-side "signature mismatch" rejection on a modified image is *not* authorized here |
| **C** | **Non-security packaging/tooling record** (build record, tool version `0.001.000`, reserved 0x400 metadata area) that the vendor tool started emitting in mid-2025 | No key, no key id, no algorithm id, no digest, 908 zero bytes (T-117); the descriptor parses as a generic envelope with a format version | The 256-byte value is per-build and ~50 % bit-different regardless of how much content changed (T-117 §3.2) — expensive for a build stamp; a `{offset,length}` pair reads like a covered-range description | Show the record is *identical* for two builds with identical content (predicts no per-build variation), or find a reader that treats it as metadata only |
| **D** | **Update-authorisation record checked by the updater or the phone app**, not the boot ROM | 1.20's notes are about the app/pairing path (S1/S2); the app can transfer firmware (S6); official error table shows the camera validates the file (F6) | The frozen updater region is byte-identical 1.01↔2.00, so a check there must tolerate absence (T-117 §8.2); the phone app is a *transport*, and no source says it validates firmware | Instruction-level census for readers of `T+0x134/0x150` in the main app (T-118's scope), or a documented app-side verification step |

**Why the answer is UNKNOWN rather than "probably A".** The public record contains exactly
one relevant *positive* trend statement (S9) and it is about a different Fujifilm platform;
the iCatch positives are about later silicon (S12–S15b); and the X-half-specific official
material is silent. Choosing A or B would be an inference from a family name and an era,
which is precisely what `AGENTS.md` forbids.

**A coincidence worth naming and rejecting.** 1.20 is the "security" release of that July
2025 wave (wireless pairing hardening). It is tempting to read the trailer as part of the
same security work. The documents do not connect them: the stated change is *wireless
communication* security via app/printer versions, and the trailer appears in a container
region the container's own checksum excludes. Treat the co-occurrence as **temporal
coincidence, not causation**, until a source links them.

---

## 7. Contradictions, limits and search absences

### 7.1 Contradictions / tensions

| # | Tension | Assessment |
|---|---|---|
| C-1 | S9 ("recent models … digitally signed firmware images") vs S10 (FujiHack documents header + additive checksum only, and its FAQ describes changing the version field for downgrade) | Both can be true across generations. S10's documented format covers models up to X-Processor 5 for *parsing*; whether patched images are *accepted* on the newest bodies is not stated. Unresolved; do not use either to characterise the X half |
| C-2 | S16 (press: X-Processor 5 bodies "use cryptographically signed firmware") vs its own hedged framing ("the developer says…") | Second-hand report of a developer claim; grade DETECTED/second-hand, not manufacturer-confirmed |
| C-3 | S1 global "some data of the previous version cannot be restored" vs a Korean regional page of the same release warning "never downgrade … serious error may occur" | Wording differs by region and neither says the camera *rejects* an older image. Cannot be used as evidence that the 1.20 trailer blocks rollback to the trailer-less 1.01 |
| C-4 | T-117: the trailer is "consistent with a signature envelope" vs §4.1 here: documented iCatch crypto is ECC-sized, not 256-byte-RSA | Both PROVISIONAL and about different things (shape vs family capability). Together they *weaken* the simple "256-byte RSA signature produced by iCatch secure boot" story without refuting it |
| C-5 | T-064: no public iCatch V50A boot/security documentation vs S15b: a *later* iCatch part's secure boot is described in a teardown | Not a contradiction — different parts. It does show that family-level "secure boot exists" statements are being made about V55/V57, not V50 |

### 7.2 The V55 secure-boot analogy — explicit non-probative scope

S15b is the strongest public statement in this ecosystem: an iCatch **V55** in a shipped
Browning trail camera is reported to verify a factory signature at boot and abort on
mismatch. Its limits are severe and must be carried with any citation:

* **Different silicon** (V55 vs V50A), **different OEM** (Browning/Prometheus vs Fujifilm),
  **different product class**, **different firmware container** (Browning's own update
  files, not `SUNP BURN FILE`), **different author** (a modder's inference, not a vendor
  document).
* It establishes **capability precedent inside the vendor family**, nothing about the X
  half: not that V50A has the feature, not that it is enabled, not that fuses are blown,
  not that 1.20's trailer is that signature.
* Mechanically, the described V55 scheme ("signature stored by the SOC") could not be
  reconciled with the X half trailer without evidence: the trailer carries no key,
  certificate, key id or algorithm id (T-117 §2.5), so a V55-style scheme would have to
  keep all of that elsewhere — possible, unshown.
* **Therefore:** S15b may be cited as "the vendor's later generation is documented as
  enforcing secure boot in at least one product"; it may **not** be cited as evidence that
  the X half enforces signing, that 1.20 added enforcement, or that the trailer is a
  signature. Any sentence that moves from V55/V57 to X-half enforcement is unsupported.

### 7.3 Search log and bounded absences

Queries run 2026-11-15 (search integration + direct fetches). Absences are stated with the
scope actually searched.

| Query / target | Result |
|---|---|
| Official X-HF1 firmware page, all four versions | Found (S1). **No** mention of signature, verification, container format, or 1.20 packaging change |
| Fujifilm news post for the 1.20 wave | Found (S2). Notes are functional only |
| Fujifilm "Product Security" (X series) and security-update-support pages | Found; contain disclosure/support-period links and a support-period table (X-half end of support 2033-03-31). **No** firmware-signing or secure-boot statement for cameras |
| Fujifilm firmware error-message page | Found (S7). Validation of model/readability/version only; **no** signature error text |
| `"0.001.000"` firmware signature block | No relevant hit (results were unrelated camera-firmware security pages). The string is not publicly documented as a format version |
| `FPUPDATE.DAT` format / signature, Fujifilm RE community | Found classic format documentation (S10) and tools; **no** public description of a 0x500 append or a signature block on any Fujifilm model |
| Fujihack wiki "firmware header" and FAQ | Found (S10). Header = type/model/version/checksum/device-type; downgrade by header edit. **No** signature field |
| `"V50A"` iCatch datasheet / product brief | **No public hit.** iCatch's own product pages list V37/V39/V50M/V57/V77/V9/CR series; "V50A" appears only in the owner firmware's variant table and the unverified photo reading (T-064 C3). Datasheet portal is login-gated (T-064 S7) |
| iCatch secure boot feature statements | Found for V57A/CR5A/V77A/V9 (S12/S13) and a distributor contrast V50 vs V57 (S14). **None** for V50/V50A |
| `SPHOST.BRN` signature verification / signed Sunplus images | No relevant technical hit. No public statement that any iCatch card-ISP file is signature-checked |
| Comparables: appended signature blocks | Found ESP32 Secure Boot v2 (S17) as a documented reference design; no evidence linking it to this vendor |

**Not searched / out of scope by instruction:** any byte-level scan, disassembly, checksum
or crypto inventory (T-117/T-118/T-121 own those); any download of firmware or code; the
prohibited legacy repository; non-English enthusiast forums beyond what search surfaced.

---

## 8. Best next specific document or artefact

**Single best document (decisive on capability, not enforcement):**
**iCatch V50A / V50AS datasheet, §Security** — obtainable only through
`https://dsdoc.icatchtek.com/` with a sales-created account (T-064 S7). One line
("Support secure boot", or its absence, and the algorithm list) would convert §4.1 from
inference to fact and would either keep or kill candidate B at the capability level. It is
still not enforcement evidence.

**Single best X-half-specific document:** the **FCC ID W2Z-02100008 "Software Security
Info" exhibit** (S18; T-064 S1) — the only known X-half document that could name the
update-authentication mechanism. It is filed **metadata-only under long-term
confidentiality**, so it is not obtainable on request; the actionable step is to record its
confidentiality term and re-check at expiry, not to plan around it.

**Cheapest discriminating structural check (needs owner approval, no new analysis code):**
take **one other Fujifilm body's official firmware of the same 2025-07-22 wave** (e.g.
X-T50 1.30 or X100VI 1.30) and test only `file_size − u32@0x10` for a 0x500-style append.
A positive makes candidate A (Fujifilm-wide signing rollout) the leading explanation and
turns the X half trailer into a platform-independent corporate artefact; a negative leaves
candidate B (iCatch-side provisioning) as the leading one. This is a *documentary-adjacent
artefact check*, not device work, and must be scoped and approved like any other new input.

**What would not settle it:** another iCatch V57/V55 datasheet, a Fujifilm marketing page,
or a press article about "signed firmware" on other models. Each adds capability or era
context only.

---

## 9. Source ledger (retrieved 2026-11-15; ≤20 entries)

Type codes: **OFF-X** official Fujifilm, X-half-specific · **OFF-F** official Fujifilm,
model-generic/other · **VND** iCatch/vendor or distributor · **3P** third-party research ·
**3PP** third-party press · **REG** regulatory · **GEN** general technical documentation.

| ID | Source (URL) | Type | Applies to | What it establishes here | Grade |
|---|---|---|---|---|---|
| S1 | https://www.fujifilm-x.com/global/support/download/firmware/cameras/x-hf1/ | OFF-X | X half (X-HF1) | Release notes for 1.01/1.20/1.30/2.00; install steps; precautions; licence Art. 3; current "Last Updated 09.30.2026" | CONFIRMED (as manufacturer text) |
| S2 | https://www.fujifilm-x.com/en-us/news/gfx-x-series-camera-body-firmware-updates-2/ | OFF-X | X half + six other bodies | 1.20 release date 2025-07-22 and the model list of the same wave | CONFIRMED |
| S3 | https://www.fujifilm-x.com/en-gb/support/download/firmware/cameras/x-hf1 | OFF-X | X half | Regional page snapshot showing Ver.1.30, "Last Updated: 06.01.2026" | CONFIRMED |
| S4 | https://dc.watch.impress.co.jp/docs/news/2076872.html | 3PP | X half | States Ver.1.30 was published 2026-01-06 and summarises its contents | PROVISIONAL (press) |
| S5 | https://fujiaddict.com/2025/06/13/fujifilm-x-half-firmware-1-01-released/ | 3PP | X half | Ver.1.01 release date 2025-06-13 and its two fixes | PROVISIONAL (press) |
| S6 | https://digitalcamera-support-en.fujifilm.com/digitalcameraengpcdetail?aid=000008589 | OFF-X | X half | Official phone-app firmware-update procedure (updated 2026-01-29) — second ingress route | CONFIRMED |
| S7 | https://fujifilm-dsc.com/en-int/manual/error_message_recovery/ | OFF-F | Fujifilm cameras generally | Official error/recovery tables: model mismatch, unreadable file, "no newer version", power-on recovery wording | CONFIRMED (generic, not X-half-specific) |
| S9 | https://tiredboffin.github.io/ | 3P | Fujifilm, "recent models" | "recent models deliberately block it with digitally signed firmware images" | DETECTED / PROVISIONAL (unattributed to a model, no date) |
| S10 | https://wiki.fujihack.org/firmware (+ FAQ) | 3P | Fujifilm classic X-format | Header = type, model code, version, **additive checksum**, device type; payload bit-inverted; downgrade by header edit; **no signature field documented** | DETECTED (absence of documentation) |
| S11 | iCatch V50M Product Brief, 2019-03-08 (as read in `research/icatch/T-064-early-boot-recovery.md` S6; not re-fetched here) | VND | V50M | Capabilities only; **no security/secure-boot section** | CONFIRMED (for that document, via T-064) |
| S12 | https://www.icatchtek.com/Upload/202303131925522009851.pdf | VND | V57A | Secure boot; AES/DES/3DES; **ECC-256/384**; SHA-2 family; TRNG; 4 kbit OTP | CONFIRMED (vendor text) |
| S13 | https://www.icatchtek.com/Upload/202502240946565258931.pdf | VND | CR5A | Security Engine: secure boot, AES, SHA-256/512, **ECDSA P-256/P-384**, TRNG, 4K-bit OTP | CONFIRMED (vendor text) |
| S14 | https://imagelink-inc.securesite.jp/System.html | VND (distributor) | V50 vs V57 | V50 description has **no** security engine; V57 description adds boot/data encryption protection | PROVISIONAL (distributor summary) |
| S15 | https://www.fujifilm.com/au/en/news/FUJIFILM-AUSTRALIA-ANNOUNCES-NEW-FUJIFILM-X-HALF-CAMERA | OFF-X | X half | Announcement 2025-05-22; release date 2025-06-12 (AU) | CONFIRMED |
| S15b | https://winterberrywildlife.ouroneacrefarm.com/2026/03/07/browning-elite-hp5-ultra-trail-camera-review-and-teardown/ | 3P | iCatch **V55** (Browning HP5 Ultra) | Vendor-family secure-boot precedent: signature checked at boot, factory-held key | DETECTED / PROVISIONAL (third-party inference, sibling device) |
| S16 | https://cameralookout.com/unofficial-fujifilm-firmware-risks-doom-film-simulations (2026-10-22) | 3PP | Fujifilm X-Processor 5 | Second-hand: "the developer says X-Processor 5 bodies use cryptographically signed firmware" | DETECTED (second-hand) |
| S17 | https://docs.espressif.com/projects/esp-idf/en/stable/esp32/security/secure-boot-v2.html | GEN | ESP32 (unrelated vendor) | Documented appended signature block (magic/version/signature/public key) — structural reference only | CONFIRMED (for ESP32) |
| S18 | https://fccid.io/W2Z-02100008 (as read in T-064 S1) | REG | X half | Block diagram, schematics, operational description and **Software Security Info are metadata-only with long-term confidentiality** | CONFIRMED (filing status, via T-064) |
| S19 | https://www.johnwillis.com/2017/03/czur-sunplus-file-format.html (via prior survey) | 3P | Sunplus/iCatch `SPHOST.BRN` | Container lineage: "Card ISP" burn file, partitions, bootloader+kernel region; author labels much as inference | DETECTED / weak |

*(S8 was folded into S1 as the licence text; numbering kept for traceability with the
search log.)*

---

## 10. Proposed corrections for lead review (not applied)

`hardware/fcc-notes.md` was not edited. Two proposals for the coordinator, with evidence:

1. **No trailer claim belongs in the hardware notes**, but if a "firmware trust" line is
   ever added there, it must cite T-117 for structure and this report for the documentary
   negative — not S9/S15b/S16, which concern other platforms/parts.
2. **V50 vs V57 security boundary**: `research/icatch/hardware-evidence.md` and any future
   chipset summary should state the *documented* position — V50M brief (2019) has no
   security section (S11); V57A/CR5A/V77A (2023) advertise secure boot with ECC/AES/SHA/OTP
   (S12/S13); V55 in a shipped product is reported to enforce it (S15b) — and must not
   attribute any of that to V50A.

---

## 11. Handoff summary

* **Result:** the 1.20 trailer introduction is **UNKNOWN / unexplained** in public
  documentation. The chronology is now sourced; the trust purpose is not.
* **New evidence:** (a) exact 1.01/1.20/1.30/2.00 dates tied to the trailer's presence;
  (b) the 1.01-is-trailer-less-and-was-accepted constraint, which argues against a
  from-launch enforced signature; (c) the V50-vs-V57 documented security boundary; (d) the
  256-byte-vs-ECC width tension in the "iCatch signature" reading.
* **What did not change:** T-117's structure and T-117/T-118/T-121's ownership of the byte
  and instruction questions. No promotion is proposed; H4 stays PROVISIONAL and this report
  neither strengthens nor weakens its *structural* claim, only its evidential isolation.
* **Best next step:** obtain the iCatch V50A/V50AS datasheet §Security (gated); in parallel,
  if the owner approves one more firmware image, run the single `file_size − u32@0x10`
  append test on another Fujifilm body from the same 2025-07-22 wave — that one number
  discriminates candidate A from candidate B.
