# T-430 — the key-swap design, Rev 2 (owner's route, rebuilt on the validated T-428/T-429 facts)

**Task:** T-430 (Linear `XHF-677`). **Role:** `patch-engineer`. **Date:**
2026-12-15. **Mode:** Tier 0 — **design ONLY — NO BUILD.** No payload
image, no update image, no camera, no USB, no flash, no Linear write.
`firmware/original/` untouched. Nothing in `build/payloads/` or
`build/images/` was produced for T-430; the deliverable is this design
document. The **sitting-1 dry run and the sitting-2 install** (§4) are
Tier-3 proposals embedded as the named next live steps; neither was
run. Bytes stay out of git — hashes and provenance only.

**Base design:** `research/patches/T-417-key-swap-design.md` (validated
PASS @ `6f8161d`, 65/65 emulation). **This revision rebuilds it on this
week's validated facts** and carries the owner's binding requirements and
the validator's V7 conditions as design requirements. It does not
re-derive the census or the structure — it cites them (§1). Where T-417
and the validated facts disagree, the validated facts win (§1.3 lists the
supersessions).

> **Critic revision (2026-12-15, `EDITS REQUIRED` at
> `research/critiques/2026-12-15-t430-design-signoff.md` @ `7a1db71`).
> The blocking F1 (candidate file at verify time never staged) is fixed
> by **option (b): redesigned owner-candidate priming** — prime with the
> pinned owner-signed container from the start (§4.1), so the card file
> IS the verify candidate at both the priming attempt and the post-swap
> attempt in the same sitting (option (a) hot-swap is refused with
> rationale in §4.1.3). F2–F5 and F6–F10 are applied in the same
> revision. **Validated D1–D11 substance is disturbed only where F1
> necessarily touches the session flow** (§4.1/§4.6/§4.7/§8). The
> T-430b re-validation's citation corrections (its section 9, applied
> by the lead) corrected the priming entry's handler to the SetupMenu
> path. The owner's split (T-432 / XHF-679; census T-431 @ `be3a671`):
> **the swap is split from the install into sitting 1
> (the dry run: verify to the confirm screen, CANCEL, power off, no
> install) and sitting 2 (the install, its own Tier-3 go)** (§4.6/§4.8).
> The write path, descriptor, O1/O2/O3 mechanics and recovery story are
> untouched; only the session ending, the outcome table, the S6 row
> and the new sitting-2 charter change. **Two-phase variance
> (2026-12-15, T-433 lead decision, option 2 — Appendix C):** the §3.1
> one-shot sequence splits at the PoC-clean boundary into phase-1
> (steps 1-6) + phase-2 (steps 7-9) after the 688 B one-shot payload
> measured larger than the proven 472 B span (the T-433 STOP,
> `df3ea3b`). Change logs: Appendices A+B+C.
> Validated-census citation for the split: T-431 (eStage state machine,
> write-free post-verify cancel, stage-1 divergence, UI-only
> verify→confirm interval).

**Grades** use CONFIRMED / PROVISIONAL / UNKNOWN / DETECTED per
`AGENTS.md`; "designed" means Tier-0 specified (procedure, gates,
interpretation, abort set) — it does **not** mean live-proven or
validation-passing. Nothing here is represented as working on a camera.

> **The H12 vehicle mechanics are proven and are reused by reference, not
> redesigned** (one-shot round machinery, hook restore-and-verify,
> `.brn` guard, fail-closed discipline, layout-B budgets, `n==2` no-op,
> AAPCS callee discipline): T-417 §6, T-420 §2.2/§2.6. This document
> designs only what is new or changed: the **two-copy target set with the
> corrected 32×4 KiB fragment layout**, the **own-boot scan with full-PA +
> pattern-class reporting**, the **go/no-go re-run on the swap's own
> boot**, the **in-session re-verification**, the **swap→verify gap
> discipline**, the **complete-PEM + re-read rule with the torn-key
> false-pass handled explicitly**, and the **write path as its own new
> risk class** (§3).

---

## 0. Verdict in one line

The swap is a **volatile, two-copy, one-shot RAM edit** (R40 page-cache
page + R60 fragment-cache entry-0 page 21, 451 B each) whose only durable
consequence is no longer automatic — **the design is now two sittings**:
the write path is a **temporary per-section L1 remap**
(`0x<idx>1D406 → 0x<idx>15406`, one-bit clear) with a verified restore,
sequential per copy, **fully undone by a power-off** (L1 table is RAM;
flash untouched; next boot rebuilds the window from flash); **sitting 1
(the dry run)** is **owner-candidate priming (verify-fail expected —
caches still load, §4.1) → own-boot re-scan (full PAs + pattern class)
→ go/no-go re-run → in-session re-verification → both-copy swap →
post-swap re-read → menu verify of the SAME pinned candidate → the
confirm screen REACHED (O-SEEN: verify-pass + version-pass) → CANCEL
(write-free, T-431) → power off. NO INSTALL in sitting 1 under any
outcome** (the eStage=3 OK and the install boundary are forbidden
presses, §4.6); **sitting 2 (the install)** is chartered in §4.8 (its
own Tier-3 go, fresh power-on, re-prime, re-swap, verify, confirm,
install, candidate content pinned at that go). **Abort as the default**
at every gate and the benign `BrokenFW!` at the SetupMenu state as the
confirmed missed-window outcome (no flash write). **This design is PASS
(offline) only if** its named validation targets (§12) pass and the live
gates in §4/§8 are met; otherwise it is INCONCLUSIVE at the stated
gaps, never "working".

### 0.1 Recovery story, stated up front (owner's order 4)

> **Revert = a power cycle first (restores Fujifilm's key from NAND in
> every copy — page cache, fragment cache, NAND all untouched), then, if
> an owner-signed image was already installed, the genuine stock
> `FPUPDATE.DAT` (`3c1c6629…5d68`) from the menu.** The swap itself is
> RAM-only: page cache, fragment cache and the SquashFS/NAND originals
> are never flashed, the L1 descriptor table in RAM is rebuilt from flash
> on the next boot, and the first stage + NAND reserved-block header are
> never touched. After the power cycle the menu verify runs against the
> real key again, and an already-installed owner image (running
> `CurrVer 2.00.00`) accepts the genuine stock candidate (`2.00.06 >
> 2.00.00`, verify-before-version) for a true byte-identical rollback.
> **Confirmed against the version-gate findings in §7** (F104 cold-boot
> selection from flash, not from RAM; F105 card-ISP never rewrites the
> first stage; CurrVer gate T-392/T-393 + T-402 scheme). **No part of
> this story requires H13, and no part calls on it.**

---

## 1. Foundation — the validated facts (cited, not re-litigated)

### 1.1 Kill criterion: does not exist (T-428)

| Fact | Citation | What it means for this design |
|---|---|---|
| The **only keyed check** in the system is the Linux `AbilityWiFi` OTA verifier: trailer `V` = **RSA-2048 PKCS#1 v1.5 SHA-256** over `[0,T) ‖ [T+0x100,T+0x500)` against **`/etc/.bpub.pem`** (chain `0x7637C → 0x761C0 → 0x75BAC → 0x74DC8 → 0x74F7C → 0x75008 → 0x7538C → 0x75540 → 0xC8478`; stock passes, data-only + flipped-`V` controls fail). | T-428 @ `683b920`, validated @ `51c1805` (V1, crypto proof) | The swap target is exactly the key this verifier reads. No other keyed surface needs swapping. |
| Its input is **ALWAYS a candidate file** — exactly three direct verify call sites (`0x40486B24`, `0x40498EA8`, `0x405AE068`), each traced to `H:\FW_TEMP.DAT` or the registered `H:\<name>`, mapped via the **`H:`/`D:` prefix gate** to `/media/diskh/` or `/media/diskd/` (SD-card roots; `disk=D` line commented out in preinit). **Never the installed firmware.** | T-428 V2 (arg traces + pool→bytes dereference + 17-copy-caller census) | A self-signed install is not re-verified against the real key after power-off. The phase kill criterion does not fire. |
| **All boot-time checks are unkeyed**: PA-0 header probe (`0xBEEF`/`0x32`, sums), UPD `:DEF_FW2` sum16, APP entry `0x40000338` byte-sum + gate, hook/table checks, NAND-header `0xBEEF`/`0x32` — no `bpub`/key material executes in boot; no SHA-256 constants in APP/UPD/PA-0. | T-428 V3 | The power-off undo (§3.4) rests on boot being unkeyed: no boot leg can reject on key grounds. The separate **unkeyed-checksum boot-loop class** (T-396/T-402) is the builder's separate duty, not this swap's. |
| No installed-firmware re-verify at later update offers or pairing; Linux init does not request a verify (Start sole caller is the IPC dispatch). | T-428 §§B–D, C1/C2/D1–D3 | The swap session's verify is the only post-swap key check; post-install there is no second key check to defeat. |

**Consequence carried into §4–§8:** after the swap, the next *candidate*
verify sees the owner's key. After install + power-off, the installed
APP boots without any re-verify against the real key, and a later
user-started flow with a staged self-signed candidate would only
**refuse the candidate** (benign, §8) — never boot-loop the installed
APP.

### 1.2 Two-chunk structure and the both-copies target set (T-429)

| Fact | Citation | Design consequence |
|---|---|---|
| **R40 = the page-cache page copy**: 4 KiB page base, **low-12 invariant `& 0xFFF == 0x000`** (file offset 0 → page offset 0; PEM `0x00`, b64 `+27 → 0x1B`). Live 2026-12-15 chunk `[0x7CE00000,0x7D000000)`, sentinel `00 1b`. | T-429 @ `6657d27`, validated @ `d6cc85b` (V1) | Swap target `[R40_hit, R40_hit+451)`. 8 PoC lines (`ceil(451/64)=8`). |
| **R60 = the fragment-cache entry-0 page-21 copy**: offset **`0x33E`**, **low-12 invariant `& 0xFFF == 0x33E`**; key spans `0x33E..0x501` in **ONE** 4 KiB buffer (`86846>>12=21`, `86846&0xFFF=0x33E`; `0x33E+451=0x501≤0x1000`). Live chunk `[0x7F600000,0x7F800000)`, sentinel `3e 59`. | T-429 V1/V4 | Swap target `[R60_hit, R60_hit+451)` inside one buffer — **not** a block-base span. **9 PoC lines** (lines 12–20 within the page, `page_base+0x300..+0x540`; §10.2). |
| **Verify reads page-cache-first, refill order R40 → R60 → NAND**: `generic_file_read_iter` → `pagecache_get_page` first; on miss `squashfs_readpage` → `squashfs_get_fragment` (`msblk+0x180` → `+0x10`) → `squashfs_copy_cache`; on fragment miss `squashfs_cache_get` → `squashfs_read_data` → compressed block/NAND. Key load per verify: `fopen(path,"r")` → `fread` into the 1 MiB heap buffer → `fclose` → `BIO_new_mem_buf` → PEM wrapper. | T-429 V2 | While R40 is resident the **page is the direct source**; fragment-only is invisible. After page eviction the **fragment refill restores stock** unless R60 is also swapped. |
| **Swap target set = BOTH copies**, same boot, each with its **live full PA** (per-boot; recovered by the session's own re-scan). Page-only fails on one eviction; fragment-only fails while the page is resident. | T-429 V4, V7 conditions | §4 swap legs are per-copy sequential. No single-copy branch except the scan-proven degenerate case (§4.2, L5). |
| **Missed-copy failure is benign, confirmed from the code**: fail branch draws **"Check FW file FAILED" / "Please turn OFF camera"** (boot-handler wording, T-429 V5 — the SetupMenu menu entry's fail state is `BrokenFW!`, §4.1/§8) and returns; **no flash write**, no post-confirm call; the only prior write is the RAM-external staging `vfsFileCopy D:\FPUPDATE.DAT → H:\FW_TEMP.DAT` (card file, not flash). | T-429 V5 (wide any-cond census; confirm branch exclusive) | The outcome table (§8) grades a missed window as a safe refuse, not a flash risk. |
| File geometry: **451 B, `fragment=0`, `frag_off=86846 (0x1533E)`, `nblk=0`**; fragment 0 inflates to **130,658 B** shared by **65 files**; PEM `[0:26)` header + `\n` + b64 `[27:59)` decoding to **294 B** DER. | T-429 V1 | Owner-key length gate (451/294) carried from T-417 §2 (§6). The swap writes **only** the 451 B spans; the other 130,207 B of fragment 0 are byte-untouched. |

### 1.3 Record supersessions (carried as design inputs, not debated)

| Superseded | Current (validated) | Design effect |
|---|---|---|
| T-416's `fopen 0x15990` | `0x15990` = `printf`; **`fopen(path,"r")` = `0x15F24`** (PLT; mode `"r"` at `0x165D18`) | §4/§6 cite the corrected loader; the load path is otherwise unchanged. |
| T-416/T-413 "parse at `0xC9BDC`" | **`0xC9BDC` = `BIO_new_mem_buf`** (dynsym); PEM wrapper = **`0xD66FC`** (`"PUBLIC KEY"` label; d2i callback; decoded-buffer free `bl 0xDC1AC` at `0xD68C0`); `0xC8DD8` = `BIO_free` (shape + chain evidence) | The "complete parse-valid PEM" rule (§4.6) means a PEM the `0xD66FC` wrapper accepts — SPKI `-----BEGIN PUBLIC KEY-----`, never PKCS#1 `RSA PUBLIC KEY`. |
| T-416/T-417 contiguous `P_frag` / 128 KiB block target | Fragment entry = **32 separate 4 KiB page buffers** (`entry+0x30` array; each `kmem_cache_alloc(4096)`; actual length `entry+0x08`; copy helper `lsrs/ubfx + ldr page + add`) | The R60 target is `[hit, hit+451)` in one buffer (§3/§4); the 9-line PoC count replaces the old 8-line fragment count (T-417 validator fix 1 carried). |
| T-119's hook-installer negative ("installer absent from APP") | Installer **is** in APP: `0x40000740 bl 0x40000918`; stores `{0x40029DBC, 0x40029314, 0x40029E04, 0x4002A174}` at `[r3]/[+4]/[+8]/[+C]`; all unkeyed | No bearing on the phase (unkeyed machinery); the vehicle reuse note (§11) cites the corrected fact. |
| T-427 sweep-driver log (counts + low-byte sentinel only) | The driver forms `sentinel = [h&0xFF]` from hit words; payload stores the **full PA word** at `OUT+0x40+4*i` but the log carries only chunk bases + low bytes; **pattern class unlogged** | **Superseded by the owner's binding requirement**: the swap session's scan must surface **full hit PAs + pattern class** (§4.2). The T-427 log is evidence for structure (T-429), never a PA source for the swap. |

### 1.4 Pinned inputs (hashes)

| Input | SHA-256 / size | Citation |
|---|---|---|
| APP slice (2.00) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (14,910,464 B) | checkpoint 3 §6.3 |
| SquashFS slice | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` | T-405/T-429 |
| `AbilityWiFi` | `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` | T-405/T-429 |
| `etc/.bpub.pem` (stock, 451 B) | `515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22` | T-405/T-429 |
| Stock container `FPUPDATE.DAT` (165,795,434 B) | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | T-402 |
| Live L1 capture (F99) | `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae` | T-416 §5.1 |
| T-429 sweep log | `98af6e5a…beb8f97` (62 rounds) | `research/sessions/logs/t427-sweep-2026-12-15.log` |

---

## 2. Requirements — the owner's three + the validator's V7 conditions

Every row below is a **design requirement** (the design does not meet its
charter without it). The right column is where this document discharges
it; the validator must check the discharge, not just the prose (§12).

| # | Requirement | Source | Design discharge |
|---|---|---|---|
| O1 | **Full hit PAs + pattern class reported** by the session's tooling (T-427 sweep-driver limitation superseded) | Owner binding, 2026-12-15; T-429 U1 | §4.2: payload emits per-hit `{PA, pattern class, idx, classification}`; driver logs all of them verbatim. No low-byte-only record exists in this session. |
| O2 | **Go/no-go re-run on the swap's own boot** (SMP question is boot-scoped; re-measure in the same sitting) | Owner binding; T-427 critic SMP boot-bound | §4.3: the T-420 six-address leg is re-run **LAST in the swap session itself**, same power-on, separate buffer, §2.3 Row-5-first table + §2.4 go rule. The 2026-12-15 GO (T-426) is **not** carried as evidence. |
| O3 | **In-session re-verification of the target bytes before any write**, with low-12 invariants `R40 & 0xFFF == 0x000`, `R60 & 0xFFF == 0x33E` as the **abort-if-mismatched gate** | Owner binding; T-429 U3/U6 | §4.4: the swap payload re-reads both spans, checks PEM-head bytes + low-12 invariants + full-word L1 descriptors, and aborts **before any remap** on any mismatch. |
| V7-1 | Same-boot both-copy swap with live full PAs | T-429 validation §7 | §4.5: per-copy sequential remap→write→restore; never single-copy (degenerate only if §4.2 proves it, L5). |
| V7-2 | Own-boot re-scan + low-12 invariants + abort-if-mismatched | T-429 validation §7 | §4.2 + §4.4 (O1/O3). |
| V7-3 | **Minimize the swap→verify gap** (state the actual gap and why it is minimal) | T-429 validation §7 | §4.7: the gap is stated as **payload-side zero extra steps** + the unavoidable owner-navigation interval, with the eviction bounds. |
| V7-4 | **Complete parse-valid PEM written + re-read before verify** (the `+0x80` bound; torn-key false-pass handled explicitly) | T-429 validation §7 + §5 | §4.6: 451 B `memcmp` re-read before restore + before verify; the torn-key analysis is explicit (what a torn key does at verify from the confirmed fail path). |
| V7-5 | Coherence/SCU gate unchanged (cite the go/no-go rule the session re-measures) | T-429 validation §7; T-417 §3/T-420 §2 | §5: the A7 go rule restated exactly; abort default retained. |
| V7-6 | Structure/read-path/target-set as §1 | T-429 validation §7 | §1.2 (cited). |

---

## 3. The write path as its own new risk class (owner's order 3)

> **The one-shot window exposes one 1 MiB section at a time as PL1 RW to
> CPU0. The design writes only the 451 B span(s) inside it, verifies by
> read-back before restore, and restores the descriptor with a verified
> round-trip. Blast radius is exposure, not corruption — except for a
> wrong-index edit or a mid-window fault, both pre-declared with their
> recoveries in the death table (§3.3).**

### 3.1 The exact descriptor change (per copy)

**Held map.** All 2048 L1 entries live at `TTBR0 & 0xFFFFE000 =
0x3F004000` (8 KiB, `TTBCR.N=1`, `TTBR0=0x3F00404A` measured); the Linux
window `0x780..0x7FB` are **identity 1 MiB sections `0x<idx>1D406`, no
L2 tables** (`L1[0x3F0]=0x3F006401` → L2 at `0x3F006400` is the sole table
pointer). The descriptor word for a copy at physical address `PA` is:

```
idx   = PA >> 20
slot  = 0x3F004000 + 4*idx            (window slots 0x3F005E00..0x3F005FEC)
stock = (idx << 20) | 0x1D406         (full word, base included)
remap = (idx << 20) | 0x15406         = stock & ~(1 << 15)   (AP[2] clear only)
```

**Field decoding of the low 20 bits** (T-416 §5.1 complete decode;
ARMv7 short-descriptor format DDI0406C B3.8; CPU0 measured
`SCTLR=0x20C5187D` → **`TRE=0`, `AFE=1`, `HA=0`, `XP=1`**):

| Field | Bits | `0x1D406` | Meaning |
|---|---|---|---|
| type | 1:0 | `10` | 1 MiB section |
| B / C | 2 / 3 | 1 / 0 | with TEX (below) |
| XN | 4 | 0 | executable by descriptor (data page; I-coherency not involved) |
| domain | 8:5 | 0 | domain 0; `DACR=1` → Client (permission checked) |
| P | 9 | 0 | implementation-defined |
| AP[1:0] | 11:10 | `01` | AP[1]=0, AP[0]=1 |
| TEX[2:0] | 14:12 | `101` | with C/B → row `1BB`: **Normal, Outer WB-WA, Inner WB-WA** (direct decode, `TRE=0`; the old "`C=0` ⇒ non-cacheable" reading is wrong) |
| **AP[2]** | **15** | **1** | **RO for PL1 under `AFE=1`** |
| S | 16 | 1 | **shareable** Normal memory |
| nG / NS | 17 / 19 | 0 / 0 | global / Secure |
| base | 31:20 | `idx` | identity `PA = (idx<<20) + offset` |

**AP gloss (T-290 standing note, `AGENTS.md`).** Under the measured
**`AFE=1`**, short-descriptor `AP[2:1]` decodes: `10` → **PL1 RO / PL0 no
access**; `00` → **PL1 RW / PL0 no access**. `AP[0]` (bit 10) is the
**access flag (AF=1, set)** in both words, so no AF fault either way.
`0x1D406` (`AP[2:1]=10`) is therefore **PL1 RO / PL0 no access**;
`0x15406` (`AP[2:1]=00`) is **PL1 RW / PL0 no access**. **The PL0 half is
never PL0 RW** — the T-413/T-285 "PL0 RW" label for `0x15406` is wrong
under `AFE=1` (T-416 §5.1, T-289 correction, T-420 B5). The payload runs
at **PL1**, so the RO→RW flip is exactly what is needed and nothing
more.

**Why that word (`0x15406`):** it is the **unique one-bit change** that
flips PL1 RO→RW while preserving every other attribute (Normal WB-WA,
shareable, AF set, XN=0, domain 0, same base). It is already the value of
the iCatos/sharemem sections (`0x400..0x77F`, `0x7FC..0x7FF`) on the same
live map, so its PL1-RW semantics on this silicon/state are not a new
invention. Any other bit (TEX/C/B/S/XN/domain) would change Coherency or
cacheability and is forbidden by design; the full-word driver check
(base included) is what makes cross-section mutants bite (§12).

**Per-copy instances (the two targets may share or split sections).**
On the 2026-12-15 boot the live chunks imply `idx ∈ {0x7CE,0x7CF}` for
R40 (`[0x7CE00000,0x7D000000)`) and `idx ∈ {0x7F6,0x7F7}` for R60
(`[0x7F600000,0x7F800000)`) — **different sections, provably on that
boot** (2 MiB chunks apart). On the **swap boot the PAs are re-scanned**
(§4.2), so the design never hardcodes these indices: it computes
`idx` from the live `PA` and handles all three placements — (a) same
section, (b) different sections, (c) span straddling a section boundary
→ **abort pre-write** (§4.4). Orders: **never two RW windows
overlapping** (remap A → write → clean → restore-verify A → remap B →
write → clean → restore-verify B). **No two-section fallback**: a
straddling 451 B span aborts; the design never splits the span across
two remapped sections (T-420 §3.2(f) N4).

**Descriptor storage (no staging remap needed for the edit).** The edit
word lives inside the 64 KiB self-map leaf `0x3F005415`
(`[0x3F000000,0x3F010000)` PL1 RW Normal WB-WA XN=0, T-416 §5.1) that
contains the L1 table, the L2 table and all Linux-window slots. The
table is already CPU0-writable; the Linux-window RO attribute does not
protect its own descriptors (CONFIRMED).

**C'-proven sequence adapted (per copy; deltas vs PA 0 flagged where
material).** PA 0's one-shot `L1[0]` remap was proven live
(`sidc-payload.py` mode-4; pa0-tail-probe plan §3; T-417 §4 table).
The adaptation deltas are: RO→RW is a **live-entry edit** (not
dormant→mapped), so the full-word `L1[idx]==0x<idx>1D406` gate includes
base bits; `TLBIMVA` targets the **section MVA (`idx<<20`)**, not 0;
descriptor clean is PoU but **data clean is PoC** (§5); masking CPU0
IRQ does **not** quiesce CPU1 (per-core tables isolate the *edit* from
CPU1 faults, but the *data* race remains — §5/F5). The order, per copy
**in one one-shot payload** (design Rev 2, amended by the two-phase
split below):

```
1  Counter guard (n==2 no-op, before cpsid) + CPSR save + cpsid i,f
2  Pre-checks (§4.4): L1[idx] full-word (in-payload, live),
    bound checks, length equality (the payload's 451 B span gate; the 294 B DER length is a HOST-side check per the §4.4 split), low-12 invariants,
    span-straddle + kernel-span checks. (TTBR0/TTBCR/DACR and the
    stock-byte check are re-scoped to the driver-side pre-arm per
    §4.4 Appendix C — not payload-enforced.) Any mismatch → refusal, NO table write.
3  Record original L1[idx] word in the output area.
4  STR remap (0x<idx>15406) via self-map → DCCMVAU (descriptor line, PoU)
   → DSB (SY) → TLBIMVA section MVA (idx<<20) → DSB → ISB.
5  Write 451 B owner PEM at the exact span [hit, hit+451).
6  PoC clean — R40: 8 lines; R60: 9 lines (§10.2) — DCCIMVAC by MVA to PoC
   → DSB → ISB (while still RW, before restore).
7  Read-back memcmp of 451 B vs owner bytes (must be exact).
8  Restore: STR original (bit-exact 0x<idx>1D406) → same maintenance
   (DCCMVAU → DSB → TLBIMVA → DSB → ISB) → verify read-back == original.
9  CPSR restore + tail-call; hook RMW restore + verify (driver-side); n==2 no-op re-entry.
```

> **Two-phase variance (2026-12-15, T-433 lead decision, option 2 —
> Appendix C).** The one-shot payload assembles 688 B; the proven
> writer-safe span admits 472 B (the T-433 STOP, `df3ea3b`). The
> sequence above therefore **splits at the PoC-clean boundary into
> two one-shot phases**, each ≤ 472 B, driven as **two rounds** of
> the proven vehicle (one invocation per phase per copy, in the
> pinned R40→R60 order):
>
> ```
> PHASE-1 (steps 1-6): guard + CPSR save/mask + pre-checks (authoritative)
>    + record + one-bit STR remap + maintenance + 451 B write + PoC clean
>    + CPSR restore + tail-call. ENDS PoC-clean with the remap live.
> PHASE-2 (steps 7-9): guard + CPSR save/mask + live-remap check
>    (L1[slot] must equal (idx<<20)|0x15406 — a failed live-check
>    refuses WITHOUT any write: nothing to restore) + 451 B memcmp
>    + bit-exact restore + maintenance + verify read-back + CPSR
>    restore + tail-call. EVERY refusal AFTER a passed live-check
>    restores first, then refuses (F0 = memcmp mismatch; F1 =
>    restore-verify mismatch).
> ```
>
> **Inter-phase state (stated plainly, new failure mode S6a, §3.3):**
> the hook is restored per round (the vehicle's per-round discipline),
> and the **L1 remap stays live across the seconds-wide inter-round
> gap** (RAM state; the inter-phase state's CPU0-RW exposure is
> UNMEASURED — the APP writes nowhere on this path, but no cited map
> proves it cannot touch the section mid-gap; see the S6a row for the
> honest bound). The copies may be evicted
> by Linux inside the gap (the T-429 semantics) — an eviction in the
> phase-1→phase-2 gap fails the phase-2 memcmp → the F0 restore +
> window-missed grade (an honest outcome, no flash).
> **The in-payload memcmp stays** (in phase-2): the write→memcmp gap
> becomes one round (~seconds); the torn-read F5 window is the same
> class, widened to the round interval, fail-closed.
> Ordered per copy as **R40-P1, R40-P2, R60-P1, R60-P2** (each copy's
> two phases sequential; §4.5 restated for the two-phase shape).
> Measured: phase-1 **472 B** + phase-2 **472 B**, each within
> `[0x40E4EF10,0x40E4F0E8)` (T-433 builder manifest).

### 3.2 What else shares the section (blast radius)

Statically the section is an arbitrary 1 MiB slice of Linux lowmem: all
256 × 4 KiB pages in `[idx<<20,(idx+1)<<20)` become PL1 RW to CPU0 for
the one-shot window. The first 4 MiB (`0x78000000..0x78400000`) hold the
3,486,368 B kernel Image + early page tables when
`PHYS_OFFSET=0x78000000`; beyond that, dynamic lowmem (page cache, slab,
page tables, heap, fragment allocations). **Exact occupancy is
runtime.** **Why acceptable for the one-shot window:** exposure, not
corruption — the payload stores **only** to the 451 B span (+ the one
descriptor word each way), verifies by read-back, and restores with a
verified round-trip; no other CPU0 store targets the section. The
residual risks are exactly (a) a wrong-index edit (§8 F1), (b) a fault
mid-window (§8 F2), and (c) a CPU1 torn read during the window (§8 F5).
If the live `PA` for **either** copy falls inside the kernel-image span
`[0x78000000,0x78400000)`, the swap **aborts pre-write** (kernel-adjacent
writes are out of scope).

### 3.3 The mid-swap death table (each intermediate state enumerated)

"Session dies" means the hook one-shot hangs, the USB link drops, the
payload faults (F2: `0x40001E40 → [FATAL]dead → [FATAL]multiple faults →
b .` spin, **no automatic reset** — power cycle recovers, T-414 S3), or
the owner powers off. The camera's flash was never written, so every row
recovers by a power cycle (battery pull if a USB thread is wedged); none
recovers by H13 (none needs it), and none leaves the camera armed (the
hook lives in RAM, cleared by reboot).

| State | Camera state at death | What the next power-on sees | Recovery |
|---|---|---|---|
| **S0** — dies before any remap (counter guard / pre-checks) | Stock L1, stock RAM key copies | Stock boot; R40/R60 are the stock key | Power cycle is optional; no write occurred. Re-scan or abort. **No flash risk.** |
| **S1** — dies after `STR` remap, before/during the 451 B write | One section RW to CPU0; span = mixed/part-owner bytes; section unrestored; other copy untouched | L1 table is RAM → **rebuilt from flash on the next boot** (`0x1D406` again); RAM key bytes cleared → stock key refilled from NAND | **Power cycle** (or battery pull). The torn span never persists (RAM cleared). Abort that sitting's swap; re-prime before any retry. |
| **S2** — dies after the first copy's write + PoC clean, before its restore | First copy = owner PEM (visible to CPU1 only if the §5 go held); section still RW; second copy still stock | Same as S1: L1 rebuilt, RAM cleared, stock key back in **every** copy | **Power cycle.** The half-swap never persists; no verify ran against it (verify requires the owner step, §4.6). |
| **S3** — dies after restore-verify of copy A, before copy B remap | Copy A = owner PEM (RAM-only); copy B = stock; L1 fully stock | Power-off clears copy A → stock restored from NAND on the next verify regardless | **Power cycle.** Same as S2. (A is always R40, §4.5 pin — the "next verify would read the page-cache owner copy" branch is therefore always-true if no power cycle were taken; but the session is dead, so this branch is moot; the design does not rely on it.) |
| **S4** — dies after copy B's write + clean, before its restore | Both copies = owner PEM; one section still RW | Same as S1/S2: L1 rebuilt, RAM cleared, stock back | **Power cycle.** The complete-but-unrestored swap never persists. |
| **S5** — dies after both restores, before the post-swap re-read / verify | Both copies = owner PEM; L1 fully stock; left fully-armed for the owner to start the menu verify | RAM holds the owner key **until** a power cycle — the only **fully-armed** state (S3 also holds the owner PEM pre-power-cycle, with the hook already restored — identical recovery), and it is cleared by any power cycle (the SetupMenu fail state carries no power-off instruction; powering off is the owner's recovery, not a forced step) | **Power cycle** if the window is abandoned; **or** the owner proceeds immediately to the menu verify + CANCEL (§4.6) while the sitting continues. Either way no flash was written. |
| **S6a** — dies **between the phases** (phase-1 PoC-clean with the remap live; the hook restored; phase-2 never ran) — **RETIRED by Appendix F (T-437): the self-contained restructure has no inter-phase remap state, so this state cannot occur; retained here as the superseded record** | Normal operation with CPU0's view of one 1 MiB section as PL1 RW (the inter-phase state's CPU0-RW exposure is **UNMEASURED** — inertness beyond "the APP never writes the Linux window" is stated as a bounded unknown, not a proof: the APP writes nowhere on this path, but no cited map proves it cannot touch the section mid-gap); the written copies hold the owner PEM in RAM, evictable by Linux at any time (the T-429 semantics) | The L1 table is RAM → rebuilt from flash on the next boot; RAM clears → the stock key refills from NAND | **Power cycle** (or battery pull). No flash written; nothing armed. The recovery and the no-flash claims stand; the inertness claim does not. If the inter-round gap exceeds the plan's bound, the sitting's stop discipline applies (abort; the window-missed grade) |
| **S6** — dies during the owner menu verify (after the swap completed) | Verify in flight; fail → `BrokenFW!` at the SetupMenu state (no flash); pass → the eStage=2 screen is reached (sitting 1: CANCEL per §4.6; the install is **never** offered — "proceed to install" is **sitting-2-only**) | Same RAM-only undo | **Sitting 1: power cycle** (the S6 fail = the post-swap `BrokenFW`, the O-BROKENFW row; the S6 pass = power off after CANCEL). No partial flash exists by construction (verify precedes the version compare and the engine; T-428 A2a). |

The S1/S2/S4 "section left RW" is **not** a persistent hazard: the
descriptor lives in boot-RAM (`0x3F004000`), not flash, so it cannot
survive a power cycle (§3.4). The design additionally minimises the RW
window itself (no driver delay between write and restore; per-copy
sequential), so S1/S2/S4 occupy the smallest achievable interval.

### 3.4 Why a power-off fully undoes it (the proof)

1. **The L1 table is RAM.** `TTBR0=0x3F00404A` → table at
   `0x3F004000` inside the 64 KiB boot-RAM window `0x3F000000`
   (T-051 Finding 36: reset `sp=0x3F010000`, `VBAR=0x40000000`, builder
   `0x400010A0`). A power-off clears it; the next boot rebuilds it.
2. **The flash descriptor table is untouched.** The swap's only table
   stores go through the CPU0 self-map to the RAM table. No NAND write,
   no SquashFS write, no container write is performed by any swap leg.
   The NAND reserved-block header and the first stage (UPD) bytes are
   never touched (AGENTS.md modification-artifact rule; T-402
   protected-region rule).
3. **The next boot rebuilds the window from flash.** The APP's MMU setup
   (the firmware boot builder `0x400010A0`) maps the Linux window fresh
   on each boot as `0x<idx>1D406` identity
   sections (the held F99 map is one example of the rebuilt state; T-416
   §5.1). The remap descriptor cannot survive because there is no
   flash copy of it to rebuild from.
4. **The RAM key copies are cleared and refilled from NAND.** T-429 V3:
   power-off clears the page cache and the fragment cache; the next
   verify reads the stock original from the compressed block/NAND
   regardless of swaps. The real key is back in **every** copy (page
   cache, fragment cache, NAND).
5. **Boot cannot reject on key grounds.** T-428 V3: every boot check is
   an unkeyed magic/sum. The rebuilt stock APP boots without any key
   check.
6. **Cold-boot selection is from flash, not from RAM (F104).** Finding
   F104 (T-297, H13 cold-boot selection): the first stage's cold-boot
   selection is instruction-accurate and validated; the one automatic
   volatile APP-independent route is a non-`.brn` file at the strap name,
   the `:DEF_FW2` boot is volatile-but-APP-dependent (not a recovery
   route), and failures never retry / never try `:DEF_FW1`. The swap
   touches none of its inputs (no NAND header change, no card file, no
   strap change), so its selection on the recovery boot is the stock
   selection. The honest bound — *which* record stock used remains
   UNKNOWN (HOLDS-SCOPED content, F104) — does not matter here: either
   record, if it boots the APP, boots it from flash.
7. **The menu then offers the stock file normally (CurrVer gate).**
   The install gate accepts only `NewVer > CurrVer` (T-392/T-393), with
   verify **before** the version compare (T-404 §5 / T-417 §8). Under
   the owner's 2026-12-13 scheme (T-402): stock candidate `2.00.06` vs
   running owner-image `CurrVer 2.00.00` → **installs (true rollback)**;
   the genuine stock file needs no build and its `0x1FC` /
   protected-region standing is the stock file's own. If no
   owner-signed image was ever installed (the swap-only case), CurrVer
   is still `2.00.06` and **no menu step is needed at all** — the power
   cycle alone is the revert (§7). **F105** (T-302 recovery matrix) is
   cited for its update-pipeline half: the card ISP writes Firmware1 =
   the container's `[0x1C,0x24)` APP bit-for-bit and **never rewrites
   the first stage** — the same protected-first-stage rule this design
   preserves by never flashing anything.

---

## 4. The session's shape, leg by leg

**The ask (TWO sittings, nothing armed afterward — owner's split,
T-432).** **Sitting 1 (the dry run):** ONE owner-gated, Tier-3 swap
session comprising: **Step 0 priming (same power-on) → own-boot scan
leg (full PAs + pattern class) → go/no-go re-run (LAST before the swap,
separate buffer) → in-session re-verification → both-copy swap legs
(sequential per copy) → post-swap re-read → owner-started menu verify
of the SAME pinned candidate → the confirm screen (eStage=2) →
CANCEL (the write-free chain) → power off. NO INSTALL in sitting 1
under any outcome (§4.6's button discipline; O-VIOL/O-FORBID).**
**Sitting 2 (the install):** chartered in §4.8 (its own Tier-3 go,
fresh power-on, re-prime, re-swap, verify, confirm, install).
Nothing persists except the host-verified log; the hook is restored
and verified every round; drivers return to fail-closed. **Any live
step is Tier 3 with its own go** (exact payload/driver hashes pinned;
a camera-side change voids the go).

**Ordering note (go/no-go vs swap).** The swap itself is the riskiest
write in the sitting. The go/no-go leg reads only already-mapped PL1-RW
words (no fault expected on the held map) and runs **LAST among the
new-address reads** (T-420 §2.2): the composed order is
`R0 baseline → scan → R-final context → advisory re-verification reads
(§4.4, never authorizes) → GO/NO-GO leg (separate buffer) → (only if
GO) swap legs with the authoritative §4.4 check → post-swap re-read →
restore/verify → final stability double-read`.
A go/no-go fault can then only destroy its own six words, never the
scan evidence already harvested. The swap proceeds **only** on a GO
(§5); a NO-GO/AMBIGUOUS/FAULT ends the sitting with no remap.

### 4.1 Step 0 — priming with the OWNER-SIGNED candidate (F1 fix: option (b))

> **Candidate-staging decision (F1).** The card file IS the verify
> candidate at both the priming attempt and the post-swap attempt, in
> the same sitting, with **no card change and no cable/box change**
> anywhere in the session. The pinned candidate is the owner-signed
> container built by the Tier-1 pipeline (§6) whose **SHA-256 is pinned
> in the Tier-3 go** (go-pinning rule); this design fixes its *identity
> and expected behaviour*, not its hash (no build in this task). Option
> (a) hot-swap is analyzed and refused in §4.1.3.
> **Candidate identity (owner's split requirement — WHICH BUILD and
> its flash-readiness).** The dry-run candidate is the **genuine stock
> 2.00.06 container re-signed with the owner's key** (content
> byte-identical to stock: same APP bytes, same container bytes except
> the version-scheme immediates, the recomputed `0x1FC` and the new
> `V` per §6.2 — so even a sitting-2 install of it would be a **stock
> reinstall**, not a mod). **Flash-readiness: not yet built** — the
> signing pipeline is §6's spec; the bytes are the Tier-1 chain's
> output and that chain starts only after this re-sign. Sitting 1
> therefore proves the swap + verify + cancel with the lowest-risk
> candidate by construction (any content doubt about the install leg
> is deferred to sitting 2, whose go pins the *content* as an install
> decision, §4.8).
>
> **Sitting-1 go gate (the critic's F5, distinct from the
> flash-readiness statement above):** before the sitting-1 go is
> issued, the built candidate must pass the **§6.2 offline verify** —
> its signature `V` checked against the owner's public key by the same
> RSA path the camera runs — so the sitting never starts with an
> unverified candidate. Flash-readiness remains the sitting-2 gate it
> is stated to be above.

#### 4.1.1 Priming sequence (same power-on)

Carried from T-420 §4.1 (T-421 deltas). The T-427-proven *OlderVer*
priming with the stock file is **not reused** (see §4.1.3): the swap
session's priming uses the pinned owner-signed candidate. The
cache-loading mechanism is identical — the verify reads the key per
verify regardless of the candidate's signature outcome (§4.1.2).

1. **Card (owner):** `EnablePTPAP.txt` (2 B) at root **plus** the pinned
   owner-signed candidate as `D:\FPUPDATE.DAT` (host-verified SHA-256
   == the Tier-3 go's pin; container ≈ stock size, candidate version
   `2.00.07`). **No `.brn` of any name.** Day-of attestation covers
   the candidate's presence during the session; the `.brn` attestation
   + PTP guard continue to apply. **No other company file is on the
   card** (the stock file is not present — see §8: a stock file on the
   card would invert the outcome).
2. **Navigate** to the firmware-update menu; start the update from
   `D:\FPUPDATE.DAT`. **Wait ~20 s staging + verify** (`copy` →
   cross-core verify `0x40583FC0 → 0xFC000200`). The owner-signed
   signature is checked against the **stock** key (trusted), so this
   attempt must fail at RSA — **after** the key has been read into the
   caches (§4.1.2).
3. **Receive the EXPECTED priming outcome: the SetupMenu `BrokenFW!`
   state** (the menu verify-fail: `BrokenFW!` drawn at state
   `0x40498F00`, the branch returning at `0x404992E8`; the SetupMenu
   entry is the copy `0x40498E98 (vfsFileCopy 0x401316B8)` then the
   verify `0x40498EA8 (0x40583FC0)` — the confirmed benign branch,
   T-429 V5 + T-430b R1). **The owner DISMISSES the dialog and backs out
   of the menu — powering off would void the priming.** The
   SetupMenu fail branch's call set is log/UI helpers only (no engine,
   no reboot, no power-off call — T-429 V5's wide census, re-confirmed
   on the SetupMenu path by T-430b R1(b)), so **the camera stays on and
   the session does not end**; the staged `H:\FW_TEMP.DAT` remains the
   owner candidate. (Dual-handler note: the boot/offer handler
   `FUN_405AE02C` — copy `0x405AE058`, verify `0x405AE068`, fail
   return `0x4048A68C/0x4048A690` — shares the same mechanism and the
   same benign fail set, but it is NOT this session's priming entry;
   the menu path has **no "Please turn OFF camera" prompt** — that text
   belongs to the boot handler's fail branch, quoted where the boot
   entry is meant.)
   **Cable in with the camera never powering off.** Do **not** remove
   `FPUPDATE.DAT` mid-sitting; it is removed only after the final
   power-off.
4. **`BrokenFW` at the SetupMenu verify screen is the EXPECTED
   outcome (grade O-PRIME, stay on) — it is not an abort.** Abort (NO
   SESSION, no cable) only on any other outcome: a pass or confirm
   screen (would mean the stock key already trusts the owner
   signature: anomaly), `OlderVer` at this step (would mean the wrong
   file is on the card: the version gate is *after* verify, so an
   OlderVer here means the candidate is not the pinned owner hash),
   `Copy Failed`, `BtTimeout`, any install-offer path, any power-state
   change, or hash mismatch. **The T-427-proven OlderVer priming is not reused; the
   OlderVer expectation is deleted from this session** (see §8: an
   OlderVer is now an always-anomaly row).

#### 4.1.2 Why the refused priming still loads R40/R60 (from the code)

**Yes — the staging loads the key into the caches before the refusal
ends the attempt.** The evidence chain (all validated, all cited):

- *Staging order (the SetupMenu priming entry):* the SetupMenu handler
  copies `D:\FPUPDATE.DAT → H:\FW_TEMP.DAT`
  (`vfsFileCopy 0x401316B8` called at `0x40498E98`) **before** the
  cross-core verify (`0x40498EA8 → 0x40583FC0`) — T-430b R1(a) /
  T-428 A2a / T-429 §5. (The boot/offer handler `FUN_405AE02C`'s
  equivalent copy at `0x405AE058` before `0x405AE068` is the same
  mechanism on the boot path — not this session's entry.) The
  staged `H:\FW_TEMP.DAT` IS the owner candidate from the first
  attempt, and remains so after the fail (the fail branch never
  deletes it).
- *Verify order:* the AbilityWiFi core calls, in order,
  `0x75C18 → header 0x74DC8`, `0x75C4C → version 0x74F7C`,
  `0x75CAC → hash 0x75008` (gen-check of the candidate),
  **`0x75CF0 → key loader 0x7538C`**, `0x75D50 → RSA verify
  0x75540` (`cmp r0,#1` at `0x75800`) — T-428 V1 (re-derived with
  argument traces + crypto proof). The owner-signed container's
  header is built by preserving the stock header fields (§6.2: magic,
  `data_len=T`, `sig_off=T`, `sig_len=0x100`, `hash_type=1`,
  `crypto_type=1`), so header-parse and hash **pass**; the key loader
  therefore runs.
- *Key read path:* `fopen("/etc/.bpub.pem","r")` (`0x15F24`) →
  `fread` directly into the 1 MiB heap buffer (uClibc direct-destination
  path, `svc r7=3`) → `generic_file_read_iter` →
  `pagecache_get_page` first, then `squashfs_readpage` →
  `squashfs_get_fragment` + `squashfs_copy_cache` — T-429 §2 (capstone
  re-derived). **This read populates the page-cache copy (R40) and
  the fragment-cache entry-0 copy (R60)** — the validated priming
  mechanism (T-416/T-429 read path), independent of whether the
  candidate's RSA check later passes.
- *Refusal after the read:* `BIO_new_mem_buf 0xC9BDC` + PEM wrapper
  `0xD66FC` parse the **stock** key successfully, then RSA fails
  (owner-signed `V` vs Fujifilm key) → nonzero → notify
  normalizes-to-1 → UI fail branch (strings, draw, return) with **no
  flash write** (T-429 V5). The caches persist (page clean/reclaimable,
  fragment not page-reclaimable, T-429 V3) — exactly the residency the
  scan will find.
- *Same file, same sitting, second attempt:* the fail branch's
  `return` exits the UI handler; the camera stays on; the owner backs
  out and re-enters the menu, where the SetupMenu handler re-copies
  the **same** `D:\FPUPDATE.DAT` and re-verifies it — now against the
  **swapped (owner) key**. No card change, no re-staging leg, no door
  step. (The dismiss-and-back-out UI step is the one micro-procedure
  the Tier-1/first-live-step plan must verify on the bench — see §12
  (the handoff's named targets); the code bounds it: dismissal is a
  normal UI return, the
  alternative (obeying the dialog) is the defined abort, and either
  way no flash can have occurred.)

#### 4.1.3 Why option (a) hot-swap is refused

**Option (a) — stock priming + pinned hot-swap of the card's file to
the owner-signed candidate after the swap legs — is refused.** The
analysis, safety first:

- *Card-door/power risk (decisive).* Pulling the SD card with the
  camera on — possibly through the battery/card door — risks a power
  cut that would void the volatile swap (and the priming) entirely.
  This is precisely the reasoning of the **owner's procedure change**
  reflected in the lead's card text (T-420 §4.1: the file *stays* on
  the card through the session; removing it mid-sitting "would mean
  pulling the card with the camera on — possibly the battery/card
  door and a power cut, which would void the priming"). Option (a)
  deliberately reintroduces the exact risk the owner removed. Whether
  a hot pull on this body cuts power **cannot be settled offline**
  (critic "What I could not check") — it must be refused, not bounded.
- *Timing.* Door-open → pull → file swap → re-seat → menu adds an
  unbounded human/mount interval between the second restore and the
  verify, widening the §4.7 gap beyond its minimal form and risking
  SD-mount errors mid-sitting. (Mechanically, the next menu attempt
  would re-copy the new `D:\` file — but the door step is the cost.)
- *Machinery risk.* A card pull interacts with the staged
  `H:\FW_TEMP.DAT`, the dialog/UI state, and the menu's card-mounted
  expectations in ways the held map does not describe.

**Option (b) has none of these:** no card pull, no door step, no
power-cut exposure, the file never moves, and the gap stays at its
payload-minimum (§4.7). **Chosen: (b).** A future revision may revisit
(a) only with a bench-proven card-handling procedure (outside this
design's scope).

### 4.2 Own-boot scan leg (full PAs + pattern class — O1)

**Design: the T-427 sweep driver's in-payload pattern sweep extended
with full-PA + pattern-class reporting** (the composed procedure's scan
mode, T-417 §5/§10 as amended by T-420 §3.2). One read-only leg:

- **Coverage:** in-payload sweep over `[0x78000000,0x7FC00000)` (124 MiB),
  62 × 2 MiB chunks, fixed round list, resume index, 30 s per-round
  host wall-clock ceiling (FWVerify 30 s precedent; breach ⇒ session
  abort, hook restored and verified). In-payload (not driver brute
  force: 124 MiB at 352 B/invocation is ~370k invocations — not a
  session).
- **Patterns (exact, from the T-427 sweep source):** PEM header 26 B
  (`-----BEGIN PUBLIC KEY-----`), DER prefix 24 B
  (`30 82 01 22 30 0D 06 09 2A 86 48 86 F7 0D 01 01 01 05 00 03 82 01 0F 00`),
  base64 prefix 32 B (`MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A`). A hit is an
  exact match of the chosen pattern; the payload stores the **PA**.
- **Required fix over the T-427 driver (O1, builder requirement):**
  per hit the payload emits `{full PA (32-bit), pattern class (PEM /
  DER / B64), L1 idx}` and the driver **logs all three verbatim** plus
  the chunk base and the `+27` separation. The T-427 log's low-byte
  sentinel (`[h&0xFF]`) and absent pattern class are **not** carried —
  this session's scan must surface the full PAs and the pattern class
  (R40 must be `{PEM, B64}`, R60 must be `{PEM, B64}`, no DER hits
  except a classify-and-report OTHER). The PA words already sit at
  `OUT+0x40+4*i` in the T-427 payload layout (up to 72 words); the
  builder adds the pattern-class byte per hit (one byte per hit alongside
  the PA word — exact layout is the builder's Tier-1 detail, the
  *reporting duty* is this design's). Until the builder provides it,
  there is no swap go. **Layout-B cap (critic F9, Tier-1 acceptance
  test):** ~0x160 B output/round fits the expected ≤4 hits, but the
  builder's layout must state its cap-overflow behaviour — **fail
  closed, never truncate silently** — as a Tier-1 acceptance test
  (the validator's disclosed blind spot; the owner package holds it).
- **R0 baseline + R-final (context/neighbours), read-only, unmasked:**
  R0 = CPU/MMU pins (`MIDR/MPIDR/CTR/CLIDR/SCTLR/ACTLR/PRRR/NMRR/VBAR/
  CONTEXTIDR`, `TTBR0/TTBCR/DACR`, `L1[0x780..0x7FB]` full-window dump,
  `L1[0x3F0]` + L2 leaf, hook family + COLDDATA tail). R-final =
  per-hit ±256 B context, first 64 B of the containing 4 KiB page,
  64 B around each candidate span, preceding 64 B (page-cache /
  fragment-entry headers), plus the span's first 64 B at the hit (the
  PEM-head confirmation the amended classification consumes);
  `L1[idx±1]` full words per hit (blast-radius neighbours); stability
  double-reads. R-final.b pointer reads
  (`msblk+0x10` array, inode-mapping flags) are **confirmatory only**
  (T-420 §3.2(a): the VAs are not fixed in advance; sweep hits supply
  the functional PAs de facto; residency/LRU is not a go-critical
  proof).
- **Hit classification (pre-declared, T-420 §3.2(b) + the operational
  decision rule, critic F3 — AMENDED 2026-12-16, Appendix E #9, from
  the run-4 live datum: the low-12 invariant is the PRIMARY class
  signal; the R-final context is the CONFIRMATION, not the override).**
  The owner reads every hit's class from the log's `{PA, pattern
  class, idx}` plus the R-final context reads. The rule is applied in
  the driver's post-processing on the harvested bytes; the payload
  never decides. Steps: **(i)** pairing first (unchanged): PEM hits
  pair with their B64 companions at `+27`; an unpaired hit is a
  **singleton — never a class** (OTHER; the pair rule is intact).
  **(ii)** the **low-12 invariant decides the class**:
  `R40 & 0xFFF == 0x000` ⇒ the PAGE class; `R60 & 0xFFF == 0x33E` ⇒
  the FRAGMENT class — when the hit is paired (the `+27` continuation
  present) **AND** the span's PEM head is verified (the harvested 64 B
  at the hit begin with `-----BEGIN PUBLIC KEY-----`). An invariant
  hit without its continuation, or whose PEM head does not verify (or
  has no head harvest), is OTHER (fail-closed). **(iii)** non-invariant
  low-12 hits ⇒ OTHER (the design's OTHER class, unchanged).
  **The surroundings veto is retired.** The run-4 live datum (T-433
  run 4 @ `c685eb2`): the page-cache copy at the perfectly
  4 KiB-aligned `0x7CF34000` (low-12 `0x000`, `+27` continuation
  present) was misjudged **HEAP** by the retired surroundings rule,
  because the preceding 64 B (the page IS the cached file page — its
  neighbors are the cache's own page-metadata class, T-429 §2)
  satisfied the old malloc-header heuristic; the fragment copy at
  exactly `+0x33E` (`0x7F7A933E`) classified FRAGMENT on the same
  surroundings. The old surroundings model described a heap, not a
  real cache page — the same fake-vs-live class as the `trigger()` and
  starved-REQ divergences. Surroundings are still harvested and
  logged (records, not signals). The HEAP class is therefore **retired**
  (no longer emitted): what was "HEAP" is now PAGE/FRAGMENT (head-
  verified invariant pairs) or OTHER (head unverifiable / singleton);
  every emitted hit still counts toward the `≤4 total` output cap (the
  cap protects the layout-B output budget and counts every emitted
  hit). **Safety of dropping the veto:** (a) the PA must still pair
  (+27) with a verified PEM head; (b) BOTH pairs must classify before
  any swap leg (pairs-present rule); (c) the driver-side pre-arm
  refuses on any non-stock span/slot (§4.4); (d) the in-payload
  low-12/L1 full-word checks govern the write; (e) a heap residue at
  an aligned base with a valid PEM head is the bounded §4.4 item-2
  residual (one transient +4 KiB page, RAM-only, power cycle clears;
  no flash write). **PAGE** means "the page-cache copy",
  **FRAGMENT** means "the fragment-cache page-21 copy"; **only PAGE +
  FRAGMENT may be selected**. A session whose only hits are OTHER (or
  whose PAGE and FRAGMENT pairs do not each contain one hit) is
  KEY-NOT-RESIDENT or AMBIGUOUS per §8.
- **Live fingerprint required to proceed (all, or abort):** exactly one
  PAGE pair + one FRAGMENT pair; chunk-consistent with the validated
  structure (R40 low `00/1b`, R60 low `3e/59` on the 2026-12-15 boot,
  but the **full-PA** check is the gate, not the chunk — see §4.4);
  `+27` PEM→B64 separations; straddle placement recorded (boundary
  position of each `[hit,hit+451)` span).
- **Pairs-present rule (owner's disposition, 2026-12-15, Linear XHF-652
  @ `acd4b324`; run-3 + validation arithmetic).** The run-3 boot's ~9
  spurious B64/DER matches are GENUINE memory occurrences — the fixed
  scan (Appendix E #6) would find both true pairs (the run-3 hits at
  the exact continuation offsets) **and still trip the >4-OTHER abort**
  if it were left armed against the pairs-present population. The owner
  has decided: **if the scan classifies the PAGE+FRAGMENT pairs (the
  low-12 invariants `R40 & 0xFFF == 0x000` / `R60 & 0xFFF == 0x33E`),
  the spurious OTHERs do not block** — the key is FOUND, the swap
  targets known, the spurious count recorded; the session proceeds to
  the swap legs. The >4-OTHER abort remains, unchanged, for the
  **no-pairs case** (genuine ambiguity: >4 total hits (HEAP included)
  with no PAGE+FRAGMENT pair classified, or any OTHER hit with no
  PAGE+FRAGMENT pair — preserved verbatim in §8 O-AMB). Original
  intent restored: a resident key can never spuriously trip the abort
  against the measured population. The classification itself, the
  pair rule and the low-12 invariants are untouched; the payload's
  72-word layout-B cap (§4.2 layout cap, fail-closed) still applies in
  both cases.

### 4.3 Go/no-go re-run — on the swap's own boot (O2)

**The T-420 leg, re-run in this sitting; the 2026-12-15 GO is not
carried.** The SMP question is **boot-scoped** (the critic's F2b gate /
SMP boot-bound; T-427 sign-off wording): a GO on one boot proves nothing
about the next. The swap session re-measures it in the same sitting:

- **Six CPU0-only reads** (T-420 §2.1, re-derived there from APP
  bytes; the payload never decides the branch): gate `[0x40E48C2C]` (4 B),
  result `[0x40E48C30]` (4 B), blob-A ACTLR `[0x40E48D20]` (4 B),
  state byte `[0x40E48D58]` (1 B, len honored exactly), mailbox
  `[0x5FC04000]` (4 B), blob-B ACTLR `[0x5FC041B0]` (4 B). Separate
  output buffer from the scan buffer; **LAST among new-address reads**
  (before the swap only if GO); fault-as-fault (a fault is INCONCLUSIVE,
  never SMP=0 / never a negative).
- **Quiescent snapshot** (T-420 B6): boot quiesced, update flow not
  mid-flight, no `0x20B`/`0x208` post or ack-poll in flight. A mid-read
  transient that mixes rows is AMBIGUOUS, never forced.
- **Interpretation (Row 5 FIRST, T-420 B6):** both markers
  (`result==1` **and** `mailbox==0x308`), `gate==0 & result==1`
  (impossible under the static model — never infer NORMAL from it),
  `result∉{0,1}` ⇒ **AMBIGUOUS** (record raw, NO-GO). Then: `result==1`
  ⇒ RESTORE-A (live value at blob-A field, inspect bit 6);
  `mailbox==0x308` ⇒ RESTORE-B (live value at blob-B field, bit 6);
  `gate≠0 & result==0` ⇒ RELEASE-FAILED (no restore proven);
  `gate==0 & result==0` ⇒ NORMAL (static `ACTLR=0x6040`, SMP=1).
  `state==1` alone is never B evidence; any non-`0x308` mailbox is no B
  (mailbox reuse named).
- **Go rule (§5):** GO iff live CPU1 `ACTLR` bit 6 = 1 (provenance from
  the table) **AND** CPU0 `ACTLR` bit 6 = 1 (`0x6040`) **AND** the
  target is shareable/cacheable **AND** caches enabled. NO-GO otherwise.
  There's no SCU bit to read (A7: `ACTLR.SMP` + cache enable; §7.2 SCU
  has no SW map; `PERIPHBASE+0x0000` Reserved; CBAR is the GIC base).

### 4.4 In-session re-verification before any write (O3)

**Two named checks, one governor (critic F4).**
**Advisory (pre-GO re-verification reads):** the composed-order reads
that re-read both spans before the §4.3 leg (`R0 → scan → R-final
context → advisory re-verification → GO/NO-GO → swap legs`). They are
**advisory only**: they warn early (a stale PA fails visibly before
the GO leg is spent) but **they never authorize the remap.**
**Authoritative (in-payload check):** the swap payload re-locates
**both** copies in-session and verifies them against the scan-captured
PAs inside steps 1–9 per copy (§3.1) — this closes the TOCTOU window
and **governs**. **If advisory and authoritative disagree, the
authoritative check wins** (the swap aborts; the disagreement is a
rescan finding, recorded as such). A stale PA fails closed but wastes
the sitting, so both checks are required (T-420 §3.1, the "settles
everything" replacement). **Any mismatch in the authoritative check
⇒ refusal code, NO table write, abort (no retry-blind-loop):**

1. **Low-12 invariants (the abort-if-mismatched gate):**
   `R40_hit & 0xFFF == 0x000` **and** `R60_hit & 0xFFF == 0x33E`.
   Both are invariants of the derived geometry (T-429 V4), not
   coincidences; they held live as `00/1b` and `3e/59` (low-8-bit
   projections).
2. **Target-byte check (RE-SCOPED, T-433 Appendix C — driver-side
   BLOCKING pre-arm, not advisory).** The payload implements **no
   in-payload PEM-header compare** (the 472 B span budget admits the
   §3.1 sequence with the load-bearing gates; the header + full-hash
   compare does not fit — T-433 validator F4). The stock identity is
   instead established by the **driver's blocking pre-arm round**
   (`t433_session_driver.pre_arm`, per copy immediately before that
   copy's phase-1): the proven read vehicle reads the L1 slot word +
   the 451 B span through the live translation and compares the slot
   against the held descriptor **and** the span byte-exact against
   the stock `etc/.bpub.pem` (`51527686…`, loaded and SHA-pinned in
   `real_run`, T-434 — the owner key is never the contrast). A
   mismatch is a REFUSAL **before any swap round is armed** (T-434,
   fake-link proven both directions: PASS on stock, REFUSE on
   non-stock). This is the blocking check; the REVERIFY leg above
   is the advisory one — the two are not conflated. **There is no
   in-payload "PEM-head" layer**: a look at the shipped bytes
   (no CP15 reads, no span-content compare — T-433c V1 census) shows
   the payload never examines the span's content. What is true
   about the re-scope, and what is not, is stated as the TOCTOU
   analysis below.
   **TOCTOU (quantified residual, T-434).** The validator's probe
   case — *a non-stock span at a low-12-valid PA whose L1 full word
   is stock passes P1+P2* (emulated on the shipped bytes: initial
   span `0x00`/`0xAA` reports `1`/`1`) — **is a real state**: a
   post-pre-arm eviction that *reallocates* the page to another
   file's cached copy presents exactly that state, and the payload's
   authoritative set (magic/len/low-12/bounds/straddle/L1 full-word)
   does not and cannot detect it. The claim "the TOCTOU window is
   bounded by the payload's low-12 + L1 checks" is **withdrawn** for
   the content case: low-12 + L1 bind the *location and section*,
   never the *bytes*. The residual is instead bounded as follows,
   and accepted as a quantified risk under the plan's stop
   discipline (the validator's own offered resolution, T-433c
   item 5):
   (a) *Narrowing.* The pre-arm runs immediately before each copy's
   phase-1 (pre-arm → P1 → P2, one round of transport/trigger
   between pre-arm and remap — the same seconds-wide window as
   §4.7), and reads through the live translation, so a wrong
   TTBR0 base that unmakes the slot read refuses at the pre-arm.
   (b) *Eviction alone is harmless.* The T-429 refill path
   (pagecache miss → squashfs → NAND) returns **stock** bytes, so an
   evict+refill of the key copy re-presents stock — the payload's
   checks pass on the right bytes. The residual requires the page
   to be *reallocated* to a different file's cache.
   (c) *Worst case of that residual.* The swap writes 451 B of
   owner PEM into another file's in-RAM cache page: a transient
   corruption of one 4 KiB page (the fragment's other 130,207 B
   and every NAND page untouched), discarded on reclaim (no
   `writepage`, no flash write on any path). The verify then reads
   the page-cache copy first and may PASS on it (an owner key
   visible in the *wrong* page) or, after a further eviction,
   refuse benignly (O-REF/O-BROKENFW). A change between P1 and P2
   fails the P2 memcmp → the F0 restore-first path (T-434 fake-link
   gap-evict case: restore + abort, slot stock). A power cycle
   clears RAM to the stock key; nothing persists. The probability
   is bounded by the §4.7 hard bounds (one page-cache reclaim /
   3 fragment loads in the seconds-wide window) and is **not
   rated** (§4.7).
   (d) *Why this form and not a byte restore.* Closing it in-payload
   needs the full compare the budget cannot hold (+80 B against the
   ceiling-exact 472 B span, T-433 F4). The pre-arm narrowing +
   the payload's location gates + the F0 restore path are the
   fail-closed layers that exist; the content swap between pre-arm
   and remap is the stated residual.
3. **Descriptor check:** `L1[idx] == (idx<<20)|0x1D406` **full word**
   (base included) for each copy's `idx` — **in-payload, live**
   (the payload compares the LIVE word it reads, not a driver echo).
   **TTBR0/TTBCR/DACR (RE-SCOPED, Appendix C):** the payload performs
   **no CP15 MRC reads** (same span budget). They are **not payload-
   enforced** — bounded removal, recorded plainly: the subsumption
   argument ("the L1 full-word check subsumes the table base") holds
   **only at pre-arm time** — the pre-arm reads the slot word
   through the live translation, so a wrong TTBR0 base that moves
   the table refuses there; a wrong base *after* the pre-arm is
   invisible to the payload (zero `mrc` in the bytes) and is part of
   the same quantified window as item 2. The R0 gate's host-side
   full-window dump (the T-422 table discipline — every word in
   [0x780, 0x7FB] vs the held map) retains the descriptor pins. L2
   leaf `0x3F005415` is likewise host-side (R0), not payload. Any
   mismatch ⇒ no swap.
4. **Bound checks:** each `[hit,hit+451)` lies within its section and
   within `[0x78000000,0x7FC00000)`; **kernel-span abort**: either copy
   in `[0x78000000,0x78400000)` ⇒ abort; **span-straddle abort**:
   either span crossing a 1 MiB section / page / fragment boundary the
   computed PoC loop cannot cover as written, or `P_frag` not
   4 KiB-aligned/contiguous ⇒ abort pre-write (no two-section split).
5. **Owner-key length gate (split, critic F4).** *Host-side (before
   build):* `len_owner == 451` **and** `len_DER == 294` (§6.1; any
   mismatch ⇒ regenerate the keypair; a 450/452 B key is never built).
   *In-payload (pre-write refusal):* the payload compares
   `len_owner == 451` only (it holds the PEM, not the DER — it cannot
   know 294); any mismatch ⇒ abort before any remap. The stock-hash
   half is the driver-side pre-arm duty (item 2, re-scoped). The 294 B
   half is a host/validator duty, the 451 B half is enforced twice
   (host + payload).

### 4.5 Swap legs (per copy, sequential — order pinned, two-phase per §3.1)

**Pinned order: R40 first, then R60; and per copy P1 then P2.**
Reason: R40 is the verify's direct source while resident (verified
first — the fastest feedback on whether the swap is visible at all);
R60 is the refill source (second). Within each copy, phase-1 (steps
1-6) then phase-2 (steps 7-9): the legs are **R40-P1, R40-P2,
R60-P1, R60-P2** — each copy's two phases sequential, **never two RW
windows overlapping** (one copy's window is fully restored before the
next copy's phase-1 remaps). Pinning makes the §3.3 S3 row
deterministic: A is always R40 (S3 is thereby always-true in its
parenthetical — the live S3 parenthetical always holds after pinning;
the S3 *recovery* is unchanged). The 451 B both copies are the **only**
Linux-memory writes; the fragment's other 130,207 B (64 other files)
are byte-untouched. **Pinning is rejected as primary** (T-417 §2:
`struct page*`/`pfn` mapping not in the held facts; CPU0 physical
writes bypass `PG_dirty`; SquashFS has no `writepage` — pinning would
only delay reclaim unpredictably). The ramfs single-page degenerate
branch does **not** apply unless the scan proves it (§4.2 degenerate
L5).

### 4.6 Post-swap re-read, the menu-verify leg (F1: SAME pinned candidate) + complete-PEM rule (V7-4) and the torn-key analysis — SITTING 1 ENDS AT CANCEL (T-432 split)

**After both restores, a read-only re-read round** (no remap — both
sections are RO again, PL1-legal) reads the 451 B at each `hit` and
checks: (a) **byte-exact `memcmp` vs the owner PEM** on both copies;
(b) **parse-valid**: the bytes are a complete SPKI PEM the `0xD66FC`
wrapper accepts (header + `\n` + base64 decoding to 294 B DER with the
SPKI prefix — the host-side check is spec layout + base64 decode; the
in-payload/validator check is byte-exactness to the verified owner
PEM). **Either check failing ⇒ abort the verify step** (the owner does
not start the menu update); recovery is a power cycle + re-prime (§8).

**The menu-verify leg (the F1 fix, continued).** No file substitution
occurs between the re-read and this leg. The owner — already at the
camera with the SAME pinned owner-signed candidate still at
`D:\FPUPDATE.DAT` (the card never moved; §4.1) — **backs out to the
firmware-update menu and starts the update from `D:\FPUPDATE.DAT`
again** (the same file that failed in §4.1, now verified against the
swapped owner key). The SetupMenu handler re-copies
`D:\FPUPDATE.DAT → H:\FW_TEMP.DAT` (`0x40498E98`) and re-verifies
`H:\FW_TEMP.DAT` (`0x40498EA8`). **The state machine from here is
T-431's (cited, not re-derived — census @ `be3a671`, independent
validation running in parallel; cited as the executed-code basis,
re-checked at §12.10):**

- *State 1 (pre-verify, eStage=1):* the **OK** virtual key posts
  `0xF1000036` with `[S+8]=1`, entering state body `0x40498E48` —
  copy, verify (`r0==0` pass required), then the version gate
  (`0x40498ED0`). On pass: `[+0x926]=0`, **eStage=2**, `[S+8]=0`, draw
  `0x4058E69C` (`VerMsgDrawer`), return 1. **The Creator's
  OK/Cancel/Return dialog (built at eStage=1 by `0x40486608`) is NOT
  cleared on the pass path — the same three keys stay live on the
  post-verify screen.**
- *Verify-pass + version-pass = the eStage=2 screen reached.* The
  version gate is REACHED only after the verify passed (verify
  precedes the version compare, §6.4); candidate `2.00.07` vs running
  `CurrVer 2.00.06` then passes the gate. **This screen is O-SEEN's terminus** (see below).
  (T-431 wording note: the VerMsg drawer formats only major/minor
  bytes — `: %X.%02X -> %X.%02X` — so it shows `2.00 -> 2.00` for the
  2.00.07 candidate; the owner recognizes the *state change* (pass
  block → version-message screen), not a patch-version string.)
- *The eStage=3 screen (OUT OF SCOPE for sitting 1):* OK on the
  eStage=2 screen re-runs the version gate (`0x40499048`), sets
  **eStage=3**, draws `0x4058E990` (`PowerMsgDrawer`). OK on the
  eStage=3 screen sets eStage=4, draws `0x4058EBD0`
  (`ProcessDrawer`) and **only then** calls the install boundary
  `0x404990E0 bl 0x40485D00`. **Neither OK is pressed in sitting 1
  (see the button discipline below).**
- *The cancel chain (write-free, CONFIRMED — T-431 §4):* Cancel (or
  Return) posts `0xF1000035` → back-key handler `0x40498D78` (the
  `ePreStg==0, eStage≠1` branch — **not** the stage-1 `bl 0x40452664`
  branch) → posts `0xF6000033` → `0x40498CD8`
  (`MSG_UI_SETUP_UPGRADE_CANCEL`) → holds eStage=**6**,
  `CancelDrawer 0x4058F9FC`, returns r0=1 at `0x404992E8`. The
  executed closure contains **zero** engine/NAND/RTC/file-write
  targets (any-cond whole-slice scan clean); the only storage-class
  calls are read-only resource loads; **`H:\FW_TEMP.DAT` is left on
  the card, unchanged/undeleted** (no literal user of its string in
  the closure). Power-off afterwards is clean (RAM-only state,
  nothing queued).

**The button-press discipline (hard procedure rule, owner-facing —
the T-431 divergence).** The same Cancel key exists one screen
earlier and does something different there; the procedure distinguishes
the screens by their state, not by the key alone:

| Screen (state) | What the owner sees | Press | What runs (code) | Press that is FORBIDDEN here |
|---|---|---|---|---|
| **eStage=1** (initial, pre-verify; `InitDrawer 0x4058E380`) | The version-up item as entered; OK/Cancel/Return live | **OK** (posts `0xF1000036`, `[S+8]=1` → state 1: copy+verify+version) | Copy `D:→H:` → verify → version gate | **NEVER Cancel/Return at eStage=1.** It routes `0x40498DE8 bl 0x40452664` → the para-save chain, which **can write `B:\USER_RES\*.BIN`** (UI settings files, conditional on a dirty checksum via `0x401275C0` → `0x401408E8 → vfsWrite`) — **the stage-1 divergence; NOT write-free**. Backing out of a *failed* attempt must go through the §4.1 dismiss-and-back-out path, never a Cancel press at this screen. |
| **eStage=2** (post-verify confirm screen; `VerMsgDrawer 0x4058E69C`) — **the sitting-1 terminus** | Version-message screen after verify+version pass (see wording note above); OK/Cancel/Return still live | **CANCEL** (posts `0xF1000035` → the write-free §2.4 chain → eStage=6 `CancelDrawer`) → back out → **power off** | `0x40498D78 → 0xF6000033 → 0x40498CD8`; no storage write; staged file left | **Do NOT press OK at eStage=2 in sitting 1.** OK advances to eStage=3 (`PowerMsgDrawer`), one press from the install boundary — out of sitting-1 scope. OK here is a defined procedure violation (see §8 O-FORBID). |
| **eStage=3** (power message; `PowerMsgDrawer 0x4058E990`) | Power-message screen | **NEVER ENTERED in sitting 1.** Reached only by OK at eStage=2 (above). | — | **OK at eStage=3 = the install boundary (`0x404990E0 bl 0x40485D00`) = the sitting's defined violation (§8 O-VIOL).** If the owner finds himself on this screen, the sitting has already violated the discipline: **do not press OK; press CANCEL (same write-free chain as eStage=2), power off, report the violation** — the install must not be crossed. |

**Sitting 1's ending (the split's defining sequence):**
1. eStage=1: press **OK** (copy+verify+version runs; §4.1's priming
   already loaded the caches — this is the post-swap attempt).
2. eStage=2 screen reached (visible state change after the ~20 s
   staging+verify; any `BrokenFW!` instead = O-BROKENFW, §8).
3. Press **CANCEL** on the eStage=2 screen (the write-free chain;
   state → eStage=6; staged `H:\FW_TEMP.DAT` left unchanged).
4. Back out, **power off** (the owner physically powers off; the
   camera is never left on with the owner key swapped beyond the
   sitting).

   **Stop-on-mismatch (explicit, the T-432 re-validation's C1):** the
   expected post-cancel condition is the `CancelDrawer` drawn and the
   state `eStage=6` — any OTHER screen or state after the CANCEL press
   ⇒ the sitting STOPS (the §8 stop discipline; nothing further is
   pressed).

   **No other events between the stages (explicit, C1):** the owner
   performs ONLY the stated presses (OK at eStage=1; CANCEL at
   eStage=2); any dialog, prompt, or state change beyond the drawers
   listed above ⇒ the stop discipline.
5. **No install under any outcome in sitting 1.** The eStage=3 OK
   (the install boundary) and the eStage=4/5 machinery are forbidden
   presses — stated as such in the session card and the log.

A verify-fail at step 1 (instead of a pass) is the benign O-REF
(§8); an `OlderVer` is the always-anomaly O-OLDERVER (§8 — wrong
file). **The candidate hash is named in every §8 row** (the pinned
SHA-256 from the Tier-3 go).

**Torn-key false-pass — handled explicitly (T-429 §5 bound).** What a
torn key does at verify, from the **confirmed fail path** (T-429 V5):

- *Torn that breaks the parse:* the key loader returns **5**
  (`mov r3,#5` at `0x754AC`/`0x75508`) on parse failure; the STA-side
  SetupMenu state-1 gate (`0x40498EA8` verify → `r7≠0` →
  `BrokenFW!` at `0x40498F00`, `Err=4`, `eStage=8`) posts the fail
  state and returns (the handler's return `0x404992E8`); the menu
  fail branch's call set is log/UI helpers only (no engine, no
  reboot, no power-off call — T-429 V5's wide census on the boot path,
  T-430b R1(b) on the SetupMenu path; the boot handler's
  `Check FW file FAILED` / `Please turn OFF camera` strings belong to
  the boot/offer entry only, not this SetupMenu session). **No flash
  write.**
- *Torn that parses but yields a wrong key:* RSA verify fails → the
  same nonzero → same fail branch. The live X115 refusal of the
  stock-signed-vs-mod container bounds this direction independently.
- *The one unobserved link (carried UNKNOWN):* the writer of the
  `+0x80` Result byte (T-413's named UNKNOWN). The byte-proven part is
  **nonzero Result ⇒ benign fail**. If the unobserved link broke the
  other way (*parse failure ⇒ Result stays 0*) the consequence would be
  a **false pass**, not a false fail. The design bounds it by never
  letting a torn key reach verify: the 451 B write + PoC clean +
  memcmp re-read happen **before** the verify, and a torn re-read
  aborts the verify step. "Torn key = benign" is therefore held with
  **high confidence, not certainty** — stated plainly as the residual
  (§9).

### 4.7 Minimising the swap→verify gap (V7-3): the actual gap, stated (F1 re-statement)

**The payload-side gap is zero extra steps by construction; the
host-side tail is eight read rounds.** The implemented sitting-1
tail sequence is: second copy's restore-verify (P2 of R60) →
**REREAD (4 read rounds: R40 2 + R60 2)** → **DOUBLEREAD (4 read
rounds: R40 2 + R60 2)** → the owner's menu verify. The §4.6 re-read
+ the stability double-read are both required safety proofs, not
dwell — but together they add 8 read rounds of host-owned interval
between the last restore and the verify, roughly doubling the
host-side clock of this window relative to a restore-only tail. The
owner — already at the camera with the **SAME pinned candidate still
at `D:\FPUPDATE.DAT`** — then starts the menu update from that same
file. There is **no card change, no cable change, no box change**
(the F1 fix makes the old "no card change" claim now literally true
rather than an implicit assumption), no driver delay between each
copy's write and its restore (the torn-read window §8 F5 is
minimised), and no extra scan round between the swap and the verify
trigger.

**Log expectation (T-434 closure).** The session log records the
**wall-clock from the second copy's restore to the verify start,
including both REREAD and DOUBLEREAD** — the actual interval, not a
prose "immediately". The per-round durations (transport + trigger +
emulation on the fake; wall-clock on hardware) are measured per leg
by the driver; the plan states the bound against the measured
numbers. Mistakes in this interval are fail-closed (O-REF).

**The unavoidable interval is the owner navigation** (back out of the
cable/session UI, enter the firmware-update menu, start the update
from `D:\FPUPDATE.DAT`, wait ~20 s staging + verify) — **seconds to
tens of seconds**, dominated by the human, not the payload. **Why
this is minimal:** every payload-side step that could interpose is
already required (restore-verify and the §4.6 re-read are safety
steps, not dwell); the only remaining lever would be pre-arming the
menu before the swap, which the procedure forbids (the swap session
must prove the re-verification and GO before any write, and the menu
verify must see the swapped RAM — it cannot be staged before the
swap).

**Boundedness (estimates vs hard bounds, critic F7).** The
seconds-scale interval is an **estimate, not a bound**: a page-cache
reclaim can occur in well under a second under memory pressure, so
success likelihood is **not rated** by this design (validator blind
spot 4). The **hard bounds** are: **one page-cache reclaim** (R40:
clean, unmapped, LRU-reclaimable; no `writepage`) **and 3 distinct
other fragment loads** (R60: 3-entry `msblk+0x10` cache;
`squashfs_cache_put` only decrements the refcount, never frees
contents; exact replacement order PROVISIONAL, bound = 3 entries).
Missing it yields the **benign refuse** (§8, O-REF), never a flash.
The session log records the actual wall-clock from second-copy
restore to verify start.

### 4.8 Sitting 2 — the install (charter; its own Tier-3 go)

**Sitting 1 proves the swap + verify + cancel; sitting 2 performs the
install.** No part of sitting 1's go covers sitting 2.

- **Its own Tier-3 go (fresh, after sitting 1's result).** The go
  pins: the swap payload + driver hashes, the candidate's **content**
  (which build — an install-go decision, not a default; sitting 1's
  re-signed-stock candidate is not carried as a default), day-of
  card-state attestation, owner at the camera, `.brn` guard +
  fail-closed drivers.
- **Fresh power-on, re-prime, re-swap, verify, confirm, install.**
- **Sitting-1 result feeds the go/no-go:** an O-SEEN sitting-1 result
  (confirm reached + cancel clean) is the necessary precedent; any
  §8 violation (forbidden press, unexpected dialog, wedged hook)
  stops the chain for diagnosis before any install go is sought.
- **The button discipline in sitting 2:** OK at eStage=1, OK at
  eStage=2 (→ eStage=3 power message), OK at eStage=3 → install
  boundary (`0x404990E0 bl 0x40485D00`) — with the install now
  authorized by its own go. Cancel at eStage=2/3 remains the defined
  abort without install. **Never Cancel/Return at stage 1** (the
  `B:\USER_RES` divergence applies in both sittings).

---

## 5. Coherence gate (unchanged — V7-5)

Both sides are Normal **shareable** (CPU0 Linux window `S=1`; CPU1
kernel `writealloc` `S=1` + forced S bit), so the attributes **permit**
hardware coherency. The key read is a **data** access (I-cache
coherency not involved). The writer's PoC clean (`DCCIMVAC by MVA to
PoC + DSB + ISB`, §3.1 step 6) pushes to the point of coherency so any
snooping core — or a later reader invalidate — observes the new bytes.
`DCCMVAU(PoU)` alone is a **named insufficiency** (stops at the inner
shareable domain; insufficient as a cross-core statement) and appears
in the failure table (F6). The small-scope note carries: the clean
covers only the lines touched by the 451 B writes (R40: 8 lines; R60:
lines 12–20 of page 21), never the fragment's 130 KiB.

**CPU1 `ACTLR.SMP` / SCU / L2 state is a named runtime UNKNOWN.**
The go rule is the A7's own semantics (DDI0464F §2.5/§4.3.31: `ACTLR.SMP`
bit 6 enables coherent requests; §7.2 SCU has no SW register map; T-418
X118): **GO iff** live CPU1 `ACTLR` bit 6 = 1 (provenance from the §4.3
table) **AND** CPU0 `ACTLR` bit 6 = 1 (`0x6040`) **AND** the target is
cacheable + shareable **AND** caches enabled; **NO-GO otherwise**
(AMBIGUOUS/FAULT → record raw, NO-GO; P2 visibility proof remains the
heavier DECISIVE fallback, not designed here beyond naming).

**Settling path (T-417 §3, validator fix 3b, carried verbatim in
substance):** the scan is CPU0-executable and reads CPU0's CP15 only.
`ACTLR.SMP` is per-core; **no CPU0-executable read of CPU1's `ACTLR`
exists**. Checked before claiming (negative): the held live L1 map
(`0x100..0x104` MMIO, `L1[0x3F0]` table, `0x400..0x7FF` identities) and
the held kernel maps (`spca6500_internal_map` `0xF1000000 → PA
0x3F000000` DPRAM per T-134/T-321) show **no proven SCU control PA
mapped and readable from CPU0 at PL1**. Consequently **abort is the
DEFAULT absent positive coherence evidence**: the §4.2 scan captures
the CPU0-side reads but the SMP-on branch has **no CPU0-only
"established" condition** beyond the §4.3 leg's branch evidence + live
field read. The route proceeds only with that positive evidence; until
then the swap is **aborted at the scan stage** (INCONCLUSIVE), never
"probably coherent". The validator should attack this point hardest
(§12).

**Reader side — two scoped branches (T-417 §3, unchanged):**

| Branch | Condition (scan-established) | Writer | Reader |
|---|---|---|---|
| **SMP-on** (expected) | Positive coherence evidence beyond the CPU0-only scan (§4.3 GO) | DCCIMVAC-to-PoC + DSB + ISB from CPU0 suffices; CPU1's next L1 miss/snoop hits PoC. | Next `read` after the clean observes owner bytes; the pre-existing stale CPU1 L1 line is snooped by the shared L2 (A7 requirement) — load-bearing assumption (PROVISIONAL until the live GO + the post-swap verify observes the owner key). |
| **SMP-off / SCU-off / unknown** | mismatch or unestablished | Same writer clean, **plus** a reader-side `DCCIMVAC`/`DCIMVAC` before the next verify is **required but not CPU0-executable**. | CPU0 cannot invalidate CPU1's L1. The design **does not claim** visibility; the live swap is **aborted** (no remap) unless a future experiment proves a CPU1-executable invalidate or a shared-buffer rendezvous (P2). |

**Ordering is load-bearing:** clean **after** write and **before** any
reader access; DSB separates the clean from restore; TLB invalidate
happens **before** the write, PoC clean **after** the write and
**before** restore. A reader invalidate before the clean is a named
ordering mutant (T-417 D5).

---

## 6. The signing pipeline (spec, carried from T-417 §7 — NO BUILD in this task)

Held verbatim in substance; the T-417 validator fix 2 corrections
(retired `pkeyutl -in signed.bin` forms fail in LibreSSL) are already
applied. This task produces **no image**; the pipeline below is the
spec the builder must implement after validation.

### 6.1 Key-pair generation (owner's, offline)

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out owner_priv.pem          # mode 0600, offline, never committed
openssl rsa -in owner_priv.pem -pubout -out owner_pub.pem
```

- `pubout` emits **SPKI PEM** (`-----BEGIN PUBLIC KEY-----`) — the
  format `AbilityWiFi` reads (`BIO_new_mem_buf 0xC9BDC` + wrapper
  `0xD66FC`). **Do not** use `-RSAPublicKey_out` (PKCS#1
  `BEGIN RSA PUBLIC KEY`) — wrong format, will fail the verifier's
  parse (§8 F8 named control).
- **Length gate:** `owner_pub.pem` **must be 451 B** and its DER
  (`openssl pkey -pubin -outform DER`) **must be 294 B**. If not,
  **regenerate** (RSA-2048 DER is 294 B when the modulus INTEGER needs
  no leading `0x00`; otherwise 295 B / PEM 452 B). The payload's
  pre-write refusal enforces the **451 B span gate** live; the **294 B
  DER length is enforced HOST-side** (the §4.4 split — advisory
  host-only vs authoritative in-payload). Record both SHAs; the
  private key never enters git.

### 6.2 Signing exactly as T-428/T-405 mapped and validated

`T = u32LE@header[+0x34]` (`data_len`); header =
`[T+0x100, T+0x500)` (last 0x400 B). **Signed data =
`[0,T) ‖ [T+0x100, T+0x500)` — everything except `V`
`[T,T+0x100)`** (CONFIRMED by code + OpenSSL positive/negative set,
T-405 §2.4, T-428 §2 crypto proof). Header fields to preserve: magic
`20 1f … 01`, version minor ≠ 0, `data_off=0`, `data_len=T`,
`sig_off=T`, `sig_len=0x100`, `hash_type=1 (SHA-256)`,
`crypto_type=1 (RSA)`.

1. **Start from stock** (`3c1c6629…5d68`, re-hashed; 11-part round-trip
   F117 per T-402) and apply the **version-scheme content edits**
   (V1 `0x36→0x37` at container `[0x08FE46C0,0x08FE46C1)`, V2
   `0xE3A02006→0xE3A02000` at `[0x09469DB4,0x09469DB8)`, V3
   `0xE3530006→0xE3530000` at `[0x09469F48,0x09469F4C)`, plus the
   functional edit for the intended mod — **each with its own builder
   check; any other byte change aborts**). **Mod-content scope
   (critic F8, stated plainly): T-430 decides no mod content.** The
   swap session's install, if reached, is the T-402 pipeline's image
   (the version-scheme proof and/or the named mod from its own task);
   "swap approved" must not be read as "a mod is approved".
2. **Recompute the `0x1FC` additive sum** per the validated T-402
   builder (32-bit LE word sum over `[0, u32@0x10)` zero → store
   correction at `[0x1FC,0x200)`; two independent implementations + a
   written-file re-check). **Order is load-bearing:** the correction
   word lies inside `[0,T)` and is therefore inside the signed data —
   **fix the sum before signing**.
3. **Extract signed data** `signed.bin = file[0:T] + file[T+0x100:T+0x500]`
   (`T` read from the header just written; assert the header fields
   above at the extracted offsets; end-exclusive).
4. **Sign (corrected protocol).** `pkeyutl` with `-pkeyopt
   digest:sha256` expects a **32-byte digest**; feeding the message
   yields `invalid digest length`. Use the digest-then-sign form (the
   same operation as the `RSA_verify`-shaped call at `0x757F4`):

   ```sh
   openssl dgst -sha256 -sign owner_priv.pem -out V.bin signed.bin
   ```

   Assert `len(V.bin) == 256`. (The `pkeyutl`-on-digest alternative,
   `dgst -sha256 -binary` → `pkeyutl -sign -pkeyopt digest:sha256
   -pkeyopt rsa_padding_mode:pkcs1`, is equivalent and also accepted.)
5. **Splice `V` at `[T,T+0x100)`** in a copy; leave everything else
   byte-identical (trailer `[0x09E1D16A,0x09E1D66A)` beyond `V` is
   `0x500` B: `V` + header; the header is already fixed in step 2).
6. **Offline verification (before anything is ever flashed; executed
   end-to-end by the T-417 validator on synthetic + stock `b9ef8b7a…`):**

   ```sh
   openssl dgst -sha256 -verify owner_pub.pem -signature V.bin signed.bin
   # MUST read "Verified OK" (owner image vs owner's key)
   openssl dgst -sha256 -verify etc_bpub.pem -signature stock_V.bin stock_signed.bin
   # MUST read "Verified OK" (control: the anchor is the stock key)
   # Cross-checks — BOTH MUST FAIL (wrong key / wrong bytes):
   openssl dgst -sha256 -verify owner_pub.pem -signature stock_V.bin stock_signed.bin
   openssl dgst -sha256 -verify etc_bpub.pem -signature V.bin signed.bin
   ```

   T-405 §2.4 is the precedent: stock verifies with the stock key;
   data-only / whole-file / `arg6=0x100` controls fail (T-417 D6/D7).

### 6.3 What the pipeline never does

Never computes `V` with Fujifilm's key (not held); never embeds the
private key in git; never builds an image in this task (spec only);
never treats a signature as proven without the offline verify above on
the **exact built bytes**.

### 6.4 Flash leg (carried from T-402) — headline first

> **A verifier-reject boot loop is recoverable by NONE of: a power
> cycle, a battery pull, a menu reflash, or H13.** (T-402 flash plan Rev
> 4 §Risk headline, verbatim — restated as this leg's opening line.)

Mitigations carried (T-417 §8, verbatim substance): the owner-key
verify passes **by construction** (owner-signed `V` verified offline vs
`owner_pub.pem` before flash, §6.2 step 6); the container sum is
**recomputed** with the T-402 builder discipline (`0x1FC` zeroed, two
implementations); the **genuine stock `3c1c6629…5d68` is the revert**
(not a build). The executed-verifier evidence is carried: the APP's
`0x40000338` routine emulated over stock and mod — **identical on every
image-driven leg**, in-range flipped-byte negative control
diverges/bites, blob-region flip inert with boundary documented
(@ `21504b3`); the ROM-leg bound stands as the **owner-accepted
residual** (T-399 cross-version diff + T-401 trailer census). The first
stage (UPD) and the NAND reserved-block header are **never touched**;
protected regions `P0/P1/P2/P3/P8/P10` byte-identical except the
sanctioned `0x1FC`.

**Version scheme (carried).** The gate compares **candidate container
FFSD_BRN** vs **running APP hard-coded CurrVer** (T-392/T-393;
live-confirmed equal-refuse by the PLAY check, T-402 pattern). Stock is
2.00.06/2.00.06 → equal refuses. The owner-signed image therefore
carries the **2.00.07 candidate / 2.00.00 running** asymmetry so that:
stock(2.00.06) → owner-image(2.00.07) **installs**; owner-image
running(2.00.00) → genuine stock(2.00.06) **installs (true rollback)**;
owner-image→owner-image reinstalls; stock→stock refuses. Verify runs
**before** the version compare (`0x40498EA8` verify → `0x40498ED0`
gate) — a version-correct but unsigned image fails at verify
(`BrokenFW`), exactly as the T-402 mod did live (Failure X115).
**Every future owner-signed mod reuses 2.00.07.**

**Revert sequencing (key-swap-specific).** After the swap, the camera
trusts `owner_pub`; a Fujifilm-signed stock file will **fail** verify
there. The revert is therefore **power cycle first** (restores
Fujifilm's key from NAND), **then** menu-install the genuine stock
(verify passes vs Fujifilm key; version 2.00.06 > running 2.00.00
passes). Attempting the revert while the owner key is swapped is a
defined refusal, not a flash. The log must record which key was trusted
at flash time.

---

## 7. Recovery story, confirmed (owner's order 4 — full confirmation)

The boxed statement in §0.1 is discharged here against the findings.
**Verdict: the story holds in full; no part of it fails to hold.**

| Link | Finding | What it proves | Holds? |
|---|---|---|---|
| Power-off restores the key in **every** copy (page, fragment, NAND) | T-429 V3 (eviction table: power-off clears both caches; next verify reads the stock original from the compressed block/NAND) | Revert step 1 (power cycle first) is sufficient and necessary; the swap has zero persistence | **Yes.** The swap holds no flash write in any leg (§4/§8), so there is nothing for the NAND to remember. |
| Cold-boot selection is from **flash, not from RAM** | **F104** (T-297): first-stage cold-boot selection mapped instruction-accurately; the automatic volatile APP-independent route needs a non-`.brn` card file at the strap name; `:DEF_FW2` is APP-dependent (not a recovery route); failures never retry / never try `:DEF_FW1`; a bad NAND RSV suppresses the automatic boot without an attempt | The swap touches none of F104's inputs (no NAND header change, no card file, no strap change), so the recovery boot's selection is the stock selection. The one honest bound — *which* record stock used remains UNKNOWN (HOLDS-SCOPED, F104) — is immaterial: either record boots the APP from flash | **Yes.** The swap cannot divert cold-boot selection because it never writes flash or the card. |
| Boot-time checks are **unkeyed**, so the rebuilt stock APP boots without a key check | T-428 V3 (B1/B2/B3/B4/B5; hook installer `0x40000918` corrected; no `bpub`/SHA-256 constants in APP/UPD/PA-0) | The post-power-off boot cannot boot-loop on the real key; the swap's kill criterion does not exist (§1.1) | **Yes.** The separate unkeyed-checksum boot-loop class is the *image builder's* duty (T-402), not this swap's — the swap flashes nothing. |
| First stage is **never rewritten** by the update pipeline either | **F105** (T-302): the card ISP writes Firmware1 = the container's `[0x1C,0x24)` APP bit-for-bit; no write is sourced from the loader region `[0x200,0xA2C00)` | The H13-first-stage preservation (AGENTS.md) holds for both legs (swap + install); the recovery file is the stock file's own bytes | **Yes.** |
| The menu **offers the genuine stock file** once the owner image runs | CurrVer gate T-392/T-393 + T-402 scheme (candidate `2.00.06` > running `CurrVer 2.00.00`; verify-before-version; T-402 header verbatim: *"the GENUINE STOCK (2.00.06 > 2.00.00) installs again: a true byte-identical rollback — the new 'revert' is not a build; it is the stock file itself"*) | Post-install revert is a menu install of the stock file, not a rebuild; verify passes vs the restored Fujifilm key before the version compare | **Yes.** Pre-install (swap-only) the revert needs **no menu step at all** — the power cycle alone suffices because CurrVer is still `2.00.06`. |
| The flash-leg headline | T-402 Rev 4 §Risk (§6.4, verbatim-first) | A verifier-reject boot loop is recoverable by **none** of power cycle / battery pull / menu reflash / H13 — hence the prevention gates (offline owner-verify + sum + executed-verifier) are mandatory, and the swap must never present an unverified image as installable | **Stated as the binding prevention duty** (§6.4). The swap design does not relax it. |

*If any part had failed to hold it would be stated here plainly. None
fails to hold; the only residual in this section is the builder's
unkeyed-checksum duty for the install leg, which is outside the swap's
scope and owned by the T-402 pipeline.*

---

## 8. Outcome table (every branch graded, each with its recovery)

Grades below are the *design's* pre-declared meanings for the session
log. "Seen / refuse / abort" are the three families; every abort is
pre-write unless stated, and every pre-write abort recovers without a
power cycle unless the camera is wedged.

| # | Outcome | Pattern | Meaning + grade | Recovery |
|---|---|---|---|---|
| O-PRIME | **Priming verify-fail (EXPECTED, §4.1)** | Candidate = pinned owner-signed hash; the SetupMenu verify returns nonzero → **`BrokenFW!` at the SetupMenu state `0x40498F00`, return `0x404992E8`** (stock key applied; §4.1.2; the boot handler's fail dialog applies only to the boot/offer entry, not this one) | Priming populated R40/R60; camera stayed on; session continues | Dismiss dialog, back out, cable in. **Powering off is the defined abort** (voids priming). |
| O-RES | **RESIDENT** (proceed) | Sweep finds PAGE + FRAGMENT pairs (both pairs classified, low-12 invariants hold, full PAs + pattern classes logged) — **regardless of the OTHER/spurious count** (pairs-present rule, §4.2; the OTHER count + spurious addresses recorded in the log line) | Swap targets captured on this boot; a resident key can never spuriously trip the abort | Proceed to §4.3/§4.4. |
| O-NR | **KEY-NOT-RESIDENT** | Sweep completes, **zero PAGE/FRAGMENT hits** (HEAP retired by Appendix E #9: heap-surroundings hits are OTHER-classified) | Key not resident in the swept window | Outcome recorded; **swap cannot proceed on this sitting's facts**; the swap decision waits. No write; power cycle not needed. Distinct from FAULT. |
| O-AMB | **AMBIGUOUS** | **>4 total hits (HEAP included) with no PAGE+FRAGMENT pair classified, or any OTHER hit with no PAGE+FRAGMENT pair** (the no-pairs ambiguity, preserved verbatim — the >4-OTHER abort remains for the no-pairs case only; with both pairs classified, OTHERs do not trigger O-AMB but O-RES); or §4.3 Row-5 gates (`result==1` **and** `mailbox==0x308`; `gate==0 & result==1`; `result∉{0,1}`) | Cannot classify safely | **Abort; NO-GO.** Record raw. P2 still open (§5). No write. |
| O-FAULT | **FAULT / ANOMALY** | Refusal code; `NOTHING-COPIED` sentinel intact; hang; 30 s ceiling breach; leg fault | Probe failed; no data; **never evidence of absence**, never zeros | Session aborts with hook restored + verified (except a wedged hook: power cycle; hook cleared by reboot). Record as **INCONCLUSIVE**, never as a negative. |
| O-NOGO | **NO-GO** (go rule unsatisfied) | §4.3 leg reads cleanly but bit 6 = 0 on either core, or non-shareable/non-cacheable target, or AMBIGUOUS/FAULT | Coherence cannot be asserted | **Abort; no remap.** The sitting ends; the swap decision waits for P2 or a future boot. No write. |
| O-SEEN | **Swap seen (working) — candidate-pinned (sitting 1)** | Both restores verify; §4.6 re-read `memcmp` exact on both copies; menu verify of the **pinned owner-signed hash** **passes** (verify event, not the confirm); version gate then **passes** (`2.00.07 > 2.00.06`) → **the confirm screen REACHED** (eStage=2, `VerMsgDrawer 0x4058E69C`) **+ CANCEL executed on that screen (the write-free chain, eStage→6) + power off**. **The four-part requirement: pinned hash + verify-pass + version-pass + the confirm screen REACHED. The confirm/install is NO LONGER part of O-SEEN** — a pass of any other file is **not** O-SEEN | **The dry run succeeded; no install occurred.** Power off; the owner key died with the RAM. Sitting-2 go is informed by this result (§4.8). |
| O-CANCEL | **Cancel executed (write-free, staged file left)** | CANCEL pressed at eStage=2 → `0xF1000035 → 0x40498D78 → 0xF6000033 → 0x40498CD8` → `CancelDrawer 0x4058F9FC`, state eStage=6, return `0x404992E8`; closure contains zero engine/NAND/RTC/file-write targets; **`H:\FW_TEMP.DAT` left on the card, unchanged/undeleted** (CONFIRMED, T-431 §4) | The cancel committed nothing; power-off clean | Back out, power off (the sitting-1 terminus). |
| O-FORBID | **Forbidden press: OK at eStage=2, or Cancel/Return at eStage=1** | (a) OK at eStage=2 advances to eStage=3 (out of sitting-1 scope); (b) Cancel/Return at eStage=1 routes `0x40452664` → **conditional `B:\USER_RES\*.BIN` writes** (T-431 §4.4); **(c) RETURN at eStage=2/3 (the critic's F3): only CANCEL is the census-validated post-verify press — Return's callback (`0x4047CDEC`) was not mapped as write-free, so Return is a forbidden press; press CANCEL instead**; **(d) any additional press during the in-flight ~20 s staging/verify (the single OK at eStage=1 is the only press until the eStage=2 screen appears — a double-OK is an unmodeled state-body re-entry: stop, report)** | (a) Procedure violation (no write yet — undo by CANCEL); (b) settings-file write occurred (not flash/engine, but not write-free) | (a) **CANCEL immediately** (the write-free chain from eStage=3), power off, **report the violation**. (b) Note the write in the log; the sitting's "write-free" claim is void for that leg — consult the validator before any install go. |
| O-VIOL | **Install boundary (SPLIT per the critic's F1: the recovery depends on whether the engine has FIRED)** | (a) The owner is ON the eStage=3 power-message screen with OK **not yet pressed** — the boundary is one press away, NOT crossed. (b) OK at eStage=3 **pressed** → `0x404990E0 bl 0x40485D00` (the install/commit engine, `0x405ADE18` at `0x40485E70`) has FIRED in sitting 1. | The sitting's **defined violation** (b only): the dry run crossed the install boundary under no install go. | **(a)** The §4.6 CANCEL route: **STOP. Do not proceed.** Do not press OK; press CANCEL (the same write-free chain from eStage=3), power off, report the violation. **(b) STOP. Do not proceed. DO NOT POWER OFF WHILE THE ENGINE RUNS — a mid-NAND-write cut is the one unrecoverable outcome (§6.4's headline: an interrupted flash leg can boot-loop recoverable by NONE of power cycle / battery pull / menu reflash / H13).** Let the camera reach its own terminal state — Done (eStage=5, the "wait PWR key" loop) or the fail drawer — then power off per the screen and **treat as a live incident, not a graded outcome** — report it immediately with the full log. **The dry-run candidate is the re-signed stock: a COMPLETED install is a stock reinstall (the installable content byte-identical to stock), recoverable via the §0.1 stock-menu route — the worst case is a benign reinstall, and the mid-write cut is the only way to make it unrecoverable.** |
| O-REF | **Verify refusal (benign, candidate-pinned)** | §4.6 re-read **fails** with candidate = pinned owner hash (owner does not start the verify — abort), **or** the menu verify of the **pinned owner hash** returns nonzero → **`BrokenFW!` at the SetupMenu state** (the O-BROKENFW row's dialog; the boot-handler wording applies only to the boot/offer entry) | Swap missed the window (eviction / replacement / torn / stale-CPU1) or key wrong — **fail-closed, no flash write** (CONFIRMED, T-429 V5 on the fail path; T-430b R1(b) on the SetupMenu branch) | Power cycle; **no flash occurred**. Diagnose (which copy stale? length? coherence?) before any retry; re-prime first. |
| O-OLDERVER | **OlderVer at verify step (always anomaly)** | Either attempt shows `OlderVer` (candidate `2.00.06` vs running `2.00.06`) | **Wrong file on the card** (stock, not the pinned owner hash): pre-swap OlderVer is impossible (the version gate is after a failing verify, §4.1); post-swap OlderVer means the candidate is not the pinned hash | **Abort; do not proceed.** Check the card's file hash; power cycle not needed (no write). |
| O-GATEFAIL | **Post-swap version-gate failure, non-OlderVer (the critic's F2)** | The menu verify of the pinned owner hash PASSES, then the version gate fails with anything other than the OlderVer wording | A verify-pass makes this NOT O-REF (the swapped key was accepted); the gate's non-OlderVer refusal is an anomaly class the census did not enumerate | **Abort; do not proceed.** No flash write occurred (the T-431 interval is UI/state-only). Back out, power off, report the exact on-screen wording; the sitting grades verify-pass with the gate anomaly recorded. |
| O-COPYFAIL | **The staging copy failed: Copy Failed / BtTimeout at any attempt (the critic's F2)** | The `vfsFileCopy` staging step fails or times out before any verify ran | The candidate never reached `H:\FW_TEMP.DAT` intact; the verify never ran; no flash write | **Abort; do not proceed.** No power cycle needed (no engine ran). Back out, power off; diagnose the card (the file's hash, the card's health) before any retry. |
| O-BROKENFW | **BrokenFW POST-SWAP (candidate-pinned; distinct from the priming-time `BrokenFW` = O-PRIME)** | Menu shows `BrokenFW` for the pinned owner hash (verify-fail at the SetupMenu screen, version-correct candidate — T-402 X115 class). **The distinction: `BrokenFW` at the §4.1 priming step is the EXPECTED outcome (O-PRIME, stay on); `BrokenFW` at the §4.6 post-swap verify is this row (the anomaly, power cycle).** | Same benign meaning as O-REF at the other UI entry; no flash write | Power cycle; diagnose as O-REF. No flash occurred. **Precedence (the critic's F6): where a state could read as two rows, the more specific wins — the SetupMenu fail-screen state is O-BROKENFW; O-REF covers the §4.6 re-read failure and the non-screen refusal paths; the priming-time `BrokenFW` is O-PRIME (expected).** |
| O-AB | **Abort (pre-write)** | Any authoritative §4.4 gate fails (low-12 mismatch, L1 full-word mismatch, stock-hash mismatch, kernel-span / straddle, owner PEM length ≠ 451) | No remap, no key write — by design | No write occurred; regenerate keypair or re-scan; power cycle not needed. |

### Failure-mode table (each with recovery; carried from T-417 §11 with T-430 deltas)

| # | Failure | Immediate effect | Persistence / recovery | H13? |
|---|---|---|---|---|
| F1 | **Wrong PA / in-image stale base** → wrong 1 MiB remapped; 451 B written into kernel/slab/page-table RAM | Kernel panic / hang during window; possible silent corruption | **Power cycle** clears RAM corruption; no NAND write yet (pre-flash). Post-flash variant = §6.4 boot loop. | No (volatile) |
| F2 | **Wrong descriptor bit, missed `DCCMVAU`, missed/wrong `TLBIMVA`** → write faults (`0x40001E40`: `[FATAL]dead` → `b .` spin) | One-shot payload spins; USB thread dies; camera unresponsive | **Power cycle** (battery pull if USB thread wedged). No reset is expected from the fault path. | No |
| F3 | **Restore-verify fails** (read-back ≠ original) → section left RW | 1 MiB exposed; next fault/overlap corrupts RAM | Defined abort: **immediate re-restore attempt once + verify**; if still mismatched, **abort all — power cycle before any menu action; do not install**. | No |
| F4 | **Owner PEM ≠ 451 B (payload) / DER ≠ 294 B (host); stock-hash mismatch; low-12 mismatch; span-straddle; copy in kernel span** | Refusal before any remap (by design — T-430 §4.4 split gates) | No write occurred; regenerate keypair or re-scan; power cycle not needed. | N/A |
| F5 | **CPU1 torn read during window** (kernel/verify reads the span mid-write) | Concurrent verify observes torn 451 B → parse/verify failure for that attempt only | Retry verify after restore (next `fread` is per-verify); no persistent effect. Window minimised (no driver delay between write and restore); **not** a flash risk. | N/A |
| F6 | **SMP-off / `DCCMVAU(PoU)`-only clean** → CPU1 stale (reads Fujifilm key) | Menu install **refuses** (pre-version) — safe refuse | Power cycle; abort swap (no-go per §5 scope). No flash occurred. | N/A (pre-flash) |
| F7 | **Page eviction and/or 3 fragment loads before menu verify** → original returns | Same safe refuse as F6 | Power cycle; redo swap closer to verify (the §4.7 gap). No flash occurred. | N/A (pre-flash) |
| F8 | **DER/parser reject** (wrong PEM format / `0xD66FC` semantics) | Verify fails → refuse. PKCS#1 `RSA PUBLIC KEY` is the named control. | Regenerate SPKI keypair; no flash. | N/A |
| F9 | **Flash-leg verifier-reject boot loop** (boot-time reject after menu install) | Camera boots into a verifier-reject **loop** | **Recoverable by NONE of power cycle / battery pull / menu reflash / H13** (§6.4 headline). Only prevention: offline owner-verify + sum + executed-verifier gates before flash. | **No — headline** |
| F10 | **APP loads then crashes post-handoff** (passes menu, crashes in app) | Reboot into the **same crashed APP** (S2 coverage boundary, checkpoint 3 §3.3) | **H13 does NOT cover** (by S2). Power cycle does not help if the crashed APP is in NAND. | **No (S2)** |

### Session stop conditions (any → session ends, no retry-blind-loop)

Refusal code · `NOTHING-COPIED` sentinel intact · `L1[idx]` ≠ full-word
expectation · TTBR/TTBCR/DACR mismatch · zero hits (O-NR) · >4 hits or
ambiguous (O-AMB) · either copy in the kernel-image span · span-straddle
· owner PEM length ≠ 451 B (payload) · stock-hash mismatch · low-12
invariant mismatch · **CPU0 `ACTLR` SMP ≠ 1** · AMBIGUOUS/FAULT go/no-go
(O-AMB/O-FAULT/O-NOGO) · per-round wall-clock > 30 s (F-WD) · any
non-verify-fail outcome or power-state change in priming (§4.1) · **absent positive
coherence evidence** (abort default, §5). Post-session: hook restored
and verified, drivers fail-closed.

---

## 9. Bounded residuals (each with its stated handling — not papered over)

| # | Residual | Grade | Handling in this design (bounded, not papered over) |
|---|---|---|---|
| R1 | **`0x413DA534` writer enumeration** — which receive path stores the WiFi-registered `H:\<name>` string (T-428's named best next check) | **NOT PROBED at design time; writer-side CLOSED by T-428b (`6daf07a`, sole writer = the `0x9040` memset+memcpy with hardcoded `H:\` prefix, ≤ 0x28 B; the `/`/`..` traversal caveat carried as out-of-phase-scope)** | **Bounded by the `H:/D:` prefix gate** (T-428 V2): even a user-planted arbitrary name cannot address the installed firmware through this API — non-`H:/D:` names produce an empty filesystem path and fail; a `%s` after the prefix (even with traversal) still names at most a *candidate file* the verifier parses as a container (a PEM/rootfs file fails the header parse → benign refuse), never the installed firmware (which is not a Linux file). **Design handling:** the cheap offline pre-check (enumerate the writers of the `0x413DA534` / `+0x56` buffer) is **optional** — included as a bounded Tier-0 task if the lead wants the writer-side proof; the swap proceeds without it because the prefix gate already bounds the worst case (a staged self-signed candidate after power-off is refused as a candidate, never a boot loop — T-428 §4). Carried as **bounded**, never as closed. |
| R2 | **RAM-resident dispatch INCONCLUSIVE** — runtime-computed function pointers with no ROM constant source | **Formally INCONCLUSIVE** (T-428 V4: pointer / `movw` / `BLX(imm)` / `LDR`-user / copy-caller / getter censuses all PROBED with **0 hits**; RAM-resident pointers NOT PROBED) | **Immaterial to the kill criterion and to this design:** the verifier additionally requires a valid path + IPC; boot never constructs a verify request (Start sole-caller chain complete, T-428 V2/V3). A runtime pointer would itself need a ROM source, and every ROM-source census found none. **Design handling:** carried as a named bound; the swap never depends on indirect dispatch (it uses the direct `0x40583FC0` flows only via the menu verify, §4.6). No live probe is designed for it. |
| R3 | **`+0x80` Result-byte writer UNKNOWN** (T-413's named UNKNOWN; T-429 §7 U7) | **UNKNOWN** | The APP-side zero/nonzero test, the fail branch, the loader's return-5, the notify normalize-to-1 logic and the live X115 refusal bound the benign conclusion (T-429 V5). The unobserved link is *parse failure ⇒ nonzero Result byte*; the false-pass direction is bounded by the §4.6 complete-PEM + re-read rule ("torn key = benign" with **high confidence, not certainty** — §4.6). **Design handling:** the swap never lets a torn key reach verify; a torn re-read aborts the verify step. No writer-enumeration is designed here (offline, optional — see R1). |
| R4 | **Full hit PAs on the 2026-12-15 boot** | **UNKNOWN** (unlogged; T-429 §7 U1) | **Not needed and not carried:** the swap boot re-scans (§4.2, O1) and never hardcodes PAs from the T-427 log. The 2026-12-15 full PAs are not reconstructible and the design does not pretend otherwise. |
| R5 | **Exact fragment-cache replacement order** (which entry a 4th fragment evicts) | **PROVISIONAL** (T-429 V3) | **Not load-bearing:** the bound (3 entries, not page-reclaimable) is the held-code fact; the design treats the window as bounded by 3 loads and verifies promptly (§4.7). |
| R6 | **CPU1 ACTLR/SCU/L2 runtime state at the swap boot** | **UNKNOWN** until §4.3 reads it | **Handled by the §4.3 re-run + §5 abort default** — never assumed from a prior boot. |

---

## 10. Declared numbers

### 10.1 Session / vehicle numbers (proven vehicle, reused by reference)

| Number | Value | Source |
|---|---|---|
| Linux window | `[0x78000000, 0x7FC00000)`, 124 MiB | T-416 §5.1 |
| Sweep chunks | 62 × 2 MiB (`CHUNK=0x200000`, `NCHUNKS=62`) | T-424/T-427 |
| L1 table | `0x3F004000`, 8 KiB (2048 entries); `TTBR0=0x3F00404A`, `TTBCR=0x21`, `DACR=1` | T-416 §5.1 |
| Window slots | `0x780..0x7FB` (124); slot `0x3F004000+4*idx` (`0x3F005E00..0x3F005FEC`); L2 leaf `0x3F005415`; `L1[0x3F0]=0x3F006401` | T-416 §5.1 |
| Layout B | code from `0x40E4EF10`, output at `0x40E4EB00`; ~0x200 B code + 0x160 B output per round; never `[0x000,0x400)` (COLDDATA) | T-417 §6 |
| Per-round ceiling | 30 s host wall-clock (FWVerify 30 s precedent); breach ⇒ abort, hook restored | T-420 §2.6 |
| FWVerify timeout | `0x7530` (30,000) on queue `0xFC000200` | T-429 V5 |
| Priming wait | ~20 s staging + verify; **verify-fail EXPECTED — the SetupMenu `BrokenFW!` state (owner candidate vs stock key, §4.1)**; camera stays on after dismiss (the SetupMenu fail branch returns at `0x404992E8`, no power-off call) | T-429 V5 + T-428 V1 core order + T-430b R1 (T-427 OlderVer priming not reused) |
| `n==2` second invocation | deterministic **no-op** (counter guard before `cpsid`) | proven H12 |

### 10.2 Swap numbers (this design's new/changed counts)

| Number | Value (§) |
|---|---|
| Swapped span per copy | **451 B** `[hit, hit+451)`, UTF-8 SPKI PEM |
| Owner DER | **294 B** (SPKI); `e=65537`; RSA-2048 |
| R40 PoC lines | **8** (`ceil(451/64)=8`, span `[0,451)` of the page) |
| R60 PoC lines | **9** (`86846%64=62`; `62+451=513` B; lines 12–20 within the page, `page_base+0x300..+0x540`; `ceil(513/64)=9`, lines 1356..1364 of the fragment copy — the old 8-line fragment loop would cover only 450 span bytes, leaving the final byte stale) |
| R60 page position | page **21** (`86846>>12=21`), offset **`0x33E`**; span `0x33E..0x501` (inside one page: `0x501≤0x1000`) |
| R40 page position | page base, offset **`0x000`**; PEM `0x00`, b64 `+27 → 0x1B` |
| Fragment 0 | `start_block 0x1782D7`, compressed `0x11A0A` → decompressed **130,658 B**; 65 files share it; swap writes **451 B**, leaves 130,207 B untouched |
| Descriptor edit | `0x<idx>1D406 → 0x<idx>15406` (bit 15 clear only); restore bit-exact + verify |
| Commit numbers | T-428 `683b920` + validation `51c1805`; T-429 `6657d27` + validation `d6cc85b`; T-427 sitting `db2b284` |

---

## 11. Vehicle reuse by reference (not redesigned here)

The H12 hook delivery (`+0x890` FreeNode `blx`, k=0 grain; k=1 `0x124A`
zero-pop variant selectable — `sidc-payload.py` comments, T-239/T-280):
the payload is a **callee** — preserve `r4–r11`, `sp`, return via `lr`
(AAPCS; the m2s r4/r5 wedge precedent, T-300). It runs **inside the
`0x1027` hook window**, never writes window offsets `[0x000,0x400)`
(COLDDATA record), respects layout-B budget (code from `0x40E4EF10`,
output at `0x40E4EB00`; ~0x200 B code + 0x160 B output per round),
honours the `n==2` deterministic second invocation as a **no-op**,
uses the **merged gadget `0x40002740`** for code publish where code
publish is needed (not for data PoC), and restores the hook slot
RMW-verified before reseat. **Masking:** the swap legs mask IRQ/FIQ on
CPU0 (the C' shape — they perform table writes, unlike the unmasked
read legs, T-420 §2.2 decision (a)); the **read legs run unmasked**
(T-420 §2.2: pure already-mapped reads need no masking; unmasked keeps
the boot-armed software watchdog F69 serviced; masked time 0 ms).
Pre-flight `.brn` guard + C-3 re-guard, day-of card attestation
(`EnablePTPAP.txt` at root, no `.brn` of any name), owner at the
camera, `SESSION_APPROVED` set by the lead only for this session's
plan, fail-closed drivers, nothing armed afterward. **Unmasked sweep
note (T-421 Delta 1):** the §4.2 sweep + every read round runs
unmasked with the op-inventory evidence of T-420 §2.2 (counter guard +
descriptor checks + already-mapped reads only; no `cpsid`, CPSR
untouched; no page-table stores, no `TLBIMVA`, no cache maintenance).

---

## 12. Handoff — what the independent validation must check (named targets)

The validator is asked to **attack the following points hardest**,
with fresh address/base mutants (the T-367 discipline: mutate the
compared ADDRESS/BASE, not only the branch). Each target states its
pass condition; a fail on any load-bearing target fails the design.

1. **Descriptor exactness (§3.1).** Re-derive `0x<idx>1D406` /
   `0x<idx>15406` from the held F99 capture (`a3a49196…`) + the
   T-416 §5.1 field table; re-check the `AFE=1` gloss (PL1 RO/RW, never
   PL0 RW) and that the edit is **bit-15-only**. Fresh mutants: bit16
   clear, `idx±1` base, wrong L1 base `0x3F005000`, wrong `TLBIMVA`
   MVA — all must fail the full-word checks. Confirm the R40/R60
   9-line PoC arithmetic (`62+451=513`, lines 1356..1364; 8-line
   wrong-count mutant covers 450 B and must be caught).
2. **Two-copy target set + corrected layout (§1.2/§4.5).** Confirm the
   R40/R60 assignment, the 32×4 KiB page-array layout, the page-21 span
   `[0x33E,0x501)`, and that `[hit,hit+451)` (not a block base) is the
   target. Confirm page-only / fragment-only each fail for the stated
   mechanistic reasons (T-429 V4), and that HEAP/OTHER exclusions +
   the ≤4-hits rule are the only selection rules.
3. **Mid-swap death table + power-off proof (§3.3/§3.4).** Attack
   every S-state (S1–S5): is there any state in which the camera would
   boot-loop, flash, or stay armed after a power cycle? Confirm the
   F104/F105/CurrVer links (§7) — is any link overstated? (Particular
   attention: the F104 UNKNOWN-record bound, the pre-install vs
   post-install CurrVer distinction, and the "no part fails to hold"
   claim.)
4. **O1 scan fix (§4.2).** Confirm the builder requirement is real:
   the T-427 driver *cannot* report full PAs + pattern class as built
   (low-byte sentinel only) and the design's requirement (per-hit
   `{PA, pattern class, idx}` logged) is minimal and sufficient.
   Mutant: a payload emitting low bytes only must fail O1.
5. **O2 re-run rule (§4.3).** Confirm the §4.3 table (Row-5-first),
   the quiescent-snapshot assumption, and the §5 go rule reproduce
   T-420 §2.3/§2.4 exactly (incl. the B5 AP gloss correction and the
   `gate==0 & result==1` → AMBIGUOUS rule); confirm the design nowhere
   carries the 2026-12-15 GO as evidence for the swap boot.
6. **O3 + torn-key rule (§4.4/§4.6).** Confirm the low-12 invariants
   + stock-hash + full-word L1 checks are abort-if-mismatched
   **before** any remap (mutants: low-12 off-by-one, `idx+1`, stale
   stock hash). Confirm the torn-key analysis (§4.6) against the
   confirmed fail path — does any torn shape reach verify without the
   memcmp catching it? Does the false-pass bound ("high confidence,
   not certainty") follow from T-429 §5?
7. **Gap claim (§4.7).** Is "payload-side zero extra steps" true of the
   specified leg order? Is the owner-navigation interval honestly
   separated from the payload gap? Are the eviction bounds (one reclaim
   + 3 loads) correctly cited?
8. **Signing + flash headline (§6).** Re-derive `signed =
   [0,T)‖[T+0x100,T+0x500)` from `0x75008`/`arg6` + the OpenSSL set
   (T-428 §2 crypto proof); confirm the `0x1FC`-before-sign order, the
   SPKI format gate, and that the §6.4 headline is verbatim-first and
   the power-cycle-before-stock-revert ordering is required, not
   optional. Confirm the F9/F10 rows and the H13 column.
9. **Candidate staging (F1) + candidate-aware table (§4.1/§4.6/§8).**
   Confirm the §4.1.2 chain from the code (copy-before-verify order;
   core order header→hash→key→RSA so the key loads before the refused
   RSA; key read path R40/R60 via `generic_file_read_iter`; fail-branch
   `return` with log/UI-only call set, camera stays on) and that the
   same-file second attempt follows code-wise (re-copy + re-verify,
   §4.1.2). Confirm option (a)'s refusal (the owner's procedure-change
   reasoning in T-420 §4.1 + the offline-undecidable card-door
   question) and §4.7's restated gap (no card/cable change now
   literally true; estimate-vs-bound with success likelihood unrated).
   Confirm §8 names the candidate in every row (O-SEEN requires the
   pinned owner hash; O-OLDERVER is always-anomaly; O-BROKENFW/O-PRIME
   are distinct graded rows); confirm the §4.2 operational
   classification rule (FRAGMENT-continuity vs PAGE-vs-HEAP
   surroundings; indeterminate ⇒ OTHER; HEAP counts toward ≤4 but
   satisfies nothing); confirm the §4.4 dual naming + split length
   gate; confirm the R40→R60 pin (§4.5).
10. **The split + cancel census (§4.6/§4.8/§8, T-431).** Confirm the
    eStage state machine from the code (version-gate pass → eStage=2
    VerMsg `0x4058E69C`; OK at 2 → gate → eStage=3 PowerMsg
    `0x4058E990`; OK at 3 → eStage=4 + ProcessDrawer + install
    `0x404990E0 bl 0x40485D00`; cancel chain `0xF1000035 →
    0x40498D78 → 0xF6000033 → 0x40498CD8 → 0x4058F9FC → eStage=6`);
    the post-verify cancel is write-free (zero engine/NAND/RTC/file
    targets; `H:\FW_TEMP.DAT` left unchanged) with fresh
    address/base mutants (the T-431 M1–M8 family must still bite);
    the stage-1 divergence (`0x40452664` → `B:\USER_RES` writes) is
    correctly excluded from sitting 1 by the button discipline;
    O-SEEN = confirm reached + CANCEL + power off (the four-part core
    plus the two closing requirements — six in full; install no longer
    part of O-SEEN); the eStage=3 OK = O-VIOL (defined violation, with
    the fired/not-fired recovery split); sitting 2 is its own go with
    content pinned (§4.8).
11. **The two-phase payload (§3.1 variance, T-433).** Confirm each
    phase ≤ 472 B in the proven span (`[0x40E4EF10,0x40E4F0E8)`),
    the split point (PoC-clean boundary), the phase-2 refusal rule
    (F0/F1 restore FIRST; a failed live-check refuses with no write),
    the new S6a row (remap live across the inter-round gap;
    power-cycle recovery), the R40-P1→R40-P2→R60-P1→R60-P2 leg order,
    and the one-shot quarantine STOP preserved (`cddd9610…9001c`).

**Single best next experiment (offline, smallest):** independent
validation of the split touch (new target 10: the eStage/cancel model
+ the candidate-aware O-SEEN/O-CANCEL/O-FORBID/O-VIOL grading model)
plus target 11 (the two-phase payload model + the S6a row) plus a
re-run of the D1–D11 regression gates to prove the split left
the validated substance intact (descriptor, death table except S6/S6a,
recovery, O1/O2/O3 mechanics unchanged). This validation must
confirm: O-SEEN is satisfiable only by the eStage=2 screen + CANCEL
+ power off with the pinned hash (no install path remains inside
O-SEEN), and the stage-1 Cancel can never be graded write-free. It
settles whether the split design may proceed to the plan-critic for
re-sign-off.

---

## 13. Result

**PASS (design, Rev 2 + critic revision + owner's split) /
INCONCLUSIVE (live).** The swap-session design is specified end to end
on the validated T-428/T-429 foundation, split into sitting 1 (the
dry run: verify to the confirm screen, CANCEL, power off, no install)
and sitting 2 (the install, its own go) per the owner's decision —
owner's three requirements + validator's V7 conditions addressed with
citations, the write path analyzed as its own risk class (exact
descriptor, intermediate states, mid-swap death table, power-off undo
proof), the leg-by-leg session procedure and the candidate-aware
graded outcome table (F1/F2, option (b) owner-candidate priming) with
every failure mode's recovery, the recovery story confirmed against
F104/F105 + the CurrVer gate, the bounded residuals carried with their
handling, and the declared numbers pinned. Live readiness depends on
the independent validation (§12, incl. the split target 10 + D1–D11
regression) + the plan-critic re-sign-off + the owner's Tier-3 goes —
none of which this revision ran. **NO BUILD:** no payload bytes, no
update image, nothing deployed were produced; `tests/` write-denial
deviation is N/A (no harness was built or run for this design-only
revision; the T-417/T-420/T-427 harnesses are cited as regression
gates, not re-run).

*Offline, read-only. Report defects; do not fix. The lead owns
canonical grades and the Linear record.*

---

## Appendix — citation index (for the validator)

| This design cites | Commits / hashes |
|---|---|
| T-428 census (kill criterion) | `683b920`; validation `51c1805` (`research/validation/T-428.md`) |
| T-429 structure (two copies, refill, benign fail) | `6657d27`; validation `d6cc85b` (`research/validation/T-429.md`) |
| T-417 base design (validated) | `research/patches/T-417-key-swap-design.md` (PASS @ `6f8161d`) |
| T-420 go/no-go + amendments (incl. T-421 deltas) | `research/patches/T-420-gonogo-design.md` |
| T-416 facts (descriptor decode, L1 map) | `research/disassembly/T-416-key-swap-facts.md` §5.1; capture `a3a49196…` |
| T-427 sweep sitting (priming proven; driver limitation) | `db2b284`; log `98af6e5a…` |
| Version scheme (CurrVer 2.00.00 < 2.00.06 rollback) | T-402 (`scripts/images/t402_build_mod.py` header; T-392/T-393 gate) |
| F104 cold-boot selection (H13) | T-297 (validation `6ee64f7`; runbook §60) |
| F105 recovery matrix / card ISP (first stage never rewritten) | T-302 (checkpoint 2026-12-04-feasibility-map) |
| F69 watchdog (unmasked reads) | T-420 §2.6 (consumer `0x401EEDF4`, period 4,000,000) |
| Plan-critic EDITS REQUIRED (F1 blocking, F2–F5, F6–F10) | `research/critiques/2026-12-15-t430-design-signoff.md` @ `7a1db71` |
| T-430 Rev 2 validation D1–D11 (regression) | `research/validation/T-430.md` @ `024c94b` (129/129) |
| T-431 confirm/cancel census (split — eStage machine, write-free post-verify cancel, stage-1 divergence, UI-only interval) | `be3a671` (`research/disassembly/T-431-confirm-cancel-census.md`) |
| T-428b writer census — **`0x413DA534` residual closed** (writer-side) | `6daf07a` (`research/disassembly/T-428b-413da534-writer-census.md`) |

## Appendix A — change log: critic revision (2026-12-15, F1–F10)

**Invariant honored:** every delta below is listed; **D1–D11 validated
substance (§§3, 5, 7, 9, 10.2, O1/O2/O3 mechanics) is untouched except
where F1 necessarily touches the session flow** (§4.1/§4.6/§4.7/§8 +
the §0/§10.1/§12/§13 sentences that name that flow). No foundation
(T-428/T-429) was re-derived.

| # | Delta | Location | Substance vs D1–D11 |
|---|---|---|---|
| Critic F1 | Priming redesigned to **owner-candidate priming (option b)**; expected priming outcome is the verify-fail dialog; option (a) hot-swap analyzed + refused (card-door/power procedure-change risk, offline-undecidable); §4.1.2 traces the refused-priming cache load from the code (copy-before-verify; core order header→hash→key→RSA; `generic_file_read_iter` R40/R60; fail-branch return) and the same-file same-sitting second attempt; §4.6 menu-verify leg added (verify → version → confirm as three distinct events, same pinned file, no card change); §4.7 gap re-stated (no card/cable change now literally true) | §4.1 (+§4.1.2/§4.1.3), §4.6, §4.7, §0, §10.1 | **Session flow only** — the write path, death table, recovery, O1/O2/O3 mechanics unchanged |
| Critic F2 | §8 made **candidate-aware**: every row names the candidate (pinned owner hash); O-PRIME (priming fail, expected), O-SEEN (requires pinned hash + verify-pass + version-pass + confirm), O-REF (pinned hash), **O-OLDERVER (new, always anomaly)**, **O-BROKENFW (new)**; the F1 inversion is closed by construction (successful swap + owner candidate = pass; failed swap = fail) | §8 (+§4.6 three events) | **Table only** — no gate changed |
| Critic F3 | §4.2 PAGE/FRAGMENT/HEAP **operational decision rule**: `(i)` low-12 provisional → `(ii)` R-final context decides; FRAGMENT = fragment-continuity (non-zero plaintext after span + buffer-interior before); PAGE vs HEAP = page surroundings vs malloc header + 1 MiB-zero-run; **indeterminate ⇒ OTHER**; **HEAP counts toward ≤4 but satisfies nothing** | §4.2, §8 O-RES/O-NR/O-AMB | **Classification only** — the byte gates (low-12, stock hash) unchanged |
| Critic F4 | §4.4 split into **advisory (pre-GO, never authorizes)** vs **authoritative (in-payload, governs)**; disagreement rule (authoritative wins); length gate split host (451+294) vs in-payload (451 + stock hash only); §8 F4 row updated | §4.4, §8 F4 | **Naming/gov only** — the check set is unchanged |
| Critic F5 | Copy order **pinned R40→R60** (direct-source first = fastest feedback); §3.3 S3 parenthetical made always-true | §4.5, §3.3 S3 | **Pin only** — the recovery is unchanged |
| Critic F6 | §9 R1 bound tightened to **candidate-only, never installed firmware** (traversal may leave `/media/diskh/` but names only a candidate file that fails the header parse) | §9 R1 | **Wording only** |
| Critic F7 | §4.7 : the seconds interval is an **estimate, not a bound** (reclaim can be <1 s; success likelihood unrated); the hard bounds are the eviction mechanics | §4.7 | **Honesty only** |
| Critic F8 | §6.2 step 1: **T-430 decides no mod content** (the install, if reached, is the T-402 pipeline's image; "swap approved" ≠ "a mod is approved") | §6.2 | **Scope only** |
| Critic F9 | §4.2 : the **layout-B cap-overflow behaviour (fail closed, never truncate silently)** is a Tier-1 acceptance test | §4.2 | **Builder duty only** |
| Critic F10 | §3.4 : "APP builder" → **the APP's MMU setup (the firmware boot builder)** (disambiguated from the image builder, §6) | §3.4 | **Word change only** |
| §12/§13 | Validation targets extended (new target 9: staging + candidate-aware table) + D1–D11 regression demand; result re-stated as Rev 2 + critic revision, PASS(design)/INCONCLUSIVE(live) | §§12–13 | **Procedure only** |
| Declined | None. F6–F10 were all applied (see above); Q4's R1 scheduling is the lead's Tier-0 filler-task decision (not a design gate) | — | — |

## Appendix B — change log: owner's split (2026-12-15, T-432 / XHF-679)

**Invariant honored:** the write path (§3), descriptor, O1/O2/O3
mechanics and recovery story (§§0.1/§7) are **untouched** except the
rows the split necessarily touches (S6, the outcome table, the §4.6
ending, the new §4.8); §9's R1 grade is updated to writer-side CLOSED
(its own row above — so "§9 untouched" would be false); the hygiene
words applied are N1/N2/**N3** (three, not two). The T-431 census is
cited, not re-derived.

| # | Delta | Location | Substance vs validated D1–D11 |
|---|---|---|---|
| Owner's split | **Split into sitting 1 (dry run: …→ confirm screen → CANCEL → power off, no install) and sitting 2 (install, own go, §4.8)**; §4.6 ending rewritten to the T-431 state machine (eStage=2 VerMsg reached = O-SEEN terminus; eStage=3 OK forbidden; install boundary forbidden); CANCEL uses the write-free chain (`0xF1000035→0x40498D78→0xF6000033→0x40498CD8→0x4058F9FC`, eStage=6, `H:\FW_TEMP.DAT` left); §4 ask + §0 verdict re-stated as two sittings | §4 (intro), §4.6, §4.8 (new), §0 | **Session ending only** |
| Owner's split | **Button-press discipline (hard rule): OK at eStage=1; CANCEL only at eStage=2; NEVER Cancel/Return at eStage=1** (the `B:\USER_RES` stage-1 divergence, T-431 §4.4 — conditionally not write-free); on-screen cues per drawer (Init/VerMsg/PowerMsg/Process/Cancel) incl. the major/minor-only wording note | §4.6 | **Procedure only** |
| Owner's split | **O-SEEN regraded:** pinned hash + verify-pass + version-pass + the confirm screen REACHED (install no longer part of O-SEEN); **+ CANCEL executed + power off** (the original four-part plus the
  two closing requirements — six in full); new rows **O-CANCEL** (write-free, file left), **O-FORBID** (OK at eStage=2 / Cancel at eStage=1), **O-VIOL** (install boundary crossed = defined violation); F7 reworded to verify (not install) | §8 (+S6, §4.6) | **Table only** — no verify/swap gate changed |
| Owner's split | **Sitting-2 charter (§4.8):** own Tier-3 go; fresh power-on, re-prime, re-swap, verify, confirm, install; **candidate content pinned at that go (install decision, not a default)**; sitting-1 result feeds its go/no-go | §4.8 (new) | **Charter only** |
| Owner's split | **Candidate identity (§4.1):** the dry-run candidate is the **re-signed stock 2.00.06** (the installable content byte-identical to stock — the container's version field and signature `V` differ per §4.1/§6.2; even a sitting-2 install = stock reinstall); **flash-readiness: not yet built** (signing pipeline = §6's spec; bytes = the Tier-1 chain after re-sign) | §4.1, §6.2 | **Identity only** |
| Owner's split | **S6 recovery updated:** "proceed to install" is sitting-2-only; sitting-1 S6 = power cycle (install never offered); S5 wording aligned (the SetupMenu fail state carries no power-off instruction) | §3.3 S5/S6 | **Recovery row only** |
| Critic N1 | §0 does not name the boot dialog as the session's missed-window outcome (the SetupMenu `BrokenFW!` is the operative outcome, §8); the boot dialog is named only where the boot entry is meant | §0 | **Prose only** (N1) |
| Critic N2 | §4.6 names the SetupMenu handler (`0x40498E98` copy / `0x40498EA8` verify) for the re-copy, and the torn-key trace names the SetupMenu fail state (`BrokenFW!` at `0x40498F00`); `FUN_405AE02C` appears only in dual-handler notes | §4.6 | **Hygiene only** (N2) |
| Critic N3 | §1.2 boot-handler wording disambiguated in parentheses (correct as a T-429 V5 fact; the SetupMenu state is `BrokenFW!` — §4.1/§8), so the three occurrences are not conflated | §1.2 | **Prose only** (N3) |
| R1 closure | §9 R1 grade updated to **writer-side CLOSED by T-428b (`6daf07a`)** (sole writer = `0x9040` memset+memcpy, hardcoded `H:\`; the traversal caveat carried as out-of-phase-scope); the design handling (candidate-only bound) is unchanged | §9 R1, Appendix index | **Grade only** |
| §12/§13 | New validation target **10** (the split + cancel census + D1–D11 regression); result re-stated as Rev 2 + revision + split, PASS(design)/INCONCLUSIVE(live) | §§12–13 | **Procedure only** |
| Declined | None. | — | — |

## Appendix C — change log: the two-phase variance (2026-12-15, T-433)

**Invariant honored:** the descriptor (§3.1 word + field decoding),
the leg order (R40→R60 pinned), O1/O2/O3 mechanics, the recovery story
(§§0.1/§7) and §9 residuals are **untouched**. Only the §3.1 sequence
shape (split at the PoC-clean boundary), the new S6a row, the §4.5
order restatement and the header verdict change. The one-shot 688 B
quarantine (`t433_swap_code-OVERSIZE.bin`, `cddd9610…9001c`) is
preserved as the STOP record, not edited.

| # | Delta | Location | Substance vs validated D1–D11 |
|---|---|---|---|
| Two-phase variance | **§3.1 split at the PoC-clean boundary:** phase-1 = steps 1-6 (guard, CPSR, pre-checks, record, one-bit remap, maintenance, 451 B write, PoC clean); phase-2 = steps 7-9 (memcmp, bit-exact restore + maintenance + verify, CPSR restore + tail-call). Per-copy legs ordered **R40-P1, R40-P2, R60-P1, R60-P2**; **every phase-2 refusal after a passed live-check restores first, then refuses (F0/F1); a failed live-check refuses without any write.** Measured: **472 B + 472 B**, each within `[0x40E4EF10,0x40E4F0E8)` | §3.1, §4.5 | **Sequence shape only** — the gates, orderings and recoveries are unchanged |
| Two-phase variance | **Inter-phase state stated plainly:** the hook restored per round; the L1 remap live across the seconds-wide inter-round gap (CPU0-RW exposure UNMEASURED — the S6a honest bound; the APP writes nowhere on this path, but no cited map proves it cannot touch the section mid-gap); the copies evictable in the gap (T-429); an in-gap eviction fails the phase-2 memcmp → the F0 restore + window-missed grade | §3.1 variance box, §3.3 S6a (new row) | **New failure mode only** — its recovery (power cycle) is the established one |
| Two-phase variance | **Header verdict + §0 re-stated** (the one-shot → the two-phase shape); the garbled "third revision" fragment repaired | Header, §0 | **Prose only** |

### Fix pass (2026-12-15, validator F1–F7, T-433 RE-VALIDATION)

**Invariant honored:** no finding's fix changes the validated
descriptor, the leg order, O1/O2/O3's grades, or the recovery story;
the in-payload record (F4) restores payload-honesty. The gates now
**execute the real instruction stream** (a class implementation —
capstone decodes, the gates' own stepping executes; the hand-model is
retired as evidence and kept only as a secondary check).

| # | Fix | Location | Substance |
|---|---|---|---|
| F1 | **Low-12 compare repaired** (`0x33E` vs the AND result, not vs `0xFFF`): P1 R60 no longer refuses outright (the byte defect that made R60 every-time E1) | `t433_swap_p1.s` | **Byte fix** |
| F2 | **r0-clobber repaired:** the write loop destroys REQ base in r0; the clean now recovers PA arithmetically (`PA+451 − 451`) instead of reloading via the clobbered base (the F2 spin class eliminated) | `t433_swap_p1.s` | **Byte fix** |
| F3 | **OUT/REQ overlap removed:** the PEM is split (336 B PLACE + 115 B OUT spare) and the REQ narrowed to a 32 B header in the HDR gap — no pre-write store lands in the PEM span | `t433_swap_p1.s`, `t433_swap_p2.s`, driver | **Byte + layout fix** |
| F4 | **§4.4 re-scoped (design amendment, lead's variance):** the TTBR0/TTBCR/DACR + stock-byte checks move to the driver-side pre-arm (they cost +80 B against a span with zero free bytes — the full set was costed and cannot fit with the §3.1 sequence); the in-payload authoritative set is magic/len/low-12/bounds/straddle/L1 full-word (live); the **L1 original is payload-recorded** (OUT+0x34) and phase-2 **restores the CONSTANT stock word `(idx<<20)|0x1D406` while comparing the record against REQ+8** (the tautology kill — any tampered/zero record restores stock and refuses F0, T-433c V2; the word "restores from it" does not describe the shipped phase-2) | §4.4 items 2–3/5, §3.1 step 2 (design); `t433_swap_p1.s` (record), `t433_swap_p2.s` (restore constant, compare record vs REQ+8) | **Amendment + byte fix** |
| F5 | **O1 implemented exactly** (§4.2): low-12 provisional → R-final context decides (fragment-continuity vs page/heap surroundings; malloc-header + zero-run; indeterminate ⇒ OTHER; HEAP counts toward ≤4 but satisfies nothing; window-range check makes low-byte-only input fail) | driver `classify_hits` | **Implementation** |
| F6 | **Cross-check two-directional + fail-closed:** candidate-vs-OWNER must PASS and candidate-vs-STOCK must FAIL; any missing input (final, owner key, stock PEM) is a refusal, never a skip; the go line prints only after both directions | `t433_candidate_build.py` `cmd_verify` | **Tooling fix** |
| F7 | **`real_run` wired through `run_round`** (the per-round hook restore the design assumes IS the path that runs); **S6a reworded** (inertness → UNMEASURED exposure, bounded unknown; the recovery/no-flash claims stand) | driver `real_run`; §3.3 S6a | **Wiring + honesty** |
| Quarantine | **Preserved** (the oversize binary + the STOP record — the history is not to be cleaned up) | manifest | **Preserved** |

## Appendix D — change log: the driver completion (2026-12-15, T-434 / XHF-681)

**Invariant honored:** no payload byte changes (phase-1 `60abdfb6…`,
phase-2 `66147bc2…`, both 472 B — the interpreter-proven frozen
artifacts); no §3.1/§4.5 sequence, descriptor, or recovery substance;
no §4.6/§4.8 session changes. What changes is that the driver claims
in §§4.2–4.6 now name code that exists and has run.

| # | Delta | Location | Evidence |
|---|---|---|---|
| 1 | **Pre-arm slot descriptor fixed:** the pre-arm's first read-table entry now uses `desc_for(slot_va)` (the slot address's own descriptor, `0x3F006401`), not `desc_for(idx<<20)` (the target section's descriptor, which always raised `TableConstructionRefused`); table construction happens before the guard call and maps `TableConstructionRefused → PREARM_REFUSE` (no traceback) | driver `pre_arm` (+ `_read_round` shared by all read legs) | fake-link pre-arm on the real slot set (R40 + R60): the driver's own table construction builds and the contract-model read vehicle returns the held slot word |
| 2 | **Stock-PEM wiring fixed:** the `stock_pem = owner_pem` placeholder is deleted; the pre-arm's span comparison is against the real stock `etc/.bpub.pem` (451 B, `51527686…`, SHA-pinned + fail-closed in `real_run`) | driver `load_stock_pem`, `real_run` | fake-link pre-arm both directions: PREARM_PASS on a stock span, PREARM_REFUSE on a non-stock (owner) span — the old wiring did the opposite |
| 3 | **Round-trip transports both phases:** `tests/t433-roundtrip.py` writes P1 *and* P2 through the real `wr_data_exact` transport with readback, drives `run_round` for both, emulates the *transported* bytes from RAM (no file re-injection), and reseeds only through the driver's per-round seed (no direct-RAM writes) | `tests/t433-roundtrip.py`, `tests/t434_fake.py` (harness) | round-trip PASS: P1 status=1 remap-live, P2 status=1 restored-stock, span==PEM, both images byte-exact vs the files |
| 4 | **Session wired + status gated:** `run_round` reads the payload verdict at OUT+0x24 (verified against the shipped bytes: both phases store `[ip,#0x24]` with OUT `0x40E4EB00`) and records the REAL hook-restore result (the `restore_ok=True` hardcode and the `OUT_OFF` status misread are gone); `real_run` runs the design's legs in design order — R0 (host-side L1 window pins; the CP15 pins have no proven vehicle and are not read — stated, never silent) → SCAN (T-424 sweep over 62 chunks + R-final harvest + `classify_hits`) → REVERIFY (advisory) → GONOGO (T-420 §2.4, Row-5-first, LAST) → SWAP (pre-arm + P1/P2 per copy in the pinned order) → REREAD (memcmp + complete-PEM before any menu step) — and aborts on any non-1 payload verdict | driver `run_round` + leg functions + `real_run` | fake-link full session (`tests/t434-session.py`): every leg executes in order, classification harvested, status gated; negatives bite (two-PAGE → rc 7 no-swap; NO-GO → rc 8; in-gap corruption → P2 F0 + restored + rc 5; non-stock → pre-arm rc 6; P2-alone E1 → PAYLOAD_REFUSED; failed restore → recorded FAIL) |
| 5 | **§4.4 TOCTOU stated honestly:** the "bounded by low-12 + L1" claim is withdrawn for the content case; the probe case (a non-stock span at a low-12-valid PA with a stock L1 word passes P1+P2) is analyzed by name as a real, quantified residual under the stop discipline (pre-arm adjacency, eviction-alone-is-harmless, realloc-bounded worst case, F0 restore path, no-flash invariant). Also corrected: "advisory pre-arm" → **blocking** pre-arm (the §4.4 REVERIFY leg is the advisory one), and the TTBR subsumption is bounded to pre-arm time | §4.4 items 2–3 | the validator's own offered resolution (T-433c item 5) |
| 6 | **Pin hygiene:** every prose size/hash now names the file truth — **phase-1 472 B `60abdfb6…` / phase-2 472 B `66147bc2…`** (§3.1's stale 448/420, Appendix C's stale 472+456, the build report's stale P2 pin + gate counts, the driver/round-trip docstrings' stale "496 B blob" / "472/456 B") | design §§3.1/C, build report, driver docstrings | `grep` sweep for the stale literals: no remaining pin claims (the only surviving occurrences are this changelog's own description, plus T-420 citation text); the manifest (already correct) remains the pin source |

**What is still NOT claimed:** nothing here ran on a camera; the
payloads remain the interpreter-proven frozen bytes; the session
has never executed live. The fourth validation pass is the lead's
to launch on this handoff.

## Appendix E — change log: the closure (2026-12-16, T-434 fourth pass)

**Invariant honored:** no payload byte changes (same frozen pins as
Appendix D); the only code change is the read-round discipline —
the T-422 `run_one_round` acceptance the read vehicles' own
guards already demand (the validator's single defect).

| # | Delta | Location | Evidence |
|---|---|---|---|
| 1 | **Read-round acceptance (the T-434 `U1/U4` defect, closed):** `_read_round` now performs the per-round counter seed (`[COUNTER_SEED, SENTINEL, 0, 0]`, read back) and refuses unless the vehicle entered — `status==1` at OUT+0x24, the counter advanced to `COUNTER_SEED+1`, and the byte count equals the request (OUT+0x28). Before this, every read leg captured stale bytes as data; a dead read round presented the previous round's 352 B as fresh. Now: no-op/stale → `READ_STATUS`, never data | driver `_read_round` (+ the harness's counter-aware model and the `GONOGO` descriptor-map try) | `tests/t434-counterproof.py` (17/17): every read leg accepts on the counter-aware vehicle (seeded → status 1, counter advanced, count==need) and refuses on the dead vehicle; the full session is rc 0 aware / rc 10 dead. Prior suites re-run green. |
| 2 | **Leg-order prose pinned (CORRECTED in the fifth pass's wake):** `PHASES` = `R0, SCAN, REVERIFY, GONOGO, SWAP_R40_P1/P2, SWAP_R60_P1/P2, REREAD, DOUBLEREAD`; the dead RESTORE name removed (restores happen per round inside the vehicles); **the DOUBLEREAD leg is IMPLEMENTED** (`leg_doubleread`, called after REREAD per the design's §4 tail: both spans re-read once more, byte-exact + parse-valid, recorded — the T-420 stability repeat); the sitting ends at DOUBLEREAD | driver constant + docstring + `leg_doubleread`, build report §4 | `grep` clean; flag (c) settled: the design's order is the validated one |
| 3 | **Prose residuals:** build-table `--simulate 19/19 → 24/24`; both "restores from it" corrected to the constant-restore truth (shipped phase-2 restores `(idx<<20)\|0x1D406` after comparing the record vs `REQ+8`); AppD #1's "inside" → before the guard call (mapped) | build report §1/§3, driver docstrings, AppD #1 | re-sweep clean. |
| 4 | **Gap prose restated for the implemented tail (E2) + restore gating (E1):** §4.7 now names the actual tail — second restore → REREAD (4 read rounds) → DOUBLEREAD (4 read rounds) → the owner's menu verify — and the session log is required to record the restore→verify wall-clock *including* both legs (the per-round durations are measured by the driver); the "restore immediately followed" shorthand is withdrawn; the estimate/hard-bounds split is restated in that light (the underestimate is in the estimate, which the design already declines to rate). The read legs' hook restores are now gated (every `_read_round` caller branches on the real restore; a failed restore fails the leg and aborts the session with the hook state recorded as failed) | §4.7, this appendix | `grep` sweep for "immediately followed" clean; session suite with per-leg-class restore-failure negatives |
| 5 | **Live-smoke divergence fixed (payload-never-popped rounds + restore unpack):** the real_run rounds fired through a driver-only `trigger()`; the live `Link` has no such API — the proven vehicle's pop is `io.cmd_data(0x1008, [chosen])` after an `arm()` hook-slot write, with the gadget phase first (warm-up pop → `arm(MERGED_GADGET)` → pop → restore → post-gadget REQ/PEM REWRITE → seed (post-gadget, immediately before the payload arm) → `arm(CODE_VA)` → pop). Also: `_zp_restore` returns `(ok, back)` and the driver's restore verifier now unpacks it (the `== 1` read mis-certified every restore live). | driver `arm`/`jpg_handle`/`warm_pop`, `_read_round`/`_sweep_round`/`run_round` sequences, `real_run` bootstrap; the fake harness (`FakeIO.cmd_data`/`generation`, slot RMW) | session, round-trip, counterproof, simulate, gates all green; nothing re-sent. |
| 6 | **Run-3 REQ-shell defect corrected (the sweep's HDR carried zeros, not the template PEM):** the scan round's header was 12 bytes of control words followed by 28 zero bytes — the 26-byte PEM pattern never reaches the payload's in-payload comparison, so PEM matching is impossible (the run-3 profile: 9 B64 hits, 0 PEM hits, key pairs Other-classified → SCAN_AMBIGUOUS, fail-closed). `load_sweep_inputs` now loads the pinned T-424 HDR *template* (40 B, `71ebc24a…`) and each round packs magic/base/len into it (`make_sweep_reqs`); the fake's sweep model reads its PEM pattern from the actual HDR bytes, and an M1-class truncated-request probe bites (0 PEM hits / B64 still hits, hence no pair). | driver `load_sweep_inputs`/`_sweep_round_body`; the fake's REQ model | session, counterproof (19/19), round-trip, simulate, gates all green; nothing re-sent. |
| 7 | **Run-2 acceptance loosened to the live datum (over-tight acceptance corrected) + owner revisions:** the read (and swap) acceptance demands only "the counter ADVANCED" (`_ctr == COUNTER_SEED` ⇒ refuse) — the T-422 `run_one_round` shape verbatim (the live rounds read back SEED+2: one `0x1008` = 2 k=1 AllocNode hook invocations, T-283/X122; status 1 and the exact counts stand). The fakes' vehicle counter model is re-derived from that datum (seed → seed+2, both read and sweep). `leg_r0` gates on round 1's restore before running round 2 (any restore failure ends all camera traffic at once), and `restore_and_verify`'s exception path prints instead of returning silently (fail closed, visible). | driver `_read_round_body`/`run_round` acceptances, `leg_r0`, `restore_and_verify`; the fakes | suites re-run green; M1/M2-class mutants re-proven biting on the corrected fakes (dead vehicle refuses on the unadvanced counter; the fake restore's failure never presents as OK). |
| 8 | **Pairs-present amendment (2026-12-16, owner's disposition, Linear XHF-652 @ `acd4b324`):** the run-3 boot's ~9 spurious B64/DER matches are GENUINE memory occurrences — the fixed scan (#6) finds both true pairs **and still trips the >4-OTHER abort**; the owner decided the pairs-present rule: both pairs classified ⇒ proceed to the swap legs regardless of the OTHER count (the OTHER count + spurious addresses recorded in the scan log line); the no-pairs >4-OTHER abort remains unchanged (the genuine ambiguity). **Invariant honored:** the classification (`classify_hits`), the pair rule and the low-12 invariants are untouched; payloads stay frozen (phase-1 `60abdfb6…`, phase-2 `66147bc2…`). The §4.2 classification-rule paragraph is amended, §8 O-RES/O-AMB restated (the no-pairs ambiguity preserved verbatim), and the driver's `leg_scan` gate implements the rule. Fakes + probes: the run-3-shaped world (2 true pairs + 7 planted spurious) PASSES to the swap legs; the no-pairs + spurious-flood still aborts; the pair-broken mutant (one pair corrupted + flood) still aborts; clean-boot and no-hit unchanged. | §4.2 pairs-present bullet, §8 O-RES/O-AMB, driver `leg_scan`, `scripts/patches/t434_pairs_present.py` (5 probes: pairs-present / no-pairs-flood / pair-broken mutant / clean-boot / no-hit) | session, counterproof (19/19), round-trip, simulate 24/24, gates 75/75 all green on the new driver hash. |
| 9 | **Classification signal priority (2026-12-16, the run-4 live datum, T-433 run 4 @ `c685eb2`; the design's §4.2 rule refined + the classifier's signal priority):** the scan found BOTH true pairs live for the first time — the page-cache copy at the perfectly 4 KiB-aligned `0x7CF34000` (low-12 `0x000`) with its +27 continuation, the fragment copy at exactly `+0x33E` (`0x7F7A933E`) with its continuation, the spurious population gone. The fragment pair classified FRAGMENT; the page pair was classified **HEAP** by the retired surroundings rule (page-cache page metadata satisfies the old malloc-shape heuristic), and the pairs-present gate correctly stopped fail-closed (rc 7, nothing written). **Fix:** the low-12 invariant is the PRIMARY class signal when it matches (`R40 & 0xFFF == 0x000` ⇒ PAGE, `R60 & 0xFFF == 0x33E` ⇒ FRAGMENT) with the context harvest as the CONFIRMATION (the +27 continuation present + the span's PEM head verified) rather than the override; the surroundings veto (and the HEAP class) are retired; the override remains only for the indeterminate cases (no-invariant hits with no context ⇒ OTHER, unchanged). The pair rule, the pairs-present gate, the §4.4 low-12 invariants, the stock pre-arm and the payloads (frozen `60abdfb6…`/`66147bc2…`) are untouched; the only code changes are the classifier, the head it now consumes (already read by the page-base round), and the fakes' surroundings model (preceding 64 B = page-metadata class, the live datum). The §4.2 classification paragraph is restated (the HEAP definition and the surroundings tests replaced by the confirmation rule), the R-final bullet names the span-head harvest, §8 O-NR's HEAP sentence is retired (heap-shaped hits are now OTHER); the "(HEAP included)" parentheticals in §8 O-AMB and the pairs-present bullet are RETAINED VERBATIM as a parenthetical history — the operative no-pairs triggers are preserved character-for-character, and heap-shaped hits, now OTHER-classified, still count toward the >4 total exactly as the parenthetical says. **Failure modes:** a span that verifies a PEM head at an invariant PA but is not one of the two caches is that PA's stock copy (pre-arm would pass); swapping it is the bounded §4.4 item-2 residual (one transient page, RAM-only, power cycle clears, no flash). **Recoverability:** host-side only — nothing here runs on a camera; disable by reverting the driver commit; no reflash touches anything. | §4.2 classification + R-final bullets, pairs-present bullet, §8 O-NR/O-AMB, Appendix E #9, driver `classify_hits`/`_harvest_context`, `scripts/patches/t434_pairs_present.py` (live-like surroundings + run-4-shaped + singleton-mutant probes), `scripts/patches/t433_gates.py` G7 | session (+ 7 restore-negatives), counterproof 19/19, round-trip, simulate 28/28, gates 77/77, pairs probes 7/7 all green on the new driver hash; validator + critic next for the fifth fresh-go proposal. |
**Plan-carried notes for the dry-run plan (flagged, not designed
here):** (a) the vehicle SHAs may be pinned now; session behavior
is pinned only on the counter-aware re-proof (`t434-counterproof.py`
+ the session suite); (b) the R0 leg implements host-side
descriptor pins only — the design's CP15 list remains unclosed and
no CP15 verification may be claimed; (c) the leg order above is the
validated order.

## Appendix F — change log: the S6a self-contained restructure + the real ISB (2026-12-16, T-437)

**Invariant honored:** the descriptor (§3.1 word + field decoding),
the leg order (R40→R60 pinned), O1/O2/O3 mechanics, the recovery
story (§§0.1/§7) and §9 residuals are **untouched**. What changes
is the payload *shape* (§3.1/§4.5), the maintenance contract's
final op (§3.1 steps 4/6/8), the S6a row (§3.3) and the in-payload
authoritative set's §4.4 placement (one re-scope, stated below).
The frozen two-phase payloads (P1 `60abdfb6…`, P2 `66147bc2…`)
are **superseded, not edited**; the T-436b re-derivation
(`9a3bcba`, §8.1.3) proved both end their maintenance with
`MCR p15,0,Rt,c7,c1,0` = **ICIALLUIS**, not the ISB this design
demands — a decode error repeated through the T-433b/c
validations. The owner's independent confirmation and notes
(Linear XHF-652 @ `93948138`) direct this rebuild.

| # | Delta | Location | Substance vs validated D1–D11 |
|---|---|---|---|
| F-1 | **Maintenance contract, corrected in the bytes:** every descriptor-STR sequence is now `DCCMVAU(c7,c11,1) → DSB(c7,c10,4) → TLBIMVA(c8,c7,1) → DSB(c7,c10,4) → ISB(c7,c5,4)` (the CP15 ISB; word `EE072F95` for the `r2` form used), and the PoC-clean tail is `DCCIMVAC → DSB → ISB(c7,c5,4)`. **Zero `ICIALLUIS (c7,c1,0)` in either new payload.** The §3.1 steps 4/6/8 prose is corrected to name `ISB (c7,c5,4)` wherever it previously read a bare "ISB" that the shipped bytes did not contain. Every system op is gated by a decoder-independent raw-field census (the fails-the-frozen-payloads check: the frozen P1/P2 FAIL the census, the rebuild passes) | §3.1 steps 4/6/8 (prose), `t437_slice.s` / `t437_verify.s` (bytes), `t437_gates.py` G0/G1 | **Byte fix (the named defect)** — descriptor, orderings and recoveries unchanged |
| F-2 | **S6a restructure (the owner's default): no round ever ends with the Linux section remapped writable.** Each copy is now **two self-contained slice rounds + one read-only verify round**: slice [0,336) from PLACE, slice [336,451) from OUT spare — each invocation runs remap → write its bounded slice (max 336 B; 451 = 336 + 115, source-aligned, no slice crosses the 336 boundary) → PoC clean of that slice's lines → restore the constant stock descriptor → the TLB/barrier sequence WITH the real ISB → verify the descriptor read-back — and only then stores status 1. The inter-phase live-remap state (old S6a) **does not exist** in the rebuild; the old S6a row is superseded by F-4. Round order per copy: **R40-S1, R40-S2, R40-VERIFY, R60-S1, R60-S2, R60-VERIFY** (6 swap-phase rounds; §4.5 restated accordingly) | §3.1 (new shape), §4.5, `t437_slice.s`, driver `leg_swap` | **Sequence shape** — the gates, per-copy order (R40 first) and recoveries are unchanged |
| F-3 | **Memcmp as its own read-only round (the owner's alternative, chosen and stated):** a per-slice in-payload memcmp costs a measured +48 B over the slice payload's ceiling-exact budget and does not fit next to the load-bearing gates, so the full-span memcmp (the phase-2 semantics: 336 B PLACE + 115 B OUT spare, in that order) plus the record check (`OUT+0x34 == REQ+8`, the tautology kill carried over — the slice payloads write the record, the verify payload checks it after the inter-round gap, which is exactly where tampering could occur) live in `t437_verify.s`: **zero MCR, zero L1 stores, zero span stores** — it runs with the descriptor already restored (PL1 RO reads are legal) and refuses E1/F0 without any write. A slice-write failure is therefore caught by the verify round (descriptor already stock), and the driver never reports a swap OK unless every verify returns 1. The host-side REREAD/DOUBLEREAD legs (§4.6) are unchanged and remain as the independent host memcmp | §3.1 (new verify step), `t437_verify.s`, driver `leg_swap` | **Sequence shape** — memcmp/record semantics unchanged, location changed (stated, not silent) |
| F-4 | **S6a row retired:** §3.3's S6a (dies between the phases with the remap live) can no longer occur — there is no inter-phase remap state. The corresponding death states are now the in-round states S1/S2/S4 only (each slice round restores before exit; a death inside a slice round is S1/S2-shaped and power-cycle recoverable, exactly as before). The CPU0-RW exposure of the old inter-round gap is eliminated by construction; the remaining RW exposure is the seconds-sub-second in-round window itself | §3.3 S6a (retired) | **Failure-mode removal** — recovery (power cycle) unchanged |
| F-5 | **§4.4 re-scope (one item, stated):** the section-window/kernel-span range check moves from in-payload to the driver (`check_pa_window` in `make_req_slice`/`make_req_verify`/`make_req_pem` + the blocking pre-arm, fail-closed, with driver mutants in the suites). The in-payload authoritative set remains magic / total-length / slice-bounds / low-12 / slice-straddle / L1 full-word / record-store — all measured fitting in 468 B (slice) + 316 B (verify). No other §4.4 item moves | §4.4 item 4 (placement), driver | **Placement only** — the check set is unchanged |
| F-6 | **Pins (T-437):** slice `t437_slice.bin` 468 B `0414a294…`, verify `t437_verify.bin` 316 B `1b6877c5…`, driver `t437_session_driver.py` `90330acd…`, wrapper `t437_live_wrapper.py` `aff14dd5…` (re-pinned to the new payloads/driver; candidate/tooling pins unchanged). The frozen P1/P2 pins are recorded as superseded in `build/payloads/t437-manifest.json` | manifest, wrapper | **Pins only** |

**What is still NOT claimed:** nothing here ran on a camera; the
rebuild is interpreter-emulated (gates 78/78 + driver simulate
38/38 + fake-link leg_swap PASS) and decoder-censused, not
live-proven. The P1-left live-remap wedge cause remains UNKNOWN
(ISB the named candidate, the inter-round state the co-candidate,
XHF-652 note 3); this rebuild removes both candidates by
construction but does not prove which one wedged. Any live use
is a Tier-3 decision after validation + critic.
