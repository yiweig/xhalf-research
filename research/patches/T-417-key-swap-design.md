# T-417 — the end-to-end key-swap design (owner's route, 2026-12-14)

**Task:** T-417 (Linear `XHF-658`). **Role:** `patch-engineer`. **Date:** 2026-12-14.
**Mode:** Tier 0 — **design + emulation ONLY — NO BUILD.** No payload image,
no update image, no camera, no USB, no flash, no Linear write. `firmware/original/`
untouched. Nothing in `build/payloads/` or `build/images/` was produced for
T-417; the deliverable is this design + the emulation harness
`scripts/patches/t417_emulation.py`. The live scan (§10) is a Tier-3
proposal embedded as the named next live step; it was **not** run.
**Grades** below use CONFIRMED / PROVISIONAL / UNKNOWN / DETECTED per
`AGENTS.md`; "PASS" means this pass accepted the design point, not that
anything ran on a camera. The independent validation, then the
plan-critic, then the owner follow — design here is for their eyes.

> **Revision note (2026-12-14, in response to independent validation
> `research/validation/T-417.md` @ `14518c3`, verdict FAIL-design /
> INCONCLUSIVE-live).** Three fixes applied, no new design scope, NO BUILD:
> (1) fragment PoC clean loops **9 lines, not 8** — `86846 % 64 = 62`,
> span `62+451 = 513 B` needs `ceil(513/64) = 9` lines `1356..1364`;
> page case stays 8 (`ceil(451/64) = 8`). Amended in §3 step 2 and §6
> step 6, harnessed as D3.5 with an 8-line wrong-count mutant that bites.
> (2) §7.2 OpenSSL literals replaced with the verified corrected
> protocol — `dgst -sha256 -sign/-verify` on the message (or `pkeyutl`
> on the pre-computed 32-byte digest); the retired `pkeyutl -in
> signed.bin` forms fail as written (LibreSSL `invalid digest length` /
> verification failure) and are now demonstrated as failing in harness D7.
> (3) §10 abort list extended with the **span-straddle abort** and the
> **`P_frag`-in-kernel abort** (each with recovery, §11 F4), and the
> CPU1 settling path revised honestly: `ACTLR.SMP` is per-core CPU1,
> **unestablishable by a CPU0-only scan**; no CPU0-readable SCU proxy is
> claimed (see §3), so **abort is the DEFAULT absent positive coherence
> evidence**. T-416 citation corrections carried (§2: 858 inodes /
> 594 regular files; `cmp.w` at `0x900C3D8A`). Harness: **65/65 PASS**,
> stdout byte-identical across two runs (D7 keys are ephemeral test
> material; PASS lines carry no key bytes).

## 0. Verdict in one line

The key swap is a **volatile, two-layer, one-shot RAM edit** whose only
durable consequence is the owner-signed image the menu then installs.
The load-bearing constraint (T-416 F1) forces a **both-layer swap**
(page-cache page **and** the 3-entry SquashFS fragment-cache entry 0)
because a page-cache-only swap is reverted by eviction. The CPU0
remap is a **one-word bit-15 clear on one or two 1 MiB L1 sections**
(`0x<idx>1D406 → 0x<idx>15406`) via the existing PL1-RW self-map, with
the C'-proven maintenance discipline and a restore-verify **both
ends**; the PoC clean is stated for **SMP-on and SMP-off separately**
because CPU1's runtime `ACTLR.SMP`/SCU state is a named UNKNOWN; and
the flash leg is carried from T-402 with its boot-loop headline first.
**This design is PASS (offline) only if** the one-session scan (§10)
captures the listed runtime facts and the live-go conditions (§11)
are met; otherwise it is INCONCLUSIVE at the stated gaps, never
"working".

## 1. Provenance and pinned inputs

| Input | SHA-256 | Citation |
|---|---|---|
| T-416 facts report (`afd1d34`) | — | `research/disassembly/T-416-key-swap-facts.md`; harness `scripts/disassembly/t416_key_swap_facts.py` `656c51a8…` (13/13, 27/27 mutants) |
| APP slice (2.00) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | checkpoint 3 §6.3 |
| SquashFS slice | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` | T-405/T-416 |
| `AbilityWiFi` | `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` | T-405/T-416 |
| `etc/.bpub.pem` (stock, 451 B) | `515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22` | T-405/T-413/T-416 §1 |
| Stock container `FPUPDATE.DAT` (165,795,434 B) | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | T-402/T-405 |
| T-402 mod (current candidate, for hash discipline only) | `a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557` | `research/images/T-402-mod-rebuild.md` §3 (retired pair is the T-396 hashes per T-402 §9) |
| Live L1 capture (F99) | `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae` | T-416 §5.1; harness D1 re-derives 124 entries from it |
| T-417 emulation harness | `8220c958a1be3745ffbba5fead1fba1a8b39d0ef377cdf9ad0856862d6efee24` (supersedes `5ba3e902…`) | §9 — **65/65 PASS**, exit 0 (D7 executes OpenSSL on ephemeral test keys) |

C' precedent: the one-shot `L1[0]` remap proven live for PA 0
(`sidc-payload.py` mode-4 comment + `research/plans/2026-12-04-pa0-tail-probe-plan.md`
§3: `L1[0]==0` gate, L2 `0x00005615` gate, TTBR/TTBCR/DACR pins, IRQ/FIQ
mask, `STR → DCCMVAU(PoU) → DSB → TLBIMVA → DSB → ISB`, restore + verify,
CPSR restore, `n==2` no-op, restore-and-verify every round; harness D3
replays this order for the key sections). Cache-recipe precedent
`0x40002740` (DCCSW + ICIALLU merged) publishes **code**; it is not
the data-PoC tool (§3). Data-abort behaviour: T-414 S3
(`0x40001E40` → `[FATAL]dead` → `[FATAL]multiple faults` → `b .` spin,
**no automatic reset; power cycle recovers**).

## 2. Q1 — the key's life in Linux memory; the two-layer decision

**Read path (CONFIRMED, T-416 F1; T-413 Q1).** The verify core
(`AbilityWiFi` `0x75BAC`) calls the key loader `0x7538C` per verify:
`fopen("/etc/.bpub.pem","r")`, `fseek/ftell/fseek`, `fread(buf,1,size)`,
`fclose`, parse at `0xC9BDC` (parser identity PROVISIONAL). The uClibc
`fread` path (`0x2F12C → 0x302EC → 0x28A5C → 0x44980` `svc r7=3`) reads
**directly into the caller's 1 MiB heap buffer** (`malloc(0x100000)` at
`0x75BC0`, freed on every exit path via `0x15B88`); the allocated
4 KiB stdio buffer is **not** filled on this path (CONFIRMED). The
kernel entry is `generic_file_read_iter` (`generic_ro_fops+0x18`);
the file's `a_ops` is `squashfs_aops` (`0x90223914`) with
`squashfs_readpage` (`0x900C3CC4`) as the only non-zero operation.

**Fragment-only (CONFIRMED).** On-media walk: superblock `hsqs`,
SquashFS 4.0 gzip, `block_size 0x20000`, **858 inodes / 594 regular
files** (validator-corrected from the stale "594 inodes"; T-416
validation truth, re-derived by the T-417 validator from the held
SquashFS with its own parser + `unsquashfs -stat`); `/etc/.bpub.pem`
size **451**, **`fragment=0`, `frag_off=86846 (0x1533E)`, `nblk=0`** —
no data blocks.
Fragment 0 is `start_block 0x1782D7`, compressed `0x11A0A` → decompressed
**130,658 B (`0x1FE62`)**; the 451 B at `86846..87297` are byte-identical
to the unpacked file. **65 files share fragment 0** (T-416 §2.4) —
the blast radius if the fragment copy is altered.

**Copies census (CONFIRMED #1–#7; #8 PROVISIONAL, T-416 F2):**

| # | Copy | Lifetime |
|---|---|---|
| 1 | **File page-cache page** (one 4 KiB page; 451 B at offset 0) | until eviction/inode eviction/unmount; clean |
| 2 | **Fragment-cache entry 0** (`msblk+0x10`, 3 entries × 128 KiB, decompressed) | until 3 other fragment loads or teardown; not LRU-reclaimable |
| 3 | Block-device buffer/page-cache compressed fragment 0 + metadata | block-cache lifetime |
| 4 | On-media SquashFS/NAND | persistent; never changed by RAM writes |
| 5–8 | FILE/stdio (empty on this path), 1 MiB heap (per-verify, freed), parsed object (freed inside loader), derived handle | per-verify; no inter-verify persistence |

**THE LOAD-BEARING CONSTRAINT.** The page cache serves a re-read
**while resident**; on a miss `squashfs_readpage` (fragment test
`cmp.w r2,#-1` at **`0x900C3D8A`** — validator-corrected; `0x900C3D82`
is the mid-instruction address) `→ squashfs_get_fragment
(0x900C36B6/0x900C36BA → squashfs_cache_get 0x900C3180)` serves the
**original** from the fragment cache, else re-decompresses from the
compressed block/NAND (original). Therefore **a page-cache-only swap
is NOT durable** — it survives only until that page is dropped by
kswapd/direct reclaim (clean, unmapped, `AS_UNEVICTABLE` clear; T-416
F3: `min_free_kbytes` computed as `int_sqrt(nr_free*64)` clamped
[128,65536] KiB; `setup_per_zone_wmarks` LOW=MIN+MIN/4 HIGH=MIN+MIN/2)
or `drop_caches`/fadvise/unmount. Grade: **CONFIRMED** for the held
path; actual `/etc` mount **PROVISIONAL** (visible script: SquashFS/
ramfs lower + 5 MiB tmpfs upper, UBIFS disabled; fast path exits before
`mount_root` — T-414 Item 4; T-416 §2.6/§4).

### Design choice: swap BOTH layers; do not rely on pinning

**Chosen: same-window both-layer swap (page-cache page + fragment-cache
entry 0, 451 B at fragment offset 86846), each under its own one-word
remap with its own restore-verify.** Justification in order:

1. **Dominance.** After both-layer swap, durability requires **two**
   evictions (page eviction **and** 3-entry replacement) before the
   original returns; page-only requires one. Harness D4 proves: page-only
   → reverted on evict; both-layer → survives evict, reverted only after
   3 fragment loads + evict. No other single edit dominates this.
2. **Pinning is rejected as primary** (CONFIRMED-negative scoping):
   pinning via `PG_active`/mlock needs the `struct page*` pointer
   (`pfn` → `struct page` base) at runtime — not in the held facts and
   would need a fresh pointer walk vulnerable to the same scan risk;
   CPU0's physical write does **not** set `PG_dirty` (bypasses
   `address_space`), and SquashFS has no `writepage` (`squashfs_aops`
   writepage=0) so a dirtied page would still not persist — only
   delay reclaim unpredictably. `AS_UNEVICTABLE` manipulation (bit 28,
   `ramfs_get_inode 0x900C5564`) needs the mapping pointer too.
   Pinning is therefore **not** claimed; if the scan proves the
   ramfs/unevictable case (M3 below), the same both-layer-write
   degenerates to the single resident page and no pinning is needed.
3. **Compression layer is not touched.** The compressed 0x11A0A B at
   image `0x1782D7` are not the plaintext key and cannot be swapped
   in place to the same length; the design accepts the bounded window
   (until 3 new fragments) rather than corrupting block-cache bytes.
   This bounds the menu-install race explicitly (§7 F7).
4. **Ramfs case (conditional).** If §10 proves `ramfs_get_inode`'s
   unevictable mapping (no SquashFS layer), the design swaps the
   single ramfs page-cache page only and the fragment leg is skipped
   (recorded as a scan-decided branch, not a static assumption).

> **Same-encoded-length invariant (owner direction).** The owner's
> RSA-2048 public key must have **the same encoded length** as
> Fujifilm's: PEM **451 B**, DER **294 B** (SPKI). Any mismatch
> (e.g., 450/452 B from modulus leading-zero/DER INTEGER padding) is a
> **pre-write refusal** — the payload compares `len_owner == 451` and
> `len_der == 294` and aborts before any remap if not. Regenerating
> the keypair until the length matches is the signing-pipeline step
> (§7); the payload never writes a different length. Harness D4 length
> mutants bite both directions.

**Swapped byte ranges (RAM, not the APP slice — end-exclusive):**

| Target | VA/PA form | Range | Bytes |
|---|---|---|---|
| Page-cache copy | PA `P_page` (scan) | `[P_page, P_page+451)` | 451 B owner PEM |
| Fragment-copy span (if SquashFS case) | PA `P_frag` (scan) | `[P_frag+86846, P_frag+86846+451)` | 451 B owner PEM inside the 130,658 B decompressed fragment |

Nothing else is written in Linux memory by design. The fragment's
other 130,207 B (64 other files) are byte-untouched.

## 3. Q2 — coherence: CPU0 writes vs CPU1 reads, SMP-on and SMP-off

**Attributes (CONFIRMED, T-416 F4).**

| Side | Descriptor | Decode under its own state |
|---|---|---|
| CPU0/APP `0x1D406` (Linux window, 124 sections) | section, TEX=101 C=0 B=1, AP=101, S=1, XN=0 | `SCTLR.TRE=0` (measured `0x20C5187D`) → direct decode: **Normal Outer WB-WA Inner WB-WA, shareable**; `AFE=1` → **PL1 RO / PL0 no-access** |
| CPU0 after edit `0x15406` | same except AP[2]=0 | **PL1 RW / PL0 no-access** (one-word bit-15 clear) |
| CPU1/kernel final `0x1140E` (exec)/`0x1141E` (data), `__v7_setup` TRE=1, `PRRR=0xFF0A81A8` `NMRR=0x40E040E0`, policy `writealloc` | section, TEX=001 C=1 B=1, S=1, AP=001 (AFE=0 → PL1 RW) | kernel Normal WB-WA **shareable**; field-level PRRR/NMRR decode beyond the `writealloc` entry **not claimed** |

Both sides are Normal **shareable** (S=1); attributes **permit**
hardware coherency. The key read is a **data** access; I-cache
coherency is not involved for reads (any future code-byte edit would
need D-clean-PoU + I-invalidate + DSB/ISB, T-226 §3b — not this design).

**Named runtime UNKNOWN: CPU1 `ACTLR.SMP` / SCU / L2 state.**
CPU0 measured `ACTLR=0x6040` SMP=1 (T-289); the reviewed CPU1
setup/proc-v7 region does not establish an unconditional `ACTLR.SMP`
write (part-conditioned errata/suspend + fastboot blob-restore,
T-054). **Settling path (validator fix 3b, revised honestly):** the
§10 scan is CPU0-executable and therefore reads **CPU0's** CP15 only.
`ACTLR.SMP` is a **per-core** register; **no CPU0-executable read of
CPU1's `ACTLR` exists**, and this revision claims **no CPU0-readable
proxy**. Checked before claiming (negative): the held live L1 map
(`0x100..0x104` MMIO sections, `L1[0x3F0]` table, `0x400..0x7FF`
identity sections) and the held kernel maps (`spca6500_internal_map`
`0xF1000000 → PA 0x3F000000` DPRAM per T-134/T-321 — a DPRAM alias,
not an SCU control PA; `0xF0000000`, AMP/sharemem/fastboot maps)
show **no proven SCU control register mapped and readable from CPU0
at PL1**. The kernel `writealloc`/S-bit build path shows kernel
intent, not CPU1 state. Consequently **abort is the DEFAULT absent
positive coherence evidence**: the §10 scan captures the CPU0-side
reads (`ACTLR`, `MIDR`/`MPIDR`, `SCTLR`, PRRR/NMRR, L1/L2 descriptors)
but the SMP-on branch has **no CPU0-only "established" condition**.
The route proceeds only with positive evidence beyond the scan
(e.g., a readable SCU control PA proving snoop enable, or a live
visibility proof that CPU1's next verify observes the owner key);
until then the swap is **aborted at the scan stage** (INCONCLUSIVE),
never "probably coherent". The validator should attack this point
hardest (§12).

### Maintenance design (both cases)

The writer (CPU0) does, **while the target section is still RW** and
before restore:

1. Write the 451 B span (key bytes are dirty in CPU0 L1 D).
2. **DCCIMVAC by MVA to PoC** for every 64 B line of the span, then
   **DSB (SY)** — **page case 8 lines** (`ceil(451/64) = 8`, span
   `[0,451)`); **fragment case 9 lines** (validator fix 1):
   `86846 % 64 = 62`, so `[86846,87297)` covers `62+451 = 513 B`
   across `ceil(513/64) = 9` lines (`86784` down to `86846` is line
   1356; the span's last byte `87296` is in line 1364; 1356..1364 =
   9 lines). An 8-line loop from `P_frag+86784` covers only
   `8*64-62 = 450` span bytes and leaves the final span byte stale
   (torn 450-new + 1-old key → menu verify refuses, fail-closed but
   non-working). Harness D3.5 computes both counts and the 8-line
   wrong-count mutant bites. *Why PoC, not the C'
   `DCCMVAU(PoU)`:* PoU stops at the inner shareable domain and is
   insufficient as a cross-core statement; PoC pushes to the point of
   coherency (L2/PoC) so any snooping core — or a later reader
   invalidate — observes the new bytes. `DCCSW` by set/way plus an
   explicit L2 clean would also satisfy "to PoC" but is not chosen
   (larger blast radius: entire L1). `DCCMVAU(PoU)` alone is a
   **named insufficiency** and appears in the failure table (F6).
3. **ISB** (after TLB/cache sequence, per C' tail).

Reader side (CPU1) — **two scoped branches:**

| Branch | Condition (scan-established) | Writer | Reader |
|---|---|---|---|
| **SMP-on** (expected, `ACTLR.SMP=1` + SCU snooping on both A7s) | **Positive coherence evidence beyond the CPU0-only scan** (readable SCU control proving snoop, or a live CPU1 visibility proof — **not** CPU0 `ACTLR` alone; see settling path above). Absent that evidence this branch is **not** entered (abort default). | DCCIMVAC-to-PoC + DSB + ISB from CPU0 suffices; CPU1's next L1 miss/snoop hits PoC. No CPU0-executable CPU1 op exists or is needed. | Next `read` after the clean observes owner bytes; the pre-existing stale CPU1 L1 line is snooped by the shared L2 (A7 requirement) — the design relies on snoop, stated as a **load-bearing assumption** (PROVISIONAL until the positive evidence). |
| **SMP-off / SCU-off / unknown** | mismatch or unestablished | Same writer clean, **plus** a reader-side `DCCIMVAC`/`DCIMVAC` of the same lines before the next verify is **required but not CPU0-executable**. | CPU0 cannot invalidate CPU1's L1. The design **does not claim** visibility; the live swap is **aborted** (no remap) unless a future experiment proves a CPU1-executable invalidate or a shared-buffer rendezvous. Harness D5: clean-alone → stale; clean-then-reader-invalidate → new; invalidate-before-clean → stale (ordering). |

Ordering is load-bearing: clean **after** write and **before** any
reader access; DSB separates the clean from restore; TLB invalidate
(§4) happens **before** the write, PoC clean **after** the write and
**before** restore. A reader invalidate before the clean is a named
ordering mutant (D5 bites).

> Small-scope note: the PoC clean covers lines touched by the 451 B
> writes only. It does not "clean to PoP" or flush the fragment's
> 130 KiB (64 sharers) — the other lines were never dirtied by the
> payload.

## 4. Q3 — the remap: which entries, blast radius, failure modes

**Coverage (CONFIRMED, T-416 F5).** All 2048 L1 entries live at
`TTBR0 & 0xFFFFE000 = 0x3F004000` (8 KiB, `TTBCR.N=1`, `TTBR0=0x3F00404A`);
Linux window `0x780..0x7FB` are **identity 1 MiB sections**
`0x<idx>1D406`, **no L2 tables** (`L1[0x3F0]=0x3F006401` → L2 at
`0x3F006400` is the sole table pointer). For `PA`,
`idx=PA>>20`, slot `0x3F004000+4*idx` (`0x3F005E00..0x3F005FEC`), link
`idx<<20`. The key page's `PA`/index is **runtime** (§10). Harness
D1/D2 re-derive all 124 descriptors from the held capture and the
slot formula (harness D1–D2 green within 65/65).

**One-entry edit (per target).** `0x<idx>1D406 & ~(1<<15) = 0x<idx>15406`
— **clear bit 15 (AP[2]) only**; AF (bit10), XN, domain, TEX/C/B, S
are unchanged. The edit word lives inside the 64 KiB self-map leaf
`0x3F005415` (`[0x3F000000,0x3F010000)` PL1 RW Normal WB-WA XN=0,
T-416 §5.1) that contains the L1 table, L2 table, and all Linux slots:
**no staging remap is needed for the descriptor edit itself** — the
table is already CPU0-writable. (The Linux-window RO attribute does
not protect its own descriptors — CONFIRMED.)

**Two targets → one or two sections.** `P_page` and `P_frag(+86846)`
may be in the same or different 1 MiB sections. The design handles
both, sequentially, never overlapping two RW windows: remap-copy A →
write → PoC-clean → restore-verify A → remap-copy B → write →
PoC-clean → restore-verify B. Overlap (two entries RW at once) is
forbidden (larger blast radius, double restore-verify failure surface).
If the fragment copy is contiguous, its span lies within one section
unless it straddles a boundary — §10 must prove boundary placement;
a straddler needs two sections for the fragment alone (reported, still
sequential). **Explicit span-straddle abort (validator fix 3a):** if
`[P_frag+86846, P_frag+86846+451)` crosses a 1 MiB section boundary
(or a page/fragment boundary the computed 9-line loop cannot cover
as written — e.g., `P_frag` not 4 KiB-aligned/contiguous), the swap
**aborts pre-write** (no remap). Harness D3.5 predicates `STRADDLE`/
contiguity bite. Recovery: no write occurred; re-scan or abort; power
cycle not needed (§11 F4).

**What else shares the 1 MiB section (blast radius).** Statically the
section is an arbitrary 1 MiB slice of Linux lowmem: all 256 × 4 KiB
pages in `[idx<<20,(idx+1)<<20)` become PL1 RW to CPU0 for the
one-shot window. First 4 MiB (`0x78000000..0x78400000`) hold the
3,486,368 B kernel Image + early page tables when
`PHYS_OFFSET=0x78000000` (T-416 §6); beyond that, dynamic lowmem
(page cache, slab, page tables, heap, fragment allocations). The
exact occupancy is **runtime**. **Why acceptable for the one-shot
window:** the blast radius is **exposure, not corruption** — the
payload writes **only** the 451 B span(s) with the length/offset
gates above, verifies by read-back before restore, and restores the
descriptor with a verified round-trip. No other CPU0 store targets
the section. Residual risk is confined to (a) a wrong-index edit
(§7 F1: corrupts a neighbouring 1 MiB by writing the key there —
mitigated by full-word descriptor checks + bounds + §10 PA capture),
and (b) a fault mid-window (§7 F2). If §10 places `P_page`
**or `P_frag`** inside `0x78000000..0x78400000` (kernel-image span),
the live swap is aborted (no write) — kernel-image-adjacent writes
are not in this design's scope. **Explicit `P_frag`-in-kernel abort
(validator fix 3a):** a fragment-cache entry landing in
kernel-reserved rather than mapped dynamic lowmem **aborts pre-write**
(no remap). Harness D3.5 `KERNEL-SPAN` predicate bites. Recovery as
above (§11 F4).

**C'-proven sequence adapted (per-target; adaptation deltas flagged).**

| Step | C' for PA 0 (proven live) | T-417 adaptation for Linux key section | Delta |
|---|---|---|---|
| Counter guard | `n==2` second invocation no-op before `cpsid` | **Same**: counter guard before any CP15/table write | none |
| CPSR | Save + `cpsid i,f` (mask IRQ/FIQ) | Same on CPU0; **note**: masking CPU0 IRQ does **not** stop CPU1 kernel activity (CPU1 has its own tables; see below) | **material**: the C' "no other core uses PA 0" premise does not hold for Linux data — the design relies on per-core tables, not on quiescing CPU1 |
| State pins | TTBR0/TTBCR/DACR + L2[0] + `L1[0]==0` refuse | TTBR0 `0x3F00404A` whole-word, TTBCR `0x21`, DACR `1`, L2 leaf `0x3F005415`, `L1[idx]==0x<idx>1D406` full-word (base included) refuse | **material**: RO→RW is a live-entry edit, not dormant→mapped; full-word check includes base bits so cross-section mutants bite (T-367 discipline) |
| Record | Save `L1[0]` at `+0x34` | Save the exact original `L1[idx]` word in the output area | same shape |
| Edit+publish | `STR` new `L1[0]` → `DCCMVAU` → `DSB` → `TLBIMVA(0)` → `DSB` → `ISB` | `STR` `0x<idx>15406` via self-map → `DCCMVAU` descriptor line (PoU) → `DSB` → `TLBIMVA` target section MVA (`idx<<20`) → `DSB` → `ISB` | **material**: TLBIMVA targets the section MVA (not 0); descriptor clean is PoU, data clean is PoC (§3) |
| Access | Copy `[0,0x160)` PA 0 → data area + checksum | Write 451 B owner PEM to `[P,P+451)` (and/or fragment span); verify read-back `memcmp` vs owner key | **material**: write vs read; 451 B equality, not checksum |
| Restore | `L1[0]=0` + same maintenance + verify at `+0x3C` | `L1[idx]=original` (bit-exact `0x<idx>1D406`) + same maintenance + verify read-back word == original | same discipline, different value |
| Exit | Restore CPSR, tail-call `0x4005B90C` | Restore CPSR, restore hook slot (driver-side RMW, verified) + tail-call; `n==2` no-op re-entry | same |

Per-core-table point (why masking CPU0 suffices): `L1[idx]` is
CPU0's TTBR0 table; CPU1's final map is a **different** table
(kernel `0x1140E/0x1141E`). Editing CPU0's descriptor does not fault
CPU1. The residual CPU1 race is data races on the 451 B span
(kernel reading the page while CPU0 writes it) — bounded by the
one-shot window and the read-back verify; a torn read during the
window could make a concurrent verify observe torn bytes. The
payload cannot quiesce CPU1; §7 F5 names this and scopes the window
to the minimum (no driver delay between write and restore).

Harness D3 replays the per-target order exactly and proves the
negatives: no-TLBIMVA → stale RO faults; wrong-index/wrong-MVA →
stale faults (address mutants bite); TLBIMVA-before-clean → ordering
violation; no-DCCMVAU → dirty descriptor line. D1/D2 prove the edit,
the slot, and the base mutants.

## 5. Q4 — the scan: one read-only session for everything

**Goal:** a single owner-gated, read-only live session captures every
fact §2–§4 need, so the swap go (a later session) needs no further
scanning. No remap, no descriptor write, no key write in this
session — read-only by construction (the T-367 table discipline).
§10 proposes the exact reads; here the mapping to §2–§4.

**Why not brute-force 124 MiB in the driver.** Sweeping 124 MiB at
the T-367/vehicle granularity (≤352 B per invocation) is ~370k
invocations — not a session. **Chosen: in-payload pattern sweep** —
the payload binary-searches/slides the pattern over the window and
reports hit PAs + resume index into the 352 B output area (the S1S
sparse-dump shape: pairs + count + sum + resume; `t259`-style), so a
bounded number of rounds covers 124 MiB at payload speed. Driver
round order is fixed (§10). The sweep is the minimal design that is
both bounded and fits layout B (code ~0x200 B/round, output 0x160 B/
round — static layout check in the validator's re-derivation; this
design allocates no new vehicle memory beyond the payload's own
output area).

**Two candidate families (scan must distinguish).** (A) SquashFS case:
**two plaintext hits** — page-cache page at `P_page` (451 B at page
offset 0, inside a 4 KiB page shadowed by page-cache metadata) and
the fragment copy at `P_frag+86846` inside a 130,658 B decompressed
block whose surrounding 130 KiB is fragment-0 plaintext (64 other
files' bytes). (B) ramfs/tmpfs case: **one plaintext hit** (unevictable
ramfs page). The scan reports **all** hits with length/context; the
live-swap designer (lead, not this document) decides the branch from
the evidence — the payload itself never decides. **Pattern:**
`-----BEGIN PUBLIC KEY-----` (31 B) as primary, DER prefix
`30 82 01 22 30 0D 06 09 2A 86 48 86 F7 0D 01 01 01 05 00 03 82 01 0F 00`
(T-413 §4.3) as secondary; a hit requires **both** the ASCII header
and a plausible DER continuation, then a post-hit context read
(§10 R-final) to classify page vs fragment. Compressed-block bytes
are excluded by construction (not plaintext).

**What gets captured (mapped):**

| Needed by | Captured fact (this ONE session) |
|---|---|
| §2 both-layer branch | Every PEM/DER hit PA + `L1 idx` + page/fragment classification + mount-case evidence (fragment-structure hits vs single hit; `/proc`-equivalent indirect reads — kernel `sys_mount` strings/ops at runtime PAs, §10) |
| §2 eviction/LRU | Page-cache residency (hit present), header/flags/LRU state of the hit page's first words + fragment-cache entry-0 residency (the 3-entry array's live PAs/contents via the `msblk+0x10` pointer captured by the targeted pointer reads) |
| §3 remap | `L1[idx]` full word for each hit section, neighbours `idx±1`, L2 leaf `0x3F005415`, TTBR/TTBCR/DACR, TLB-relevant base, section-boundary position of `P_frag` span (straddle?) |
| §3 coherence decision | CPU0 `ACTLR` (`0x6040` expectation, SMP bit), `MIDR/MPIDR`, `SCTLR` (TRE), `PRRR/NMRR` (CPU0 vs kernel values), `VBAR/CONTEXTIDR`, CPSR; kernel policy evidence (`writealloc`, S-bit build strings are static; runtime PRRR/NMRR capture needed) |
| §8 failure table | Hook-family baseline, free/in-use heads, COLDDATA tail health, window descriptor stability (double-reads) |

**Ordering (§10):** R0 CPU/L1 baseline → R1..Rn pattern sweep with
resume → R-final per-hit context + neighbour + pointer reads → final
stability double-reads → restore/verify. Any refusal/`NOTHING COPIED`
(§11) aborts the session with no write and no retry-blind-loop.

## 6. The payload's one-shot design (synthesis, NO BUILD)

**Vehicle (CONFIRMED class, never edited here).** The H12 hook
delivery (`+0x890` FreeNode `blx`, k=0 grain; k=1 `0x124A` zero-pop
variant selectable — `sidc-payload.py` comments, T-239/T-280): the
payload is a **callee** — preserve `r4–r11`, `sp`, return via `lr`
(AAPCS; the m2s r4/r5 wedge precedent, T-300). It runs **inside the
`0x1027` hook window**, never writes window offsets `[0x000,0x400)`
(COLDDATA record), respects layout-B budget (code from `0x40E4EF10`,
output at `0x40E4EB00`; ~0x200 B code + 0x160 B output per round),
honours the `n==2` deterministic second invocation as a **no-op**
(counter guard before `cpsid`, touching no CP15/table word), uses the
**merged gadget `0x40002740`** for code publish where code publish is
needed (not for data PoC), and restores the hook slot RMW-verified
before reseat. This document describes **what the payload must do**;
it does **not** assemble or pin any image — that is the builder's
Tier-1 task after validation.

**One-shot steps (per target, sequential as §4).** (1) Counter guard +
CPSR save + IRQ/FIQ mask (T-289 C' shape). (2) Pre-checks: MMU pins,
L1 full-word match, bound check (`P+451` inside its section and
inside `[0x78000000,0x7FC00000)`), length equality (451/294),
span-straddle check, `P_frag`-in-kernel check (§4). Any
mismatch → refusal code, **no table write**, CPSR restore, tail-call.
(3) Record original descriptor. (4) Edit (bit15 clear) + descriptor
clean + DSB + TLBIMVA + DSB + ISB. (5) Write 451 B owner PEM at the
exact span. (6) PoC clean — **page 8 lines, fragment 9 lines** (§3
arithmetic) + DSB + ISB. (7)
Read-back `memcmp` (must equal owner bytes). (8) Restore descriptor
(bit-exact) + same maintenance + verify read-back == original. (9)
CPSR restore + tail-call; hook RMW restore + verify (driver-side).
Refusal codes / NOTHING-COPIED sentinel per the T-367/T-326
discipline (driver pre-fills output with a non-zero sentinel; a
sentinel-intact round is **ANOMALY, never zeros**).

**Disable-without-reflash.** The swap is **volatile**: a power cycle
restores Fujifilm's key from the on-media SquashFS/NAND bytes (RAM
is cleared). **No reflash is needed to disable the key swap.** The
signed image (§7) is the only persistent artefact; its revert is the
genuine-stock file (§8).

## 7. Q5 — the signing pipeline (spec, not a build)

### 7.1 Key-pair generation (owner's)

```
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out owner_priv.pem          # mode 0600, offline, never committed
openssl rsa -in owner_priv.pem -pubout -out owner_pub.pem
```

* `pubout` emits **SPKI PEM** (`-----BEGIN PUBLIC KEY-----`) — the
  format `AbilityWiFi` reads (`BIO`, T-405 §2.2; parser `0xC9BDC`
  PROVISIONAL identity but the format is CONFIRMED by the
  stock-verify proof). **Do not** use `-RSAPublicKey_out`
  (`BEGIN RSA PUBLIC KEY`, PKCS#1) — wrong format, will fail the
  verifier's parse.
* **Length gate:** `wc -c owner_pub.pem` **must be 451** and the DER
  (`openssl pkey -pubin -outform DER`) **must be 294**. If not,
  **regenerate** (RSA-2048 DER is 294 B when the modulus INTEGER needs
  no leading `0x00`; otherwise 295 B / PEM 452 B). The swap payload's
  pre-write refusal (§6) enforces the same check live; generating an
  off-length keypair is an abort, not a retry with a different length.
  Record both SHAs; the private key never enters git.

### 7.2 Signing exactly as T-405 mapped and validated

`T` = `u32LE@header[+0x34]` (`data_len`); header =
`[T+0x100, T+0x500)` (last 0x400 B). **Signed data =
`[0,T) ‖ [T+0x100, T+0x500)` — everything except `V`
`[T,T+0x100)`** (CONFIRMED by code (`gen_check_data 0x75008`,
`arg6=0` from the core) + OpenSSL positive/negative set, T-405
§2.4). Header fields to preserve (hashed, self-consistency drives
verify params): magic `20 1f … 01`, version minor ≠ 0, `data_off=0`,
`data_len=T`, `sig_off=T`, `sig_len=0x100`, `hash_type=1 (SHA-256)`,
`crypto_type=1 (RSA)`.

Steps (script spec `t417_sign.py` — **specified, not built/run**):

1. **Start from stock** (`3c1c6629…5d68`, re-hashed; 11-part
   round-trip F117 per T-402) and apply the **version-scheme content
   edits** (§8: V1 `0x36→0x37` at container `[0x08FE46C0,0x08FE46C1)`,
   V2 `0xE3A02006→0xE3A02000` at `[0x09469DB4,0x09469DB8)`, V3
   `0xE3530006→0xE3530000` at `[0x09469F48,0x09469F4C)`, plus the
   functional edit for the intended mod — **each with its own
   builder check; any other byte change aborts**).
2. **Recompute the `0x1FC` additive sum** per the validated T-402
   builder (32-bit LE word sum over `[0, u32@0x10)` zero → store
   correction at `[0x1FC,0x200)`; two independent implementations +
   a written-file re-check per T-402 §6). Order is load-bearing:
   the correction word lies inside `[0,T)` and is therefore inside
   the signed data — **fix the sum before signing**.
3. **Extract signed data** `signed.bin = file[0:T] + file[T+0x100:T+0x500]`
   (`T` read from the header just written; assert the header fields
   above at the extracted offsets; end-exclusive).
4. **Sign (corrected protocol — validator fix 2; the retired
   `pkeyutl -in signed.bin` forms fail in LibreSSL and must not be
   used).** `pkeyutl` with `-pkeyopt digest:sha256` expects a
   **32-byte digest** as its input; feeding the message yields
   `invalid digest length` (sign) / verification failure (verify).
   Use the digest-then-sign form (RSA-2048 PKCS#1 v1.5 SHA-256 —
   the same operation as the `RSA_verify`-shaped call at
   `0x757F4`):

   ```sh
   openssl dgst -sha256 -sign owner_priv.pem -out V.bin signed.bin
   ```

   Assert `len(V.bin) == 256` (`openssl dgst` does RSA-PKCS#1 v1.5
   signing with SHA-256 DigestInfo internally). The
   `pkeyutl`-on-digest alternative is equivalent and also accepted:
   `openssl dgst -sha256 -binary signed.bin > digest.bin` (32 B)
   then `openssl pkeyutl -sign -inkey owner_priv.pem
   -pkeyopt digest:sha256 -pkeyopt rsa_padding_mode:pkcs1
   -in digest.bin -out V.bin`.
5. **Splice `V` at `[T,T+0x100)`** in a copy; leave everything else
   byte-identical (trailer `[0x09E1D16A,0x09E1D66A)` beyond `V` is
   `0x500` B: `V` + header; the header is already fixed in step 2).
6. **Offline verification (before anything is ever flashed;
   corrected protocol, executed end-to-end by the validator on
   synthetic + stock `b9ef8b7a…`):**

```sh
# owner image vs owner's key — MUST read "Verified OK"
openssl dgst -sha256 -verify owner_pub.pem -signature V.bin signed.bin

# stock vs Fujifilm's key — MUST read "Verified OK" (control: the anchor is the stock key)
openssl dgst -sha256 -verify etc_bpub.pem -signature stock_V.bin stock_signed.bin

# pkeyutl-on-digest alternative — MUST read "Signature Verified Successfully"
openssl dgst -sha256 -binary signed.bin > digest.bin
openssl pkeyutl -verify -pubin -inkey owner_pub.pem \
  -pkeyopt digest:sha256 -pkeyopt rsa_padding_mode:pkcs1 \
  -in digest.bin -sigfile V.bin

# cross-checks — BOTH MUST FAIL (wrong key / wrong bytes)
openssl dgst -sha256 -verify owner_pub.pem -signature stock_V.bin stock_signed.bin  # expect failure
openssl dgst -sha256 -verify etc_bpub.pem -signature V.bin signed.bin              # expect failure
```

T-405 §2.4 is the precedent: stock verifies with the stock key
(both forms above); data-only / whole-file / `arg6=0x100` /
magic-minus / T-402-mod-with-stock-`V` controls fail. Harness D6
replays the range/header/sum logic (mutants: `arg6` shift,
`data_len+1`, stale `0x1FC`); harness **D7 executes** the corrected
sign/verify on a synthetic container (dgst pass, pkeyutl-on-digest
pass, wrong-key fail, post-sign change fail, retired `pkeyutl`
-on-message fail).

### 7.3 What the pipeline never does

Never computes `V` with Fujifilm's key (not held); never embeds the
private key in git; never builds an image in this task (spec only);
never treats a signature as proven without the offline verify above
on the **exact built bytes**.

## 8. Q6 — the flash leg (carried from the T-402 package) — headline first

> **A verifier-reject boot loop is recoverable by NONE of: a power cycle,
> a battery pull, a menu reflash, or H13.** (T-402 flash plan Rev 4 §Risk
> headline, verbatim — restated as this leg's opening line.)

Mitigations carried (verbatim substance): the owner-key verify passes
**by construction** (owner-signed `V` verified offline vs `owner_pub.pem`
before flash, §7.2 step 6); the container sum is **recomputed** with the
T-402 builder discipline (`0x1FC` zeroed, two implementations); the
**genuine stock `3c1c6629…5d68` is the revert** (not a build). The
executed-verifier evidence is carried: the APP's `0x40000338` routine
emulated over stock and mod — **identical on every image-driven leg**,
in-range flipped-byte negative control diverges/bites, blob-region flip
inert with boundary documented (@ `21504b3` per T-402 plan §Risk
headline); the ROM-leg bound stands as the **owner-accepted residual**
(T-399 cross-version diff + T-401 trailer census, per the T-402 plan
§flash-readiness evidence). The first stage (UPD) and the NAND
reserved-block header are **never touched**; protected regions
`P0/P1/P2/P3/P8/P10` byte-identical except the sanctioned `0x1FC`.

**Version scheme (carried).** The gate compares **candidate container
FFSD_BRN** vs **running APP hard-coded CurrVer** (T-392/T-393;
live-confirmed equal-refuse by the PLAY check, T-402 pattern). Stock is
2.00.06/2.00.06 → equal refuses. The owner-signed image must therefore
carry the **2.00.07 candidate / 2.00.00 running** asymmetry (V1/V2/V3
§7.2 step 1) so that: stock(2.00.06) → owner-image(2.00.07) **installs**;
owner-image running(2.00.00) → genuine stock(2.00.06) **installs (true
rollback)**; owner-image→owner-image reinstalls; stock→stock refuses.
Verify runs **before** the version compare (T-404 §5: `0x40498EA8`
verify → `0x40498ED0` gate) — a version-correct but unsigned image
fails at verify (`BrokenFW`), exactly as the T-402 mod did live
(Failure X115). **Every future owner-signed mod reuses 2.00.07.**

**Revert sequencing (key-swap-specific, new).** After the swap, the
camera trusts `owner_pub`; a Fujifilm-signed stock file will **fail**
verify there. The revert is therefore **power cycle first** (restores
Fujifilm's key from NAND), **then** menu-install the genuine stock
(verify passes vs Fujifilm key; version 2.00.06 > running 2.00.00
passes). Attempting the revert while the owner key is swapped is a
defined refusal, not a flash. The log must record which key was
trusted at flash time.

## 9. Emulation harness — what was proven, with counts

`scripts/patches/t417_emulation.py` — model emulation + **executed**
OpenSSL protocol (D7), deterministic stdout (PASS lines carry no key
bytes; D7 keys are ephemeral test keypairs removed in-process),
**65/65 PASS, exit 0, two runs byte-identical stdout** (SHA `8220c958…`;
ran 2026-12-14 via `.venv/bin/python3`). It is a **model** emulation
(L1/TLB/swap/coherence/signing-data models), not an ARM-ISA emulation
of a built payload (no payload was built). Every compare/load-selected
branch carries a mutant that must fail (address/base mutant gate,
AGENTS.md):

| Block | What it proves | Mutants that bit (all caught) |
|---|---|---|
| **D1** descriptor edit (5) | 124 `0x<idx>1D406` re-derived from capture; bit-15 clear → `0x15406` single-bit, AF preserved | bit16-clear, `idx+1` base, wrong L1 base `0x3F005000` |
| **D2** slots (6) | `idx=PA>>20`, slot/`desc` formula over 4 distinct PAs (duplicate removed per validator minor) | `>>12` page-index, adjacent-section `idx` |
| **D3** C' order (12) | RO fault → edit+`STR/DCCMVAU/DSB/TLBIMVA/DSB/ISB` → RW success; restore re-faults; op-order exact | no-TLBIMVA, wrong `idx`, wrong MVA, TLBIMVA-before-clean, no-DCCMVAU |
| **D3.5** line counts + aborts (11) | page 8, fragment 9 (`62+451=513`, lines 1356..1364); 8-line fragment clean covers 450 B (1 stale); `STRADDLE`/`KERNEL-SPAN`/contiguity predicates | 8-line wrong-count, kernel-span `P_frag`, section-crossing straddler, misaligned `P_frag` |
| **D4** durability (8) | page-only→reverted, both-layer→survives evict, +3-frag→reverted, ramfs→durable | `frag_off−1` span, owner len 450/452 refused |
| **D5** coherence (4) | SMP-on clean→seen; SMP-off clean-alone→stale; clean-then-invalidate→seen; invalidate-before-clean→stale | ordering mutant (invalidate before clean) |
| **D6** signing data (9) | `len=T+0x400`, `V` excluded (sentinel), header `(0,T,T,0x100,1,1)`, sum-zero toy | `data_len+1`, `sig_len 0xFF`, `arg6=0x100`, stale `0x1FC` |
| **D7** OpenSSL executed (10) | synthetic sign/verify with corrected protocol (`dgst` pass, `pkeyutl`-on-digest pass, wrong-key fail, post-sign fail, retired `pkeyutl`-on-message fail) | retired literals fail by execution; wrong key fails |

> The harness proves the **models**, not the camera. It catches logic
> errors in the design (wrong bit, wrong base, missing invalidate,
> wrong order, off-by-one span, wrong length, stale-coherence, wrong
> signed range). It does **not** prove TLB/MMU behaviour on silicon,
> CodeSentry masking, watchdog timing, or CPU1 snooping — those are
> the residual UNKNOWNs the live scan + validator must own.

## 10. Tier-3 one-session live-scan proposal (the named next live step — NOT run)

**Tier 3** (new payload class + read of a new target class): owner-gated,
day-of card attestation (no `.brn` of any name; `EnablePTPAP.txt` at
root), owner at the camera, pre-flight `.brn` guard + C-3 re-guard,
hook restore-and-verify every round, `SESSION_APPROVED` set by the lead
only for this session's plan. **One session, read-only, no descriptor
write, no key write.** Exact read order (R-numbers are the driver's
fixed sequence):

| Round | Reads (host-chosen VAs from the pinned driver; all PL1-legal) | Captures |
|---|---|---|
| **R0** baseline | CPSR + `MIDR/MPIDR/CTR/CLIDR/SCTLR/ACTLR/PRRR/NMRR/VBAR/CONTEXTIDR`; `TTBR0/TTBCR/DACR`; `L1[0x780..0x7FB]` full-window dump (124 words, resume-style); `L1[0x3F0]` + L2 leaf `0x3F005415`; hook family + free/in-use heads + COLDDATA tail | CPU/MMU pins for §4; owner key section descriptors; stability baseline |
| **R1..Rn** sweep | In-payload pattern sweep over `[0x78000000,0x7FC00000)` for `BEGIN PUBLIC KEY` + DER prefix; output = hit PA list + `idx` + hit-class hints + resume index (S1S shape, 44 pairs/round) | Every plaintext PEM/DER PA + section assignment; distinguishes SquashFS (2 hits) vs ramfs (1 hit); straddle placement |
| **R-final.a** | Per hit: ±256 B context, first 64 B of the containing 4 KiB page, 64 B around `P_frag+86846` (fragment span), preceding 64 B (page-cache header / fragment-entry header) | Page vs fragment classification; neighbouring structures; fragment 130 KiB extent proof |
| **R-final.b** | Targeted pointer reads captured during R1..Rn: `msblk+0x10` fragment-cache array (3 entry PAs + refcounts/contents-validity), inode mapping flags for the hit page (LRU/unevictable bit), zone/mount diagnostics available at fixed kernel PAs | Fragment entry-0 residency; LRU/unevictable state (§2) |
| **R-final.c** | `L1[idx±1]` full words for each hit, `L1[idx]` re-read; repeat R0 register reads | Descriptor neighbours (§4 blast radius); stability (no drift) |

**Captured facts required for the swap go (all, or abort):** every hit
PA + `idx` + PAs-boundary proof; fragment 130,658 B extent around
`P_frag`; residency/LRU of both copies; CPU0 `ACTLR` SMP bit + full
register set; `PRRR/NMRR`; mount-case decision (SquashFS vs ramfs) with
its §2 branch; section occupancy class (inside/outside
`0x78000000..0x78400000` kernel span).

**Abort conditions (any → session ends, no write, no retry loop):**
refusal code; `NOTHING COPIED` sentinel intact; `L1[idx]` ≠ full-word
expectation; TTBR/TTBCR/DACR mismatch; zero hits (page not resident /
compressed-only — INCONCLUSIVE scan, no swap); >4 hits or ambiguous
classification (no swap); **`P_page` or `P_frag` in the kernel-Image span
`[0x78000000,0x78400000)`** (validator fix 3a); **span-straddle**:
`[P_frag+86846,+451)` crossing a 1 MiB section / page / fragment
boundary the computed 9-line loop cannot cover as written, or
`P_frag` not 4 KiB-aligned/contiguous (validator fix 3a); owner PEM
length ≠ 451 B; CPU0 `ACTLR` SMP ≠ 1. **Default coherence abort
(validator fix 3b):** absent positive coherence evidence beyond the
CPU0-only scan (see §3 settling path), the swap is aborted at the
scan stage even if every scan read is clean. Post-session: hook
restored and verified, drivers fail-closed. Each of the span-straddle
and `P_frag`-in-kernel aborts is pre-write (no remap, no key write);
recovery is re-scan or abort — no power cycle needed (§11 F4).

## 11. Failure-mode table (each with recovery)

| # | Failure | Immediate effect | Persistence / recovery | H13? |
|---|---|---|---|---|
| F1 | **Wrong PA / in-image F107-class stale/wrong base** (scan false positive, cross-section base mutant live) → wrong 1 MiB remapped; 451 B written into kernel/slab/page-table RAM | Kernel panic / hang during window; possible silent stack/slab corruption | **Power cycle** clears RAM corruption; no NAND write yet (pre-flash). Post-flash variant = flash-leg boot loop (see F9). | No (volatile) |
| F2 | **Wrong descriptor bit, missed `DCCMVAU`, missed/wrong `TLBIMVA`** → write faults (`FAILER` path `0x40001E40`: `[FATAL]dead` → `[FATAL]multiple faults` → `b .` spin, T-414 S3) | One-shot payload spins; USB thread dies; camera unresponsive | **Power cycle** (battery pull if USB thread wedged). No reset is expected from the fault path. | No |
| F3 | **Restore-verify fails** (read-back ≠ original) → section left RW | 1 MiB exposed; next fault/overlap corrupts RAM | Defined abort: **immediate re-restore attempt once + verify**; if still mismatched, **abort all — power cycle before any menu action; do not install**. | No |
| F4 | **Owner length ≠ 451 / DER ≠ 294; `frag_off` ≠ 86846; span-straddle** (451 B span crossing section/page/fragment boundary beyond the computed 9-line clean) **or `P_frag` in kernel span `[0x78000000,0x78400000)`** | Refusal before any remap (by design) | No write occurred; regenerate keypair or re-scan; power cycle not needed. | N/A |
| F5 | **CPU1 torn read during window** (kernel/verify reads the span mid-write) | Concurrent verify observes torn 451 B → parse/verify failure for that attempt only | Retry verify after restore (next `fread` is per-verify); no persistent effect. Window minimised; not a flash risk. | N/A |
| F6 | **SMP-off / `DCCMVAU(PoU)`-only clean** → CPU1 stale (reads Fujifilm key) | Menu install **refuses** (`BrokenFW`, pre-version) — safe refuse | Power cycle; abort swap (no-go per §3 scope). No flash occurred. | N/A (pre-flash) |
| F7 | **Page eviction and/or 3 fragment loads before menu install** → original returns | Same safe refuse as F6 | Power cycle; redo swap closer to install. No flash occurred. | N/A (pre-flash) |
| F8 | **DER/parser reject** (wrong PEM format / `0xC9BDC` semantics) | Verify fails → refuse. Format error (PKCS#1 `RSA PUBLIC KEY`) is the named control. | Regenerate SPKI keypair; no flash. | N/A |
| F9 | **Flash-leg verifier-reject boot loop** (boot-time reject after menu install) | Camera boots into a verifier-reject **loop** | **Recoverable by NONE of power cycle / battery pull / menu reflash / H13** (headline, §8). Only prevention: offline owner-verify + sum + executed-verifier gates before flash. | **No — headline** |
| F10 | **APP loads then crashes post-handoff** (passes menu, crashes in app) | Reboot into the **same crashed APP** (S2 coverage boundary, checkpoint 3 §3.3) | **H13 does NOT cover** (by S2). Power cycle does not help if the crashed APP is in NAND. | **No (S2)** |

## 12. Handoff — what the validator should look at hardest

1. **Coherence §3.** CPU1 `ACTLR.SMP`/SCU is UNKNOWN from the held
   bytes; the scan reads CPU0 only. Re-derive the go/abort rule (§3/§10)
   and attack whether PoC-clean + assumed snoop is sufficient or whether
   the design needs a reader-invalidate rendezvous it cannot provide.
2. **The C' delta (§4).** PA 0 was dormant; Linux is live. Re-derive
   that per-core tables isolate CPU1 and that no CPU1 fault can follow
   from CPU0's edit; attack the torn-read scope (F5) and the masking
   claim.
3. **Descriptor address/base mutants (§4, harness D1–D3).** Full-word
   checks (base included), slot formula, MVA. Confirm the harness
   mutants bite and the `N==0` boundary (352 vs 353 analogue) holds.
4. **Two-layer order (§2).** Confirm fragment-span writes are confined
   to `[P_frag+86846, +451)`, the 65-file blast radius is zero in
   design, and the 3-load window is honestly bounded (not overstated as
   permanence).
5. **Signing range (§7).** Re-derive `signed = [0,T)‖[T+0x100,T+0x500)`
   from `0x75008`/`arg6` + the OpenSSL set; confirm the `0x1FC`-before-
   sign order and the SPKI format gate.
6. **Flash-leg headline (§8).** Confirm the boot-loop sentence is
   verbatim-first and the version+revert ordering (power cycle before
   stock revert) is required, not optional.

**Single best next experiment (offline, smallest):** re-read
`research/captures/l1-map-complete.json` against the builder's
`0x4000332C` (`0x1D406`) / `0x40003334` (`0x15406`) and re-run
`harness D1–D3` on an independent L1/TLB model with fresh mutants
(bit16, `idx±1`, wrong MVA, order-swap) — it settles the C'-adaptation
core without any camera step, and its result decides whether the
Tier-3 scan (§10) is worth the owner's go.

## 13. Result

**PASS (design + emulation, revised) / INCONCLUSIVE (live)** — the six
questions are answered with the failure-mode table and emulated
critical sequences (65/65, D7 OpenSSL executed, mutants bite) as an
offline design; the live swap is **not proven** and must not be
represented as working. Live readiness depends on the §10 scan facts +
positive coherence evidence (§3 default-abort rule) + the §10 abort
set + the Tier-3 go — none of which this pass ran. **NO BUILD:** no
payload bytes, no update image, nothing deployed were
produced; `tests/` write-denial deviation is N/A (harness lives at
`scripts/patches/t417_emulation.py`, SHA `8220c958…`).

*Offline, read-only. Report defects; do not fix. The lead owns
canonical grades and the Linear record.*

