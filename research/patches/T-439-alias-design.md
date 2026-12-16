# T-439 — the C′-shape alias alternative for the key swap (Tier 0 design evaluation)

**Task:** T-439 (Linear `XHF-683`). **Role:** `patch-engineer`. **Date:** 2026-12-16.
**Mode:** Tier 0 — **design + evaluation ONLY. NO BUILD, NO PAYLOAD BYTES FOR
DEPLOYMENT, NO LIVE WORK, NO CAMERA, NO LINEAR WRITES.** `firmware/original/`
untouched; no bytes in `build/` were produced for T-439. The one executable
artifact is the NON-DEPLOYABLE evidence script (§9), labeled so in its header.

> **The wedge premise is PROVISIONAL and pending T-438.** The owner split
> (XHF-652, 2026-12-16, comment `3827a7f9`): run-5 P1 (remap live → write →
> **no restore**) completed; run-5 P2 (write → **restore live**) hung; run-6
> S1 (remap → write → **restore live**) hung — n=3, PROVISIONAL. ISB and the
> inter-round state were eliminated by construction in T-437 and the wedge
> recurred (T-437 validation, wedge UNKNOWN). T-438 (XHF-682) is decoding the
> post-restore instruction diff in parallel; **this design does not depend on
> T-438 proving the mechanism** — it removes the correlate from the design
> by construction, whatever the mechanism turns out to be. Any premise that
> would require T-438 is marked "pending T-438" below.

## 0. Verdict in one line

The swap **can** be redesigned so **no live L1 entry is ever written** —
install a temporary RW **alias section** in an unused slot (`L1[0x200]`,
VA `0x20000000`) whose base is the target PA's section, write through the
alias, PoC-clean by alias MVA, clear the alias with the full C′ maintenance,
and leave the live slot **and** the live VA's TLB entries untouched — but
**two of the four establishments do not pass as proofs**: the go/no-go
proves **nothing** about write visibility (T439-3 **FAIL** as a visibility
proof; the missing check is P2, named in §5), and the alias's data write +
PoC clean + cacheable-shareable RW entry to live RAM are **outside** what
C′ ever tested (T439-4 **INCONCLUSIVE** as a full-sequence claim; the
*table-write transitions* are C′-shaped, §6). A validated alias would make
the discriminating live round unnecessary **for the alias route only**
(§10, a note — the owner decides).

| Claim | Grade | One line |
|---|---|---|
| **T439-1 unused slot** | **PASS (scoped)** | `L1[0x200]` absent in the held map, faulting VA, no TLB history on first use; "any boot" universal is PENDING the swap-boot R0 read (§2) |
| **T439-2 attribute matching** | **PASS (construction)** | alias word = stock with **only AP[2] + base** changed; every memory-type field identical; any other bit is a mismatched-alias UNPREDICTABLE (§3) |
| **T439-3 CPU1 visibility via go/no-go** | **FAIL as a visibility proof / PENDING P2** | the go/no-go proved a branch model (NORMAL → static `0x6040`), **no store, no CPU1 read, no snoop proof** (§5) |
| **T439-4 every table write C′-proven** | **PASS (transitions) / INCONCLUSIVE (full sequence)** | `0→valid→0` is C′; the RW cacheable-shareable entry to live RAM + data write + PoC clean were **never** in C′ (§6) |

## 1. What changes, what is preserved

**The change (per copy, in one self-contained masked invocation — the T-437
slice shape, §7):** the payload writes **exactly one** L1 word,
`L1[0x200]`, twice (install, then clear to 0). It never STRs a Linux-window
slot (`0x780..0x7FB`), never TLB-invalidates the live VA, never DCCMVAUs the
live slot's line. The 451 B owner-PEM write goes through alias VA
`0x20000000 + (PA & 0xFFFFF)` instead of the live VA. Everything else is
carried unchanged from T-430/T-437: both copies (R40 page-cache + R60
fragment page-21, T-429), low-12 invariants, kernel-span + straddle aborts,
the driver-side blocking pre-arm, the read-only verify leg, the post-swap
re-read, the menu-verify/cancel session, the recovery story.

**Preserved, explicitly:**

- **The live entry, untouched.** `L1[idx]` stays `(idx<<20)|0x1D406` from
  pre-arm to DOUBLEREAD; the payload's only L1 stores target slot
  `0x3F004800`. A post-round read-back of the live slot must equal stock
  (the driver's REREAD/DOUBLEREAD already read the *span* through the live
  mapping; the alias design adds a live-slot read-back — §7 step 9).
- **The verify leg, unchanged.** The T-437 verify payload (316 B,
  `1b6877c5…`, zero MCR, never remaps) reads the 451 B through the **stock**
  mapping and memcmps the owner's PEM; the host REREAD/DOUBLEREAD do the
  same. The verify never sees the alias — it is the independent proof that
  the live path now returns owner bytes.
- **The first stage and the header, untouched.** This is an H12 payload
  redesign, not an APP patch: no APP/flash byte changes at all, so no APP
  backdoor checksum, no first-stage load sum, no NAND reserved-block header
  is disturbed (the T-437 §3 statement carries verbatim). The swap remains
  RAM-only; a power cycle rebuilds the L1 table from flash (T-430 §3.4).
- **Could a mistake stop the APP before USB/PTP comes up? No.** The payload
  runs only inside the armed 0x1008 hook invocation long after boot; it
  contains no APP-slice byte changes. H13 does **not** cover an APP that
  loads and then crashes — and this design flashes nothing, so that class
  is not entered (T-430 §8 F10 carried).

## 2. T439-1 — the unused slot: PASS (scoped)

**Primary choice: `L1[0x200]` — VA `0x20000000`, slot `0x3F004800`.**

Record evidence (script §9, 81 PASS):

- The held live L1 map `research/captures/l1-map-complete.json`
  (SHA-256 `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae`,
  1,030 entries, sum `0x75339074` — re-checked by the script) has **exactly
  three absent ranges** in `[0,0x800)`: `0x000..0x0FF`, `0x105..0x3EF`,
  `0x3F1..0x3FF` (T-285 §2.2's fault ranges). `0x200` is absent; its VA
  `0x20000000` is in the fault range `[0x10500000,0x3F000000)`, far from
  MMIO (`0x100..0x104`), the low window (`0x3F0`), the APP (`0x400..0x77F`)
  and Linux (`0x780..0x7FB`) — the labeled map (T-285 §3.1 spans,
  `T-285-l1-annotation.json` `fbfb87e9…d6a61`).
- **No live TLB history on first use.** A translation fault is never held
  in the TLB (DDI0406C B3.10.1, quoted in T-289 §4.2: "a TLB never holds
  any translation table entry that generates a Translation fault"), and
  the slot's entry is 0 (fault) from boot through the session's pre-check,
  so no valid alias-VA entry can have been allocated. The install's
  `TLBIMVA(alias VA)` is therefore insurance, exactly as C′'s map-direction
  TLBIMVA was (T-289 §4.2). On *subsequent* alias rounds in the same boot a
  history **does** exist — the previous round's alias entry — and is
  retired by that round's clear + TLBIMVA; the design never relies on its
  absence after round 1 (§7).
- **Slot cache-line isolation.** Slot `0x3F004800` is in 64 B line
  `[0x3F004800,0x3F004840)` (entries `0x200..0x20F`), distinct from every
  live slot's line (Linux slots at `0x3F005E00..`, APP slots at
  `0x3F005000..`). The descriptor `DCCMVAU` on the alias line never cleans
  a live descriptor's line.
- **Why not `L1[0]` (the C′ slot)?** `L1[0]` is also absent (0 in the map),
  and C′ wrote it nine times — but VA 0 is the architecturally special VA:
  boot vectors, the firmware map/unmap helpers (`0x4000186C` writes
  `0x0001D406`; `0x40001840` writes 0 — T-285 §5.3), the chip-rev-gated
  builder (`0x400010A0` writes `0x3F006001`), and the T-289 §8 TOCTOU
  (another agent mapping `L1[0]` in the check→store window). A 1 MiB
  *section* at VA 0 would also temporarily map the vector VA onto Linux
  RAM. C′ proved `L1[0]` as a **64 KB large-page table pointer**
  (`0x3F006001`), not as a 1 MiB section — reusing the slot for a different
  descriptor type is a new use, not a proven one. `0x200` has none of
  these: no firmware helper names it, the builder never writes it (the
  builder writes only `L1[0]`, `L1[0x3F0]` and the identity sections —
  T-285 §5.2), and no live code can access its VA without faulting.
  C′-provenance covers the *transition shape* (§6), not the slot number.

**PENDING sub-item (exact check).** "Must not collide with anything live
at **any** boot" is a universal over boots; the record holds **one** boot's
map (F99) plus the static builder. The builder is in the pinned APP slice
and the partition constants are in-image (`{0x7C,0x380,4}` at `0x40D5DC40`,
T-285 §4.2), so the rebuilt table each boot is the same — but the current
driver's R0 dumps only the Linux window (`0x780..0x7FB`, 128 slots —
`t437_session_driver.leg_r0`), **not** the alias slot. The settling check:
**the swap session's R0/pre-arm must read `L1[0x200]` through the live
translation (slot VA `0x3F004800`, descriptor `desc_for(slot_va)` — the
same read the pre-arm does for the live slot, `t437_session_driver.pre_arm`)
and require `== 0` before any alias round is armed.** Until that read
exists, the any-boot claim is scoped-PASS, not universal.

## 3. T439-2 — attribute matching: PASS (construction)

**The live entry's stock value.** The driver's held tables are the F99 map
above; `l1_word_for(pa)` (`t437_session_driver.py:144`) requires the held
word to be `(idx<<20)|0x1D406` and refuses otherwise. On the run-6 boot
(`t437-session-2026-12-16.log` line 434) the pre-arm at `0x7CF34000`
verified `slot_vs_held == span_vs_stock == span_len == True → PASS`, i.e.
the live slot word read through the live translation equaled the held
`0x7CF1D406`; R0's 128-slot window dump PASSed (line 41). The stock word
for either copy is therefore:

```
idx=0x7CF: 0x7CF1D406   idx=0x7F7: 0x7F71D406   (run-6 PAs 0x7CF34000 / 0x7F77033E)
```

Field decode (T-416 §5.1, re-derived by the script): type `10` (1 MiB
section), `B=1 C=0`, `XN=0`, domain 0, `P=0`, `AP[1:0]=01`, `TEX=101`,
`AP[2]=1`, `S=1`, `nG=0`, `NS=0`, base=`idx`. With `TRE=0` (T-226,
DDI0406C B3.8.1/B3.8.2 Table B3-10 row `1BB`): **Normal, Outer WB-WA,
Inner WB-WA, Shareable**. With `AFE=1` (T-290 standing note, `AGENTS.md`):
stock `AP[2:1]=10` ⇒ **PL1 RO / PL0 no access**, `AP[0]=1` = AF set.

**The alias word is exactly:**

```
alias = (target_idx<<20) | 0x15406     # e.g. 0x7CF15406 for the R40 section
      = stock & ~(1<<15)  except base = target_idx (not alias_idx)
```

i.e. **only two fields differ from stock: `AP[2]` (1→0, RO→RW) and the
base
(target section, because the alias VA is `0x20000000`, not the PA).**
Every memory-type field — type, B, C, XN, domain, TEX, S, nG, NS, AF,
AP[1] — is **bit-identical** (script: field-by-field equality + 9 flipping
mutants per copy, all biting; base mutants `idx+1` and `base=alias_idx`
biting). The alias gloss under `AFE=1`: `AP[2:1]=00` ⇒ **PL1 RW / PL0 no
access** — the same gloss as the live remap word, because the payload runs
at PL1.

**The mismatched-alias hazard (ARMv7).** Two VAs translating to one PA
whose **memory attributes differ** (type / cacheability / shareability)
make cache coherency UNPREDICTABLE — the architecture guarantees coherent
PIPT behaviour only for accesses "translated to the same PA **with the
same memory attributes**" (DDI0406C B3.11.1, p. B3-1392, quoted in
T-289 §9 — the repo-held citation). The alias above is on the **same-
attributes** side of that rule for every attribute the cache/TLB coherency
machinery keys on: same Normal WB-WA (TEX/C/B), same shareable (S=1), same
XN/domain/nG/NS/AF. The AP difference is a **permission** difference, not
a memory-type difference: it changes whether the access is allowed, not
which cache line the PA lives in (PIPT — the line is tagged by PA), so a
PL1-RW alias and the PL1-RO live mapping of one PA share one physical
line. **If any memory-type bit differed** — e.g. alias `S=0`
(non-shareable), `TEX/C/B` giving non-cacheable, `XN` flipped — the two
translations would be mismatched aliases and the result would be
UNPREDICTABLE/coherency loss; the script's mutants are exactly those
flips. *Citation detail PENDING:* the repo-held text quotes the
same-attributes guarantee (B3.11.1); the verbatim mismatched-alias
subsection number was not re-read from the DDI0406C PDF in this task
(T-290 §1 caveat carries the same limit) — the construction rule itself
(field identity) does not depend on that number.

**Consequence for what C′ tested (see §6):** the live entry **is**
cacheable-shareable, so the alias **must** be too — a non-cacheable or
non-shareable alias would be both a mismatched alias *and* a different
coherency story. C′'s entry was also cacheable-shareable — but read-only,
to ROM, with no data write (§6).

## 4. The target spans (carried, not re-derived)

R40 `[hit, hit+451)` with `hit & 0xFFF == 0x000` (8 PoC lines); R60
`[hit, hit+451)` with `hit & 0xFFF == 0x33E`, inside one 4 KiB buffer
(9 PoC lines, `page_base+0x300..+0x540`) — T-429, validated (T-429
validation V4). Line counts are PA-line counts: the alias MVA and the live
MVA name the same physical lines, so **8 / 9 lines are unchanged**; only
the MVA base changes (`0x20000000 + offset` instead of the live VA).

## 5. T439-3 — CPU1 visibility via the go/no-go: FAIL as a visibility proof

**What the go/no-go actually is.** Six CPU0-only reads (gate
`0x40E48C2C`, result `0x40E48C30`, blob-A `0x40E48D20`, state
`0x40E48D58` 1 B, mailbox `0x5FC04000`, blob-B `0x5FC041B0` — T-420 §2.1,
validated D1), interpreted Row-5-first (T-420 §2.3, validated D2), with
the A7 go rule (T-420 §2.4, validated D3: live CPU1 `ACTLR` bit 6 = 1 AND
CPU0 bit 6 = 1 AND target cacheable+shareable AND caches enabled).

**What it proved on the record boots — decode, not prose:**

- 2026-12-15 (`t426-gonogo-2026-12-15.log` lines 14–15, 21 B ×2 identical):
  the script decodes gate=0, result=0, blobA=0, state=1,
  mailbox=`0x91624a09` (≠`0x308`), blobB=`0xa22692d0` ⇒ Row
  **NORMAL** (gate=0, result=0, no B marker; `state==1` alone is never B
  evidence). `gonogo_table()` then returns `("NORMAL", 0x6040)` — the
  `0x6040` is the **static** normal-path value (T-418: helper
  `0x40001440` writes `ACTLR=0x6040`), **not a live read of CPU1's ACTLR**
  (no CPU0-executable read of CPU1's banked ACTLR exists — T-430 §5).
  The driver's CPU0 half is likewise a model (`gonogo_go`: "CPU0 ACTLR
  0x6040 (static measured model)"). The GO is therefore a **model GO**:
  branch provenance + held target descriptor, on that boot.
- Run 6 (`t437-session-2026-12-16.log` line 422): `GONOGO: NORMAL
  cpu1=24640 -> GO` — the same model GO (24640 = `0x6040`). The wedge
  followed at the first swap pop. A GO that precedes a wedge proves
  nothing about wedge safety, by itself.

**What it did NOT prove — stated plainly:**

1. **No CPU0 store was performed and no CPU1 read was observed.** The leg
   is six *reads* of branch words. It cannot prove that a CPU0-written
   byte is seen by the Linux CPU (the verify reader — note the
   terminology: the **0x1008s are served by CPU0** (the ThreadX APP; the
   payload runs on CPU0 inside the hook); the CPU that must see the swap
   is **CPU1/Linux** (AbilityWiFi's verify). The issue's "CPU serving
   the 0x1008s" phrasing collapses the two; the go/no-go speaks to
   neither's *write* visibility.
2. **No snoop/SCU/L2 proof.** On the A7 there is no SCU register to read
   (T-418/T-419: CBAR is the GIC base; `PERIPHBASE+0x0000` Reserved; SMP
   bring-up is `ACTLR.SMP` + cache enable, DDI0464F §2.5/§4.3.31). The
   live CPU1 `ACTLR.SMP` on a NORMAL boot is a **static inference**, and
   the missed-B false-NORMAL is a disclosed blind spot (T-420 validation
   §3: if the mailbox `0x308` is overwritten after B's ack, the snapshot
   looks NORMAL and the static `0x6040` can false-GO; bounded to a safe
   refuse, not a proof).
3. **Nothing about a new mapping.** The go/no-go never allocated a TLB
   entry, never wrote through a VA, never PoC-cleaned data. It proves
   read-path/settling facts (branch provenance, the six words readable
   PL1-RW with no remap — T-420 D1) — **not** write-through-a-new-mapping
   visibility.

**The missing check (PENDING, gated future item — no live work this
round).** **P2** (T-418 §5.3, T-420 §2.5 — named there as the heavier
DECISIVE fallback, *not designed*): a controlled, reversible CPU0 store
to a named shared Linux lowmem page already resident/cached on CPU1,
then observation of the new bytes via a CPU1-side read (the verify path
or a controlled IPC/verify readback), with a defined restore. The alias
design inherits this gap **unchanged**: writing through the alias names
the same PA, the same PIPT line, the same PoC — so if P2 ever proves
write visibility for the live mapping it proves it for the alias too
(same attributes, §3), and until P2 runs **neither** mapping's visibility
is proven. The design's §5 reader-side table (T-430) carries: SMP-on =
PROVISIONAL until the post-swap verify observes the owner key; SMP-off =
abort (no CPU0-executable CPU1 invalidate exists).

## 6. T439-4 — every table write C′-proven in shape: transitions PASS, full sequence INCONCLUSIVE

**What C′ was (the nine rounds, 2026-12-02).** One round (T-289 §5.1,
validated T-290, runbook §44–45): guard (`n==2` no-op) → CPSR save/mask →
pre-checks (`TTBR0` full word, `TTBCR`, `DACR`, 16 L2 words `==0x5615`,
`L1[0]==0`) → **STR `L1[0]=0x3F006001`** → `DCCMVAU` (table base) → `DSB` →
`TLBIMVA(0)` → `DSB` → `ISB` → read 352 B from VA 0 → **STR `L1[0]=0`** →
the same maintenance → read-back `L1[0]==0` → CPSR restore → tail. Nine
rounds total (1 mode-4 + 3 continuation + 5 service-region, five start
addresses), 100% mechanically clean (runbook §45). The script's own MCR
census of the mode-4 image (106 words, `2f583e99…c3337`): `DCCMVAU ×2`,
`TLBIMVA ×2`, `DSB 0xF57FF04F ×4`, `ISB 0xF57FF06F ×2`, **zero `DCCIMVAC`,
zero `ICIALLUIS`**.

**Op-by-op mapping (alias sequence §7 vs C′):**

| # | Alias op | C′ precedent? | Verdict |
|---|---|---|---|
| 1 | guard / CPSR save+mask / tail | identical | **in envelope** |
| 2 | pre-check `L1[alias]==0`, `L1[live]==stock` full word | C′ checked `L1[0]==0` + L2 + TTBR/TTBCR/DACR *in payload*; T-437 re-scoped TTBR/stock to the driver pre-arm (budget) | **shape in envelope; operands new; TTBR re-scope carried from T-437, not C′** |
| 3 | **STR `L1[0x200]` = non-identity section word** `(target_idx<<20)|0x15406` | C′ STR'd a **table-pointer** word `0x3F006001` (type `01`, 64 KB large pages), RO | **transition `0→valid` in envelope; entry content NOT in envelope** (first section-type, RW, cross-base entry ever written — the held map's 1,024 sections are all identity) |
| 4 | `DCCMVAU` slot VA → `DSB` → `TLBIMVA(alias VA)` → `DSB` → `ISB` (real ISB) | identical op order/encodings, different MVA/slot operands | **in envelope (op shape)** |
| 5 | **write 451 B through the alias** | C′ **read-only**; zero data stores to the mapped PA | **OUTSIDE envelope — stated risk (R-4a)** |
| 6 | **PoC clean `DCCIMVAC` by alias MVA (8/9 lines) → `DSB` → `ISB`** | C′: descriptor clean was `DCCMVAU` to **PoU** only; "DCCMVAC to PoC is not used" (T-289 §4.3) | **OUTSIDE envelope — stated risk (R-4a)** |
| 7 | memcmp read-back (via live VA RO, or alias) | C′ read 352 B through its mapping | **read shape in envelope; mutable-live-RAM content not in envelope** |
| 8 | **STR `L1[0x200]` = 0** → `DCCMVAU` → `DSB` → `TLBIMVA(alias VA)` → `DSB` → `ISB` → read-back `==0` | identical transition `valid→0` (fault) | **in envelope** |
| 9 | live slot read-back `== stock`; CPSR restore; tail | C′ read-back `L1[0]==0` | **in envelope (+ one new live-slot read)** |

**The decisive question — did C′ ever write a cacheable-shareable entry
pointing at live RAM? No.** C′'s entry (L2 leaf `0x00005615`, and the
firmware helper's `0x1D406`) **is** cacheable-shareable Normal WB-WA —
but it pointed at **PA 0: ROM/resident boot code, PL1 read-only, stable
(no writer, no evictor, no other core's reader, no PoC data clean ever
needed)**. The alias entry is cacheable-shareable **RW pointing at live
Linux RAM** (page-cache / fragment buffers: mutable, reclaimable,
reallocatable, read by CPU1 through its own tables). Every property that
makes the alias a risk — dirty-line allocation, cross-core coherency,
PoC reach, a torn-read window, a wrong-PA write — is **absent from C′**.
The table-*write transitions* are C′-proven; the alias *entry-write's
content and data path* are not. **That residual is carried in §8 as
R-4a, never as a claim of proof.**

## 7. The full maintenance plan (per copy, one self-contained invocation)

Trust the T-437 slice discipline: guard → CPSR mask → gates → record →
install → write → PoC → (memcmp in the verify round) → clear → verify →
CPSR restore → tail. **The live VA's TLB entries are NEVER invalidated;
the live slot is NEVER written.** `AS = 0x20000000` (alias VA base),
`slotA = 0x3F004800`, `slotL = 0x3F004000+4*idx`, `off = PA & 0xFFFFF`,
`dstA = AS + off`.

```
1  n==2 guard (before cpsid) + CPSR save + cpsid i,f
2  Pre-checks (authoritative, in-payload): magic, 451, low-12 in {0,0x33E},
   in-window, not kernel span, no section straddle,
   L1[slotL] == (idx<<20)|0x1D406 (full word, live),
   L1[slotA] == 0 (full word, live).
   Any fail -> E1, ZERO table writes, ZERO span writes.
   (TTBR/TTBCR/DACR + stock-span identity: driver blocking pre-arm,
    T-437 re-scope; alias slot read added to R0/pre-arm per §2 PENDING.)
3  Record L1[slotA] (=0) at OUT+0x34 (the record the verify round checks).
4  STR L1[slotA] = (idx<<20)|0x15406          ; the ONLY live-slot-adjacent write
   DCCMVAU slotA VA (0x3F004800) -> DSB SY -> TLBIMVA AS (0x20000000)
   -> DSB SY -> ISB (real, c7,c5,4 / 0xF57FF06F)
5  Write 451 B at dstA = AS+off (slice-split 336+115 as T-437 if budget
   requires; each slice round installs/clears the alias itself).
6  DCCIMVAC by alias MVA, lines [dstA & ~63, dstA+451)  (8 R40 / 9 R60)
   -> DSB SY -> ISB.  While the alias is still live, before the clear.
7  Memcmp 451 B vs owner PEM (in the read-only verify round through the
   LIVE stock mapping; the slice round carries no memcmp, as T-437 §2 —
   content proof is the verify round's job, never the slice's status 1).
8  Clear: STR L1[slotA] = 0
   DCCMVAU slotA -> DSB -> TLBIMVA AS -> DSB -> ISB
   Verify read-back: L1[slotA] == 0 AND L1[slotL] == stock. Fail -> F1
   (after the clear STR was attempted; power cycle — §8).
9  Status 1 only after step 8's ISB + both read-backs (the T-437 rule).
   CPSR restore (every masked exit) + tail 0x4005B8C4; hook restore +
   verify driver-side every round.
```

**Reader-side cache answer — how does the CPU come to see the bytes?**

- **CPU0 (the 0x1008-serving CPU, same core as the payload):** the alias
  write allocates the line in CPU0's L1 D (PIPT: tag = PA). The alias
  PoC clean (§7 step 6) pushes the line to the PoC and leaves CPU0's L1
  line clean-but-present. After the alias clear, a read through the
  **live** VA (RO, TLB entry never invalidated) hits that same clean
  line and returns the owner bytes. This leg is same-core PIPT
  coherency and needs no cross-core assumption — it is the leg the
  verify round actually exercises.
- **CPU1 (Linux, the verify reader):** two candidate mechanisms, and
  **the record settles neither** (§5): (a) *snoop coherency* — if both
  cores' `ACTLR.SMP=1` with shareable WB-WA and the shared L2 snoops,
  CPU0's write/PoC snoops/invalidates any CPU1 L1 copy; (b) *PoC +
  CPU1's own line* — a PoC clean by CPU0 does **not** invalidate a stale
  clean line in CPU1's L1; a CPU1 L1 hit would return stale bytes
  regardless of the PoC. Which mechanism (if either) operated on the
  run-5/run-6 boots is UNKNOWN (no CPU1 read observed, no live CPU1
  ACTLR, no SCU probe possible on the A7). **The exact check that would
  settle it is P2 (§5).** Until P2, the design claims only: PoC is the
  strongest CPU0-side statement available (T-430 §5), and a stale-CPU1
  outcome is a benign verify refuse (F6), not a wedge.

## 8. Failure modes (mandatory table)

What it changes / preserves: §1. **Recovery baseline:** every row below
is RAM-only (L1 table + cache copies are boot-RAM, rebuilt/refilled from
flash/NAND on the next boot — T-430 §3.4); **a power cycle (battery pull
if USB is wedged) recovers every alias-phase failure; H13 is never needed
and never called on** (the swap flashes nothing). The install leg
(sitting 2) carries T-430 §6.4's headline separately.

| # | Failure (establishment wrong / step fault) | Effect | Recovery |
|---|---|---|---|
| **E1 slot wrong** (alias idx is live, or alias VA collides with a live/boot VA, or `L1[0x200]!=0` at pre-check) | Overwrites a live entry (the wedge correlate returns) / alias VA access faults / wrong PA written | Pre-check refuses (no write) if the slot read is taken; an undetected live slot = the T-430 F1 class | Power cycle; re-scan. No flash |
| **E2 attribute mismatch** (any memory-type bit differs — §3 mutants) | Mismatched alias: UNPREDICTABLE coherency, torn/stale reads, possible fault | Abort on the field-identity gate (builder + payload word check); undetected = verify refuse or wedge | Power cycle; no flash |
| **E2b AP wrong** (alias RO, or PL0 RW gloss) | Write faults (RO) → fatal spin; or a PL0 exposure the design never intended | Pre-check AP gloss in the builder gates | Power cycle; no flash |
| **E3 visibility wrong** (SMP off / false-NORMAL, §5) | CPU1 reads stale stock → menu verify refuses (benign F6); **not** a wedge by itself | GO is a model; P2 pending. The swap proceeds only on GO, as today | Power cycle; abort the swap. No flash |
| **E-4a entry-write outside C′ envelope** (R-4a: RW cacheable-shareable to live RAM + data write + PoC) | **The residual this report does not paper over:** the wedge could recur at the armed pop *through the alias* (the trigger is the masked maintenance/write/PoC class, not the live restore) — pending T-438's decode | No offline gate can exclude it; it is the reason the alias still needs validation → critic → its own Tier-3 go | Power cycle; alias refuted as a fix (the design returns to analysis, not to a retry) |
| **E-4b TLBIMVA wrong MVA** (live VA instead of alias VA, or alias+4) | Alias TLB entry stale: the write faults or lands at the pre-alias PA | Fault spin (T-414) or wrong-PA write (F1) | Power cycle; no flash |
| **E-4c DCCMVAU wrong line** (live slot line instead of alias slot line) | Walker never sees the alias: the write faults | Fault spin | Power cycle; no flash |
| **E-4d PoC wrong MVA** (live VA instead of alias VA) | Line not cleaned (or a RO-region maintenance fault): CPU1/CPU0-live stale | Verify refuse (benign) or fault | Power cycle; no flash |
| **E-5 alias left live** (death after step 4, before step 8) | One 1 MiB section RW to CPU0 through a VA nothing uses; span torn/owner | RAM-only; L1 rebuilt next boot, stock refilled from NAND | Power cycle (battery pull). **No live entry was ever touched, so the "section left RW" is the alias section, not a Linux section** |
| **E-6 alias clear fails** (read-back ≠ 0) | Alias entry survives (F1 class) | Loud F1, abort all; never report OK | Power cycle; no flash |
| **E-7 CPU1 torn read mid-window** (F5) | Verify observes torn 451 B → parse/verify fail for that attempt only | Retry verify after the clear (per-verify `fread`) | No persistent effect |
| **E-8 eviction in the gap** (F7) | R40 evicted / 3 fragment loads → stock returns | Benign refuse at verify | Power cycle + re-prime |
| **E-9 wrong target idx/base** (base mutant) | 451 B written into the wrong 1 MiB section through the alias | Kernel panic / silent 1-page corruption (F1) | Power cycle clears RAM; pre-install, no NAND write |

## 9. Evidence (gates, counts, mutants)

```sh
.venv/bin/python3 scripts/patches/t439_alias_establishments.py   # 81 PASS, 0 FAIL
```

- **81/81 PASS, deterministic, hash-pinned** (L1 map `a3a49196…`, driver
  `90330acd…`, C′ image `2f583e99…`): the missing-range census, the
  alias/live slot arithmetic, the stock/alias field identity (both
  run-6 copies), the driver `l1_word_for` + `gonogo_table`/`gonogo_go`
  re-derivation, the t426 + run-6 log decodes, and the C′ MCR/barrier
  census (`DCCMVAU ×2`, `TLBIMVA ×2`, `DSB ×4`, `ISB ×2`, zero
  `DCCIMVAC`, zero `ICIALLUIS`) with the real-ISB words present.
- **Mutants that bite (address/base, per the standing gate):** alias idx
  → live slot (`0x7CF`, `0x400`); slot VA +4; base `idx+1` and
  `base=alias_idx`; every memory-type bit flip (TEX, S, C, B, XN, domain,
  nG, AF, AP1) per copy; both-markers / gate0-result1 / result∉{0,1} →
  AMBIGUOUS; RESTORE-A with `SMP=0` → NO-GO; ISB→ICIALLUIS
  (`0xF57FF06F` → `0xEE072F11`) breaks the census. A green count without
  these would prove nothing — they are the proof.
- **Script location deviation (recorded):** the task names
  `tests/t439-*`; the environment denied `tests/` writes for this role,
  so the script lives at `scripts/patches/t439_alias_establishments.py`
  (NON-DEPLOYABLE, header-labeled). It builds no payload and sends
  nothing.

## 10. NOTE (not a decision — the owner decides)

If the alias design is validated and reaches O-SEEN live, it makes the
owner's discriminating live round (remap+restore of the live entry with
no data write) **unnecessary for the alias route**: the alias route's
safety no longer depends on live-restore safety, and a discriminating
round that exercises a code path the alias design never uses would
license nothing the alias design needs. Two qualifications the owner
should weigh: (1) the discriminating round remains *scientifically*
live for T-438's mechanism question (why did restore wedge?) even if
the alias route abandons that path; (2) if the alias itself wedges
(R-4a), the discriminating round's datum is still undone and the alias
is refuted as a fix — the two live questions are **alternative**
spendings of a Tier-3 round, not substitutes for each other's proof.

## 11. Handoff

- **Result per establishment:** T439-1 PASS (scoped; any-boot PENDING
  the R0 alias-slot read); T439-2 PASS (construction); T439-3 FAIL as
  a visibility proof (PENDING P2); T439-4 PASS (table transitions) /
  INCONCLUSIVE (full sequence; R-4a residual).
- **Failure-mode table:** §8 (E1–E9; every row power-cycle recoverable,
  H13 never called, nothing flashed).
- **Single best next experiment (offline):** the independent
  validation of this design (fresh decoders, the §2 PENDING R0 read
  added to the driver spec, and an attack on R-4a: is there any held
  evidence that a cacheable-shareable RW alias + data write + PoC
  clean, as a class, is safe on this silicon — or is the answer
  necessarily a live round?), then the plan-critic, then the package
  to the owner. **No live work until that chain lands.**
- **What the validator should look at hardest:** (1) the §2 slot choice
  vs `L1[0]` (is VA `0x20000000` truly never live at any boot, and is
  the R0 read sufficient?); (2) the §3 AP-is-permission claim (does
  any ARM rule treat RO-vs-RW as a mismatched alias?); (3) the §5
  claim that go/no-go proves no write visibility (attack the
  NORMAL-row static inference and the missed-B false-GO); (4) R-4a
  (the §6 outside-envelope list — is anything on it actually *in*
  C′?).

*Offline, Tier 0. Report defects; do not fix. The lead owns canonical
grades and the Linear record. No Linear/Notion writes; no firmware bytes
changed; nothing executed on any camera; no `tools/h12/` or driver
edits; no payload bytes for deployment.*
