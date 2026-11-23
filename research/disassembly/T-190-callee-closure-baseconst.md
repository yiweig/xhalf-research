# T-190 — One-hop callee closure: base+const check for a chain address

**Task:** T-190 (Linear `XHF-343`). **Agent:** `disassembly-analyst`. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear `XHF-13`); offline,
read-only static analysis. No device, no hardware, no network, no emulation, no writes under
`firmware/`. **The UPD slice was not opened.** No T-189 file or script was read or touched.
Nothing here is promoted — the lead owns canonical grades.

**Question (one, falsifiable).** T-186 (`a90a154`) closed the mount-arm regions and the startup
closure but named one residual blind spot (N3): the **shared callees** of R1's calls and of
C1/C3/C7 were never censused for a **same-basic-block base+const construction** of a chain
address. Resolve:

* **(a)** run the CFG-aware resolver over the **one-hop callee closure** of
  R1 `[0x4001CDA8,0x4001CDFC)`, C1 `[0x4040771C,0x40407770)`,
  C3 `[0x4006A0E4,0x4006A194)`, C7 `[0x40407398,0x40407694)`, with **unknown entry states**;
* **(b)** re-derive the slice-wide base+const **co-occurrence candidate set** and filter it by
  **same-basic-block dominance**;
* **(c)** verdict **PASS-no-pointer-confirmed / PASS-pointer-found / INCONCLUSIVE**.

---

## 0. Outcome

**PASS-no-pointer-confirmed.**

* **(a)** The one-hop closure is **65 distinct control-flow link targets: 39 new functions, 2
  already censused by T-186 (`0x40041138` as a callee and `0x404077A8` = R2 as a tail target), and
  24 intra-function branch targets inside C3/C7** (which are covered by T-186's region census and
  are not re-derived here). Across the 39 new functions the resolver records **134 reachable
  stores**. **No store's value set contains any of the five targets** (`0x400DFE10`,
  `0x400DFD78`, `0x40207B60`, `0x400DEC84`, `0x40402574`); **no materialisation** and **no ALU
  result** in any of them equals a target. 34 of the 134 stores have a statically known value;
  the other 100 are TOP (runtime), which is the disclosed blind spot. The three pointer-like known
  values are `0xFFFFFFFF`, `0xFFFFFFFF` and `0x4067880C` — none a target.
* **(b)** Slice-wide: 425,847 static materialisation sites, 327,504 ADD/SUB/RSB sites,
  **718 co-occurrence candidates**, of which **597** have their ADD/SUB site inside an indexed
  function. **Zero survive the same-basic-block dominance filter.** The dominant candidate class
  is a spurious pairing of the in-chain host-entry pool word `0x400DFE58 = 0x400DFD78` with an
  unrelated `add …, #0`/`#0x98` site (624 of 718); the base at those sites is loaded from memory
  or is a runtime argument, not the pool value.
* **(c)** The mount arm's "cannot reach the pump by any in-image static form" claim now stands at
  T-185/T-186's evidence grade through the callee layer. The producers' chapter closes.

Three refinements to the input picture, none contradicting the sealed context:

1. **"R1's 11 calls" = 10 `BL` sites + 1 tail `B`.** R1 has ten `BL` instructions (nine distinct
   immediate targets, `0x40004064` called twice) and one tail transfer, `B 0x404077A8` at
   `0x4001CDF8` — eleven control transfers, ten call sites. The closure follows all eleven; the
   tail target is R2, already censused by T-186.
2. **The resolver had to be corrected for conditional PC writes.** T-186's `successors()` treats
   *any* `pop {…,pc}`/`bx`/`ldr pc` as terminal. A conditional form (`popeq {…,pc}`, `ldrls pc`,
   `bxne`) also falls through. Without that correction the callee `0x4000F458` would be truncated
   at its first `popeq` (`0x4000F46C`), losing 33 instructions and four of its five stores. With
   the correction the same instrument **reproduces T-186's nine region store counts exactly**
   (R1 0, R2 1, C1 3, C2 4, C3 6, C4 0, C5 0, C6 2, C7 15), so the callee numbers are comparable
   to the sealed census rather than produced by a different instrument.
3. **Two callees are inline-switch dispatchers whose Ghidra extents truncate at the table.**
   `0x400428C4` (record ends `0x400428E4`, table begins there; 5 entries) and `0x40124B74`
   (record ends `0x40124B88`; 18 entries) are recovered by recursive descent, and every case
   block is seeded in the resolver. This matters: `0x40124B74`'s case blocks contain three stores
   the bare index extent would have missed.

A near-miss worth recording: R1's callee `0x4001C918` writes `1` to `0x40E4AE5C` and reads
`0x40E4AE5D` (`ldrb r3,[r3,#0xD]`). That is the byte **adjacent to**, not equal to, the mount-arm
byte; it is not a pointer and it does not contradict T-185's sole-writer result for `0x40E4AE5D`.

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT` |
| Size | 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — **recomputed, matches** (script exits 2 on mismatch) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` — recomputed, matches |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash-pinned slice, A32 B/BL/BLX(imm) + LDR-literal + MOVW/MOVT primitives, branch arithmetic); Capstone 5.0.7 (second decoder, operand source, raw-word cross-checks); independent raw-mask store classifier and branch masks in the task script |
| Command | `python3 scripts/disassembly/t190_callee_closure_baseconst.py` → **272 PASS, 0 FAIL, exit 0** |
| Full store table | `python3 scripts/disassembly/t190_callee_closure_baseconst.py --stores` (Markdown, §11) |
| Reproduction | Deterministic: two runs produce byte-identical output (`diff` empty) |
| REA / Ghidra | Not used: the Ghidra provider is unconfigured (T-157/T-160/T-164/T-180/T-185/T-186). The input is a raw slice; bounded A32 decoders with independent mask/oracle controls are sufficient. Documented limitation, not a silent substitution. |

**Address convention.** `VA = 0x40000000 + file_offset` (`xhalf.VA_BASE`, **PROVISIONAL**; the
physical load address is UNKNOWN). Slice offset `= VA − 0x40000000`; container absolute offset
`= 0x8FE3D20 + slice offset`. Every range is **end-exclusive** `[start, end)`.

**Cited context (claim cards only; every word this report relies on is re-derived by the script):**
T-186 @ `a90a154` (R1/R2 extents, the 30-store closure, N3, the resolver and its controls);
T-185 @ `f477c6b` (launcher chain, byte==0-only, the five targets); T-176/T-180 (legs, scoping);
T-157/T-164 (arm split).

### Claim index

| ID | Claim | Verdict |
|---|---|---|
| T190-C0 | Provenance, hash pins, tool versions, end-exclusive ranges, determinism, mode/endianness control | **PASS** |
| T190-C1 | Input blocks: R1 = 10 `BL` sites (9 targets) + 1 tail `B`; C1 = 4 calls; C3 = 6 calls; C7 = 36 sites (23 targets); no indirect call in any input block | **PASS** |
| T190-C2 | One-hop closure = 65 distinct link targets (39 new functions, 2 already censused, 24 intra-function branch targets); derived extents in-slice, aligned, pairwise disjoint; the two switch dispatchers' tables recovered | **PASS** |
| T190-C3 | Resolver model (unknown entry states) and positive controls (a–h), including exact reproduction of T-186's nine region store counts | **PASS** |
| T190-C4 | 134 reachable stores in the 39 new callees; **0** store a chain address; 34 have a known value; the 3 pointer-like values are not targets | **PASS** |
| T190-C5 | No materialisation and no ALU result in any callee equals a chain target | **PASS** |
| T190-C6 | Slice-wide: 718 base+const co-occurrence candidates (597 in indexed code), **0** survive the same-basic-block dominance filter | **PASS** |
| T190-C7 | The only static materialisation of any target anywhere is the in-chain host-entry load `0x400DFE58` (T-186's qualification re-derived) | **PASS** |
| T190-C8 | Near-miss: `0x4001C918` writes `0x40E4AE5C` (adjacent byte) and reads `0x40E4AE5D`; not a pointer | **PASS** |
| T190-C9 | Fork verdict: **PASS-no-pointer-confirmed** (scoped) | **PASS** |

---

## 2. Method

### 2.1 One-hop call edges and extents (T190-C1, T190-C2)

Call edges are extracted from every aligned word of the four input blocks with raw A32 masks
(`bits27:25 == 0b101`, `cond != 0xF` for B/BL; `cond == 0xF` for BLX(imm)); the target is
recomputed with `xhalf.branch_target` (`va + 8 + sign_extend(imm24<<2[, H<<1])`). `BX`/`BLX`
register forms are counted separately.

Extents for every new callee are derived by **bounded recursive descent** from the entry, not
trusted from the index:

* follow fall-through, conditional and unconditional direct branches; `BL`/`BLX(imm)` fall
  through (calls return);
* `BLX(reg)` falls through; `BX reg`, unconditional `BX lr`/`pop {…,pc}`/`ldm {…,pc}`/`ldr pc`
  end a path; a *conditional* form of any of those also enqueues the fall-through;
* an inline switch dispatch `ldr pc,[pc,Rm,LSL #n]` reads up to 32 in-slice, aligned table
  entries starting at `pc+8` and enqueues them;
* `hi` = highest visited instruction `+4`; cap `0x1000` bytes per function.

If the Ghidra index has a record starting at the target, the derived extent is kept **only** when
it is at least the index extent; when it is longer, it is kept as-is only if the words at the
index end are in-slice code pointers into the derived region (the inline-table signature).
Otherwise the Ghidra end is used, which prevents a derived extent from running into a neighbour.
For the two dispatchers the table signature fires and the case blocks are included.

The 39 derived extents are asserted to be in-slice, 4-byte aligned and pairwise disjoint
(no double counting).

### 2.2 The resolver and its entry-state model (T190-C3)

CFG-aware abstract interpretation over each extent, as in T-186:

* **Entry state: every integer register is TOP.** No caller-derived values are injected — the
  question is what the callee itself constructs. The function entry and each recovered switch
  target are seeded separately, all registers TOP.
* Program-counter-relative literal loads are resolved to the pool word; every other memory read
  is TOP.
* Value domain: a finite set of 32-bit constants (≤ 8) or TOP. `MOV/MVN`, `MOVW/MOVT`, `ADR`,
  PC-relative `LDR`, and `ADD/SUB/RSB/AND/ORR/EOR/BIC/ADC/SBC/MUL` (immediate and shifted
  register) are propagated; `LSL/LSR/ASR/ROR` are evaluated on constants.
* `BL`/`BLX` clobber `r0–r3, r12, lr` to TOP. `POP`/`LDM` load TOP. Conditional instructions
  merge the old and would-be-new state, so a conditional write cannot hide a constant.
* Stores are classified by **raw A32 masks** (single, byte/half/dual, block/push, coprocessor,
  `STREX`, `SWP`, both addressing-mode families, with the `BFI/UXTB` and `LDRD/LDRSH` guards) and
  cross-checked against Capstone's memory-write set. Effective addresses are computed when the
  base is known (`arm_imm8_rot`, pre/post, multi-register offsets); `sp` is rendered `stack`.

Two corrections relative to T-186's resolver are deliberate and both can only **add** reachable
paths (they cannot manufacture a negative):

* conditional PC writes fall through (§0.2);
* switch-table targets are seeded as extra blocks.

The instrument's fidelity is shown by control (h): it reproduces T-186's nine region counts
exactly, and by the direct controls (a)–(g) in §4.

### 2.3 The same-basic-block filter (T190-C6)

Definitions, stated so the negative can be attacked:

* **Static materialisation site** `M`: an aligned instruction that writes a constant into a
  register — PC-relative `LDR` (any `Rt`), `MOV/MVN` immediate, `MOVW`+`MOVT` pair with the same
  `Rd` within a 16-word window, or `ADR` (`ADD/SUB` immediate with `Rn = PC`). Value `B`.
* **Arithmetic site** `A`: an aligned `ADD`, `SUB` or `RSB`, immediate or register-shifted form.
* **Co-occurrence candidate**: `A` and some `M` with the same source register such that
  `B + d`, `B − d` (or `d − B` for `RSB`) equals one of the five targets. `M` may be anywhere
  in the slice — this is the unfiltered set.
* **Same-basic-block candidate**: additionally, `M` is the **nearest defining write** of the
  source register walking backwards from `A`: no branch target, no control-flow instruction, no
  intervening non-materialising write, and no call clobber may occur in between; 64-instruction
  window. `mov rd,rm` is followed one level. A block boundary is any direct branch target, any
  `B/Bcond/BX/BLX/pop-pc/ldm-pc/ldr-pc`, or a function entry.
* Register-shifted `ADD/SUB` is evaluated when **both** operands have a dominating same-block
  constant.

The filter is target-directed, so an unrelated same-block base+const (for example the real
`0x4001CA04 ldr r5,=0x40ADD5D4 ; 0x4001CA0C add r4,r5,#0x4F`) is not a candidate unless its
result is a target; that pair is used as a positive control for `dominating_const` (§4).

---

## 3. (a) The one-hop callee closure

### 3.1 Closure membership

R1's ten call sites name nine distinct targets plus the R2 tail. C1 adds `0x40123AB8`,
`0x40123ADC`, `0x4006E474` (and C2 `0x40041138`, already censused). C3 adds `0x40069C94`,
`0x40069BC8`, `0x4007FFF0`, `0x4007FF14`, `0x40069C28` (and the shared `0x40004064`).

The closure is the union of the call and tail edges, kept separate so the composition is visible:

| Link class | Distinct targets | Notes |
|---|---:|---|
| `BL` / `BLX(imm)` (direct calls) | 39 | nine from R1, four from C1, six from C3, 23 from C7, less overlaps |
| unconditional `B` (tail transfers) | 7 | includes `0x404077A8` (R2), `0x4000CD00` |
| conditional `B` (intra-function branches) | 22 | 3 of these are also tail targets |
| **union** | **65** | 39 + 7 + 22 − 3 overlaps |

Of the 65, **39 are new functions** (38 distinct `BL` targets other than the already-censused
`0x40041138`, plus the tail-only `0x4000CD00`), **2 are already censused** (`0x40041138`, and
`0x404077A8` = R2), and **24 are intra-function branch targets** (4 inside C3, 20 inside C7).
The last group is not a callee and is not re-censused; it lies inside T-186's R1/C3/C7 extents.

C7 alone has 36 `BL` sites naming 23 distinct `BL` targets; two of those (`0x40004064`,
`0x40124B74`) are shared with R1/C3 and the other 21 are new. C7's `B` links separately name 20
distinct targets inside C7 itself; those are the intra-function branch targets excluded above.

| New callee | Extent (end-exclusive) | Recovered switch table | Stores |
|---|---|---|---:|
| `0x40004064` | `[0x40004064,0x40004090)` | — | 3 |
| `0x4000CD00` | `[0x4000CD00,0x4000CD40)` | — | 1 |
| `0x4000F458` | `[0x4000F458,0x4000F4F8)` | — | 5 |
| `0x4001C918` | `[0x4001C918,0x4001C990)` | — | 2 |
| `0x40041BE8` | `[0x40041BE8,0x40041C44)` | — | 7 |
| `0x40041C44` | `[0x40041C44,0x40041CA4)` | — | 2 |
| `0x40041D14` | `[0x40041D14,0x40041DA4)` | — | 4 |
| `0x40041F7C` | `[0x40041F7C,0x40042008)` | — | 7 |
| `0x400428C4` | `[0x400428C4,0x40042954)` | `0x400428E4`: 5 entries | 3 |
| `0x40043448` | `[0x40043448,0x4004344C)` | — | 0 |
| `0x4004344C` | `[0x4004344C,0x40043450)` | — | 0 |
| `0x40069BC8` | `[0x40069BC8,0x40069C20)` | — | 2 |
| `0x40069C28` | `[0x40069C28,0x40069C68)` | — | 2 |
| `0x40069C94` | `[0x40069C94,0x40069DE0)` | — | 14 |
| `0x4006E474` | `[0x4006E474,0x4006E494)` | — | 2 |
| `0x4007FF14` | `[0x4007FF14,0x4007FFEC)` | — | 4 |
| `0x4007FFF0` | `[0x4007FFF0,0x40080084)` | — | 7 |
| `0x40122460` | `[0x40122460,0x40122480)` | — | 1 |
| `0x40123AB8` | `[0x40123AB8,0x40123AD8)` | — | 3 |
| `0x40123ADC` | `[0x40123ADC,0x40123B0C)` | — | 2 |
| `0x40123D44` | `[0x40123D44,0x40123D54)` | — | 0 |
| `0x401247C0` | `[0x401247C0,0x401247CC)` | — | 0 |
| `0x401247D0` | `[0x401247D0,0x401247DC)` | — | 0 |
| `0x401247F0` | `[0x401247F0,0x401247F8)` | — | 0 |
| `0x40124A38` | `[0x40124A38,0x40124ACC)` | — | 4 |
| `0x40124B2C` | `[0x40124B2C,0x40124B44)` | — | 0 |
| `0x40124B48` | `[0x40124B48,0x40124B70)` | — | 0 |
| `0x40124B74` | `[0x40124B74,0x40124D7C)` | `0x40124B88`: 18 entries | 4 |
| `0x40124DC4` | `[0x40124DC4,0x40124E80)` | — | 1 |
| `0x40124E94` | `[0x40124E94,0x40124EE8)` | — | 1 |
| `0x40124EEC` | `[0x40124EEC,0x40124F34)` | — | 1 |
| `0x40124F3C` | `[0x40124F3C,0x4012506C)` | — | 12 |
| `0x401250EC` | `[0x401250EC,0x40125130)` | — | 2 |
| `0x401251B4` | `[0x401251B4,0x401251D8)` | — | 1 |
| `0x40125D98` | `[0x40125D98,0x40125DAC)` | — | 0 |
| `0x40159694` | `[0x40159694,0x4015970C)` | — | 1 |
| `0x4015B170` | `[0x4015B170,0x4015B3E4)` | — | 25 |
| `0x4038D764` | `[0x4038D764,0x4038D98C)` | — | 10 |
| `0x4067D3D8` | `[0x4067D3D8,0x4067D3E8)` | — | 1 |
| **total** | 39 functions | | **134** |

### 3.2 Store resolution

**134 reachable stores. Zero write a value whose set contains any of the five targets.**
34 stores have at least one statically known value; 100 are TOP because their values come from
memory or arguments. The three stores with a pointer-like known value:

| Callee | Store | Class | Destination | Value | Target? |
|---|---|---|---|---|---|
| `0x40069C94` | `0x40069CE8` | `str` | `0x40E63560` | `0xFFFFFFFF` | no |
| `0x40069C94` | `0x40069D14` | `strb` | `?` (post-indexed) | `0xFFFFFFFF` | no |
| `0x4067D3D8` | `0x4067D3E0` | `str` | `0x412C702C` | `0x4067880C` | no |

Everything else known is a small integer, a status flag (`0/1/2/3/4`), a constant
(`0x40000000`, `0xC00`), or a stack spill. The two largest store groups are `0x4015B170`
(25 stores of `0/1` to an absolute `0x40F12xxx` flag record) and `0x40069C94` (14 stores to a
`0x40E635xx` record). The full table is in §11.

### 3.3 Indirect control transfers inside the closure

These are the two-hop blind spots of this census and are named, not claimed away:

| Callee | Site | Kind |
|---|---|---|
| `0x4000F458` | `0x4000F4F0` | `blx r3`; `r3` is loaded from `[r2,#0x14]` at `0x4000F4DC` (runtime callback) |
| `0x4038D764` | `0x4038D81C`, `0x4038D8F8` | `blx` register |
| `0x400428C4` | `0x400428DC` | `ldrls pc,[pc,r3,lsl#2]` switch (5 targets recovered) |
| `0x40124B74` | `0x40124B80` | `ldrls pc,[pc,r0,lsl#2]` switch (18 targets recovered) |

None of the recovered switch targets stores a target; the three `blx` targets are runtime.

---

## 4. Positive controls (T190-C3)

| Control | Expected | Result |
|---|---|---|
| (a) `add r1,r4,#4` with `r4 = 0x40D650E4` | `0x40D650E8` | **PASS** |
| (b) gate store `0x4001D190` `strb r0,[r3,#0xD]`, `r3 = 0x40E4AE50` | address `0x40E4AE5D` | **PASS** |
| (c) synthetic `ldr r0,=0x400DF000 ; add r0,r0,#0xE10` | flagged `0x400DFE10` | **PASS** |
| (d) synthetic `movw/movt 0x400DFE10` | recorded | **PASS** |
| (e) synthetic `0x400DF000 + 0x10` | **not** flagged | **PASS** |
| (f) separated `movw`/`movt` pair (one instruction between) | combined | **PASS** |
| (g) real store in the closure `0x4067D3E0` | `[0x412C702C] = 0x4067880C` | **PASS** |
| (h) corrected resolver reproduces T-186's nine regions | 0,1,3,4,6,0,0,2,15 | **PASS** |

Filter controls:

| Control | Expected | Result |
|---|---|---|
| `dominating_const` recovers `0x400DF000` at the synthetic add site | `0x400DF000` | **PASS** |
| a `B` between materialisation and use breaks dominance | `None` | **PASS** |
| real code `0x4001CA04 ldr r5,=0x40ADD5D4` dominates `0x4001CA0C add r4,r5,#0x4F` | `0x40ADD5D4` | **PASS** |
| that real same-block result `0x40ADD623` is not a target | not a target | **PASS** |
| real `0x4000F4C8 addne ip,ip,#0x40000000` decodes as expected | `0x128CC101` | **PASS** |

Control (c) is the load-bearing one: the same resolver that reports zero over the closure **does**
flag a base+const construction of a chain address when one exists. Control (h) shows the
instrument has not drifted from T-186 on already-censused code.

---

## 5. (b) Slice-wide base+const co-occurrence, same-block filter

| Stage | Count |
|---|---:|
| Static materialisation sites (all forms, slice-wide, incl. data words) | 425,847 |
| ADD/SUB/RSB sites (immediate and register-shifted) | 327,504 |
| Co-occurrence candidates (base materialised anywhere, same source register) | **718** |
| … of which the ADD/SUB site is inside an indexed function extent | **597** |
| **Surviving the same-basic-block dominance filter** | **0** |

Candidate breakdown by target / required base / materialisation *site* (top pairs):

| Target | Required base | Materialisation site | Count |
|---|---|---|---|
| `0x400DFD78` | `0x400DFD78` | `0x400DFE58` (in-chain pool) | 624 |
| `0x40207B60` | `0x40207B6C` | `0x40220750` | 55 |
| `0x400DFE10` | `0x400DFD78` | `0x400DFE58` | 9 |
| `0x400DFD78` | `0x400DFBF8` | `0x400DFCCC` | 9 |
| `0x400DFE10` | `0x400E0570` | `0x4018EB58` / `0x4018EB90` | 5 + 5 |
| `0x40207B60` | `0x40208B60` | `0x40213164` | 3 |
| `0x400DEC84` | `0x400BC484` | `0x400BC5E8` | 3 |

The 624-case majority is exactly the false positive the filter exists to remove: an unrelated
`add …, #0` (or `#0x98`) site paired with the single in-chain materialisation of `0x400DFD78`.
At those sites the base register's nearest defining write is not a constant — a memory load, a
runtime argument, or a non-materialising arithmetic result — so the pool value does not dominate.
For example `0x40001A98 add r3,r2,#0x98` has `r2` loaded from `[sb]` at `0x40001A80`;
`0x40003F48` is reached with `r2` as an argument; `0x400E3270` reads `r2` from the stack. No
candidate survives the block check.

The direct-materialisation census (T190-C7) independently re-derives T-186's qualification: the
**only** static materialisation of any target in the slice is `0x400DFE58 = 0x400DFD78`, the
launcher's own in-chain pool load. The raw-dword census is the same: one occurrence of the host
entry at `0x400DFE80`, zero for the other four.

---

## 6. Verdict (T190-C9)

**PASS-no-pointer-confirmed.**

Within the one-hop callee closure of R1, C1, C3 and C7 — with unknown entry states, switch cases
recovered, and both direct and base+const forms censused — no store, materialisation, arithmetic
result or same-basic-block construction resolves to any of the five chain addresses. Combined with
T-186's region census and T-185's chain resolution, the mount arm's "cannot reach the pump by any
in-image static form" claim now holds through the shared-callee layer.

* No store in the closure stores `0x400DFE10`, `0x400DFD78`, `0x40207B60`, `0x400DEC84` or
  `0x40402574`.
* The mechanism of the original blind spot (a computed pointer stored into a registration table)
  is instantiated elsewhere in the closure — `0x4067D3D8` stores the in-image pointer
  `0x4067880C` into `0x412C702C` — and it resolves off-chain. The negative is not vacuous absence
  of the pattern; the pattern exists and was resolved. (`0x4067880C` is not claimed to be code
  here; it is not one of the five targets.)

---

## 7. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | No one-hop callee store writes a chain address | 134 reachable stores, all A32 store classes, raw-mask classifier cross-checked against Capstone; unknown entry states | a value whose source is runtime memory/argument (100 of 134 stores are TOP); **two-hop** callees; the 3 `blx reg` sites; DMA/agents; other images |
| N2 | No one-hop callee materialises a target | every decoded instruction in the 39 extents including recovered switch cases | materialisation inside a two-hop callee; a runtime table entry not decoded as an instruction |
| N3 | No same-basic-block base+const construction of a target exists slice-wide | 718 target-directed candidates; `dominating_const` requires a dominating materialisation with no intervening write/branch/call clobber | a base loaded from memory (`ldr rX,[…]`), a MOV chain deeper than 3, a register-shifted addend that is not a constant, Thumb/T32 decoding, computed `pc` writes |
| N4 | Extents are complete for the 39 callees | recursive descent, switch tables to 32 entries, 0x1000-byte cap; 36 of the 39 have an index record and each derived extent contains it (3 are unindexed) | blocks reachable only via a computed non-table PC write; a table longer than 32 entries |
| N5 | No static materialisation of a target anywhere | LDR-literal, MOV/MVN, MOVW/MOVT (16-word window), ADR; re-derives T-186 C6 | a target split across two words or built by a form not listed |
| N6 | Raw dword occurrences are zero (except the host entry's own pool) | byte-aligned dword search at every offset | encoded/compressed forms; other images |

**Runtime facts deliberately not claimed:** that the mount arm executes; that any callee runs;
that a TOP store value is not a target at runtime; that the switch or `blx` targets are ever
taken; that the pump receives a message. All findings are static and scoped to the APP slice.

**What the negative does *not* rule out:** a chain address produced by a two-hop callee, loaded
from a runtime-populated table, or delivered through DMA. Those are named gaps, not silent
assumptions.

---

## 8. Alternatives considered

1. **"The 624 `#0`/`#0x98` candidates are real constructions."** No: at each site the base
   register's nearest defining write is not a constant; the `0x400DFD78` value exists only at the
   in-chain pool `0x400DFE58`, which does not dominate any of those sites. This is the precise
   false-positive class T-186 §10 asked to filter.
2. **"A callee could load a chain pointer from a static table."** Static tables are covered by
   the raw-dword census (zero except the host entry's own pool) and by the LDR-literal
   materialisation census.
3. **"The switch cases would hide a store."** They were recovered and seeded; `0x40124B74`'s
   cases do contain three stores, all flag bytes; none is a target.
4. **"The conditional-return correction could change T-186's regions."** It does not: the
   corrected resolver reproduces all nine counts (control (h)), so the callee negative and the
   sealed census are measured by the same instrument.
5. **"`0x4001C918` writes the arm byte."** It writes `0x40E4AE5C`, the adjacent byte, and only
   *reads* `0x40E4AE5D`; T-185's sole-writer result is unaffected.

---

## 9. Single best next experiment

**Question:** can the three `blx reg` sites inside the one-hop closure invoke a code pointer whose
value is a chain address?

**Method (offline, bounded, ~1 h):** for `0x4000F4F0` (`0x4000F458`) and `0x4038D81C` /
`0x4038D8F8` (`0x4038D764`), run the same resolver with caller-derived entry states, resolve the
called register to its dominating definition (register, stack slot, or table), and if it is a
static table, resolve the table entries. Report each site as DIRECT / INDIRECT-RESOLVED /
UNKNOWN. Then, and only if those resolve, extend the closure to the two-hop callees of the 39.

**Why it is the smallest decisive step:** every direct and base+const form examined here inside
the one-hop closure is now exhausted; these five indirect transfers (three `blx`, two switch
tables, the latter already resolved) are the only remaining intra-closure control-flow edges. A
static resolution either names a store or closes the layer; a runtime source is a clean, named
stop condition rather than an open-ended two-hop crawl.

**Stop condition:** PASS (no resolved pointer is a target) / PASS-pointer-found (name the store
and its reachability) / INCONCLUSIVE (the pointer source is runtime — name it).

---

## 10. Reproduction

```sh
python3 scripts/disassembly/t190_callee_closure_baseconst.py           # 272 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t190_callee_closure_baseconst.py -v        # + per-callee closures
python3 scripts/disassembly/t190_callee_closure_baseconst.py --stores  # + full store table
```

The script re-hashes the slice and index before the first query (hard exit 2 on mismatch), writes
nothing, and is deterministic (two runs diff empty).

---

## 11. Full one-hop store census (134 stores)

| 0x40004064 | 0x40004064 | push | stack | r0=TOP r1=TOP r2=TOP r3=TOP | no |
| 0x40004064 | 0x40004068 | push | stack | r0=TOP r1=TOP r2=TOP r14=TOP | no |
| 0x40004064 | 0x4000407C | str | stack | r3=TOP | no |
| 0x4000CD00 | 0x4000CD00 | push | stack | r3=TOP r4=TOP r5=TOP r14=TOP | no |
| 0x4000F458 | 0x4000F458 | push | stack | r3=TOP r4=TOP r5=TOP r14=TOP | no |
| 0x4000F458 | 0x4000F494 | str | ? | r3=TOP | no |
| 0x4000F458 | 0x4000F4D8 | str | 0x40E4919C | r3=TOP | no |
| 0x4000F458 | 0x4000F4E0 | str | 0x40E491A0 | r12=TOP | no |
| 0x4000F458 | 0x4000F4E8 | str | 0x40E49198 | r1=TOP | no |
| 0x4001C918 | 0x4001C918 | push | stack | r3=TOP r14=TOP | no |
| 0x4001C918 | 0x4001C968 | strb | 0x40E4AE5C | r2=0x00000001 | no |
| 0x40041BE8 | 0x40041BE8 | push | stack | r0=TOP r1=TOP r2=TOP r14=TOP | no |
| 0x40041BE8 | 0x40041BF4 | strb | stack | r0=TOP | no |
| 0x40041BE8 | 0x40041BF8 | strb | stack | r2=TOP | no |
| 0x40041BE8 | 0x40041C04 | strh | stack | r3=0x00000000 | no |
| 0x40041BE8 | 0x40041C08 | strb | stack | r2=TOP | no |
| 0x40041BE8 | 0x40041C0C | strb | stack | r0=TOP | no |
| 0x40041BE8 | 0x40041C24 | strb | stack | r2=TOP | no |
| 0x40041C44 | 0x40041C44 | push | stack | r0=TOP r1=TOP r2=TOP r4=TOP r5=TOP r14=TOP | no |
| 0x40041C44 | 0x40041C94 | str | ? | r3=TOP | no |
| 0x40041D14 | 0x40041D14 | push | stack | r4=TOP r14=TOP | no |
| 0x40041D14 | 0x40041D5C | str | stack | r1=TOP | no |
| 0x40041D14 | 0x40041D80 | str | stack | r1=TOP | no |
| 0x40041D14 | 0x40041D90 | str | ? | r4=TOP | no |
| 0x40041F7C | 0x40041F7C | push | stack | r3=TOP r4=TOP r5=TOP r14=TOP | no |
| 0x40041F7C | 0x40041F9C | strh | ? | r1=TOP | no |
| 0x40041F7C | 0x40041FA8 | strh | ? | r1=TOP | no |
| 0x40041F7C | 0x40041FB4 | strh | ? | r1=TOP | no |
| 0x40041F7C | 0x40041FC0 | strh | ? | r1=TOP | no |
| 0x40041F7C | 0x40041FD0 | strh | ? | r3=TOP | no |
| 0x40041F7C | 0x40041FD4 | strh | ? | r1=TOP | no |
| 0x400428C4 | 0x400428C4 | push | stack | r0=TOP r1=TOP r2=TOP r3=TOP | no |
| 0x400428C4 | 0x400428C8 | push | stack | r0=TOP r1=TOP r4=TOP r14=TOP | no |
| 0x400428C4 | 0x400428D4 | str | stack | r2=TOP | no |
| 0x40069BC8 | 0x40069BC8 | push | stack | r4=TOP r14=TOP | no |
| 0x40069BC8 | 0x40069C04 | strb | 0x40E63558 | r1=TOP | no |
| 0x40069C28 | 0x40069C28 | push | stack | r4=TOP r14=TOP | no |
| 0x40069C28 | 0x40069C48 | strb | 0x40E63558 | r1=TOP | no |
| 0x40069C94 | 0x40069C94 | push | stack | r0=TOP r1=TOP r4=TOP r5=TOP r6=TOP r14=TOP | no |
| 0x40069C94 | 0x40069CE8 | str | 0x40E63560 | r5=0xFFFFFFFF | no |
| 0x40069C94 | 0x40069CFC | str | 0x40E63564 | r0=TOP | no |
| 0x40069C94 | 0x40069D14 | strb | ? | r12=0xFFFFFFFF | no |
| 0x40069C94 | 0x40069D24 | strb | ? | r1=TOP | no |
| 0x40069C94 | 0x40069D3C | str | 0x40E63554 | r0=TOP | no |
| 0x40069C94 | 0x40069D58 | str | 0x40E63550 | r0=TOP | no |
| 0x40069C94 | 0x40069D60 | str | stack | r5=0x00000000 | no |
| 0x40069C94 | 0x40069D80 | str | 0x40E6355C | r0=TOP | no |
| 0x40069C94 | 0x40069D8C | str | stack | r3=0x00000C00 | no |
| 0x40069C94 | 0x40069DAC | str | 0x40E63560 | r0=TOP | no |
| 0x40069C94 | 0x40069DBC | str | 0x40E6355C | r6=TOP | no |
| 0x40069C94 | 0x40069DC8 | str | 0x40E63550 | r6=TOP | no |
| 0x40069C94 | 0x40069DD4 | str | 0x40E63554 | r6=TOP | no |
| 0x4006E474 | 0x4006E474 | push | stack | r4=TOP r14=TOP | no |
| 0x4006E474 | 0x4006E484 | str | ? | r0=TOP | no |
| 0x4007FF14 | 0x4007FF14 | push | stack | r4=TOP r5=TOP r6=TOP r7=TOP r8=TOP r14=TOP | no |
| 0x4007FF14 | 0x4007FF64 | str | ? | r3=TOP | no |
| 0x4007FF14 | 0x4007FF68 | str | ? | r2=TOP | no |
| 0x4007FF14 | 0x4007FFC4 | str | ? | r7=TOP | no |
| 0x4007FFF0 | 0x4007FFF0 | push | stack | r3=TOP r4=TOP r5=TOP r14=TOP | no |
| 0x4007FFF0 | 0x40080018 | str | ? | r3=0x00000000 | no |
| 0x4007FFF0 | 0x4008001C | str | ? | r3=0x00000000 | no |
| 0x4007FFF0 | 0x40080048 | str | ? | r1=TOP | no |
| 0x4007FFF0 | 0x4008005C | str | ? | r2=TOP | no |
| 0x4007FFF0 | 0x40080068 | str | ? | r12=TOP | no |
| 0x4007FFF0 | 0x40080070 | str | ? | r3=TOP | no |
| 0x40122460 | 0x40122460 | push | stack | r3=TOP r14=TOP | no |
| 0x40123AB8 | 0x40123AC4 | str | 0x40EBA2A4 | r2=TOP | no |
| 0x40123AB8 | 0x40123AC8 | str | 0x40ECA2A4 | r2=TOP | no |
| 0x40123AB8 | 0x40123AD0 | strh | 0x40E7A2A6 | r0=TOP | no |
| 0x40123ADC | 0x40123B00 | str | 0x40EBA2A4 | r0=TOP | no |
| 0x40123ADC | 0x40123B04 | str | 0x40EBA2A4 | r2=TOP | no |
| 0x40124A38 | 0x40124A38 | push | stack | r0=TOP r1=TOP r4=TOP r5=TOP r6=TOP r14=TOP | no |
| 0x40124A38 | 0x40124A44 | strb | ? | r4=0x00000000 | no |
| 0x40124A38 | 0x40124A88 | strb | 0x40E7AE40 | r4=0x00000000 | no |
| 0x40124A38 | 0x40124AC0 | strb | 0x40E7AE40 | r3={0x00000002,0x00000003,0x00000004} | no |
| 0x40124B74 | 0x40124B74 | push | stack | r0=TOP r1=TOP r2=TOP r4=TOP r5=TOP r6=TOP r7=TOP r14=TOP | no |
| 0x40124B74 | 0x40124BE0 | strb | 0x40E7AE41 | r4=0x00000000 | no |
| 0x40124B74 | 0x40124C00 | strb | 0x40E7AE41 | r2=0x00000001 | no |
| 0x40124B74 | 0x40124D5C | strb | stack | r3=TOP | no |
| 0x40124DC4 | 0x40124DC4 | push | stack | r0=TOP r1=TOP r4=TOP r14=TOP | no |
| 0x40124E94 | 0x40124E94 | push | stack | r4=TOP r14=TOP | no |
| 0x40124EEC | 0x40124EF0 | push | stack | r3=TOP r14=TOP | no |
| 0x40124F3C | 0x40124F3C | push | stack | r4=TOP r5=TOP r6=TOP r14=TOP | no |
| 0x40124F3C | 0x40124F54 | strh | ? | r0=TOP | no |
| 0x40124F3C | 0x40124F74 | strb | 0x40E7AE46 | r3=0x00000000 | no |
| 0x40124F3C | 0x40124F94 | strb | 0x40E7AE46 | r5=0x00000000 | no |
| 0x40124F3C | 0x40124FC4 | strb | 0x40E7AE46 | r3=0x00000000 | no |
| 0x40124F3C | 0x40124FD8 | strb | 0x40E7AE47 | r3=TOP | no |
| 0x40124F3C | 0x40124FE8 | strb | 0x40E7AE46 | r0=TOP | no |
| 0x40124F3C | 0x40125008 | strb | 0x40E7AE46 | r6=0x00000000 | no |
| 0x40124F3C | 0x40125020 | strb | 0x40E7AE46 | r6=0x00000000 | no |
| 0x40124F3C | 0x40125030 | strb | 0x40E7AE46 | r6=0x00000000 | no |
| 0x40124F3C | 0x40125040 | strb | 0x40E7AE46 | r6=0x00000000 | no |
| 0x40124F3C | 0x4012505C | strh | ? | r6=0x00000000 | no |
| 0x401250EC | 0x401250EC | push | stack | r0=TOP r1=TOP r2=TOP r4=TOP r5=TOP r14=TOP | no |
| 0x401250EC | 0x401250FC | strb | ? | r4=0x00000000 | no |
| 0x401251B4 | 0x401251B4 | push | stack | r3=TOP r14=TOP | no |
| 0x40159694 | 0x40159698 | push | stack | r4=TOP r14=TOP | no |
| 0x4015B170 | 0x4015B170 | push | stack | r3=TOP r4=TOP r5=TOP r14=TOP | no |
| 0x4015B170 | 0x4015B1A8 | str | 0x40F12AD8 | r1=TOP | no |
| 0x4015B170 | 0x4015B1BC | str | 0x40F12AD8 | r3=0x00000001 | no |
| 0x4015B170 | 0x4015B1CC | str | 0x40F12AE4 | r0=TOP | no |
| 0x4015B170 | 0x4015B218 | str | 0x40F12AE4 | r0=TOP | no |
| 0x4015B170 | 0x4015B230 | strb | 0x40F12BA0 | r0=TOP | no |
| 0x4015B170 | 0x4015B254 | str | 0x40F12B2C | r3=TOP | no |
| 0x4015B170 | 0x4015B26C | strb | 0x40F12BA1 | r0=TOP | no |
| 0x4015B170 | 0x4015B270 | str | 0x40F12B2C | r3=0x00000001 | no |
| 0x4015B170 | 0x4015B28C | strb | 0x40F12BA1 | r3=TOP | no |
| 0x4015B170 | 0x4015B2AC | str | 0x40F12B48 | r2=TOP | no |
| 0x4015B170 | 0x4015B2C4 | str | 0x40F12B48 | r2=0x00000001 | no |
| 0x4015B170 | 0x4015B2C8 | strb | 0x40F12BA2 | r0=TOP | no |
| 0x4015B170 | 0x4015B2DC | strb | 0x40F12BA2 | r2=TOP | no |
| 0x4015B170 | 0x4015B2FC | str | 0x40F12B64 | r2=TOP | no |
| 0x4015B170 | 0x4015B314 | str | 0x40F12B64 | r2=0x00000001 | no |
| 0x4015B170 | 0x4015B318 | strb | 0x40F12BA3 | r0=TOP | no |
| 0x4015B170 | 0x4015B32C | strb | 0x40F12BA3 | r2=TOP | no |
| 0x4015B170 | 0x4015B34C | str | 0x40F12B80 | r2=TOP | no |
| 0x4015B170 | 0x4015B364 | str | 0x40F12B80 | r2=0x00000001 | no |
| 0x4015B170 | 0x4015B368 | strb | 0x40F12BA4 | r0=TOP | no |
| 0x4015B170 | 0x4015B37C | strb | 0x40F12BA4 | r2=TOP | no |
| 0x4015B170 | 0x4015B39C | str | 0x40F12B10 | r2=TOP | no |
| 0x4015B170 | 0x4015B3B4 | str | 0x40F12B10 | r2=0x00000001 | no |
| 0x4015B170 | 0x4015B3B8 | strb | 0x40F12BA5 | r0=TOP | no |
| 0x4038D764 | 0x4038D764 | push | stack | r4=TOP r5=TOP r6=TOP r7=TOP r8=TOP r9=TOP r10=TOP r14=TOP | no |
| 0x4038D764 | 0x4038D7D0 | strb | 0x4138E5C9 | r4=TOP | no |
| 0x4038D764 | 0x4038D84C | str | 0x4138E5D0 | r0=TOP | no |
| 0x4038D764 | 0x4038D850 | strb | 0x4138E5D4 | r5=0x00000001 | no |
| 0x4038D764 | 0x4038D868 | strb | 0x4138E5C8 | r5=0x00000001 | no |
| 0x4038D764 | 0x4038D86C | str | 0x40E4E820 | r0=TOP | no |
| 0x4038D764 | 0x4038D898 | strb | 0x4138E5D4 | r4=TOP | no |
| 0x4038D764 | 0x4038D924 | strb | 0x4138E5C9 | r3=0x00000000 | no |
| 0x4038D764 | 0x4038D964 | str | 0x40E4E820 | r4=0x00000000 | no |
| 0x4038D764 | 0x4038D978 | strb | 0x4138E5C8 | r4=0x00000000 | no |
| 0x4067D3D8 | 0x4067D3E0 | str | 0x412C702C | r2=0x4067880C | no |

---

## 12. Explicit non-claims

This report does not establish that a retail device takes the mount arm, that any callee executes,
that any TOP store value is not a chain address at runtime, that a switch or `blx` target is
taken, that the pump receives or dispatches a message, or anything about the UPD, Linux or other
images. It closes the **one-hop static callee layer** of N3 only. No canonical grade is changed
here — the lead promotes after independent validation.

## 13. Validator focus

1. Re-derive R1's ten `BL` sites and the tail `B`; confirm nine distinct targets and the
   "11 control transfers" reconciliation.
2. Re-derive the 39 extents, in particular the two switch tables (`0x400428E4`, 5 entries;
   `0x40124B88`, 18 entries) and the `popeq`/`blx reg` fall-through correction.
3. Re-run controls (c), (g) and (h); confirm the corrected resolver reproduces T-186's
   `0,1,3,4,6,0,0,2,15`.
4. Re-derive the 718 → 597 → 0 candidate funnel, and check that `0x40001A98`, `0x40003F48` and
   `0x400E3270` are rejected for the stated reason (base from memory/argument).
5. Check the scoping of N1–N6 and that the two-hop and `blx` gaps are disclosed, not claimed
   away.
