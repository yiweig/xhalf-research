# T-438 — The run-5/run-6 wedge execution diff: restoring the live L1 entry vs leaving it remapped

**Task:** T-438 (Linear `XHF-682`, under the route issue `XHF-652`).
**Role:** `disassembly-analyst`. **Date:** 2026-12-16.
**Mode:** offline, read-only, static, decoder-only. **No payload executed, no camera/USB/flash work, no Linear writes, no input modified, no firmware bytes committed.** Payload binaries stay git-ignored; this report carries offsets, words and hashes only. Address model: image-local `BASE = 0x40E4EF10` (the layout-B `CODE_VA`), `VA = BASE + offset`; every range is end-exclusive `[start, end)`.

**Owner's direction carried (2026-12-16):** (1) the "armed pop" correlate does not discriminate (every read/sweep round arms `CODE_VA` in `0x124A` and pops it; P1/P2/S1 all did) — **dropped**; (2) the split to analyze is **same PAGE target `0x7cf34000`, both boots**: run-5 P1 = remap live entry → write 336 B → **no restore** → completed (the camera kept serving 0x1008s through the next gadget phase); run-5 P2 = write 115 B → **restore the live entry** → hung (LED solid red); run-6 S1 = remap → write 336 B → **restore the live entry** → hung (LED solid green); common factor of both hangs = **restoring a live, in-use L1 entry (plus its maintenance)**, not ISB and not the inter-round state; n=3 → cap at **PROVISIONAL**; (3) contrast with C′ (nine clean rounds, same `0x124A` slot, masked; mapped and restored the **unused** `L1[0]`, never modified a live mapping).
*(Decoded byte note on the direction's P1/P2 "write" shorthand: the frozen P1 payload's two copy loops write 336 B from PLACE **and** 115 B from OUT spare = **451 B total** into PA `0x7CF34000`, then clean; the frozen P2 performs the **451-B memcmp** (336 + 115, reads only) and the restore; P2 writes no PEM data. This is confirmed from the bytes in §2.2/§A.1–A.2 and matches T-436b §8.1.)*

**Script (deliverable):** `scripts/disassembly/t438_decode.py` — SHA-256 `462eb02cda805bf5fada140a7bc3d503ea7a4339ef786b3e812778e790895c01`.
*Path note:* the task asked for `tests/t438-decode.py`; this agent's edit scope (`.opencode/agents/disassembly-analyst.md`) permits only `research/disassembly/*` and `scripts/disassembly/*`, so the deterministic test lives at `scripts/disassembly/t438_decode.py` (same content, `--self-test` supported). It was not written into `tests/`; the lead can copy it there if the `tests/` scope is intended.

```sh
.venv/bin/python3 scripts/disassembly/t438_decode.py             # 396 checks, 0 FAIL (exit 0)
.venv/bin/python3 scripts/disassembly/t438_decode.py --self-test # 5/5 mutants caught (exit 0)
```

Deterministic (two runs byte-identical); prints the full independent decode, the CP15 census, the owner's maintenance gate, the diff, the Q2 log/driver reconstruction and the Q3 contrast; hash-gates every input and fails closed.

---

## 0. Answers at a glance

| Q | Question | Result | Grade |
|---|---|---|---|
| **Q1** | The byte diff: complete decoded sequences of P1, P2, S1, C′; every CP15 op from its exact fields; the post-restore-STR diff vs P1 | **PASS** | CONFIRMED (static bytes; raw-field decoder + capstone + xhalf cross-check) |
| **Q2** | Op-by-op log/driver reconstruction of run-5 P1/P2 and run-6 S1; which op completed/timed out; did S1 complete? | **PASS** (reconstruction); sub-question **INCONCLUSIVE/UNKNOWN** (no status/counter readback) | CONFIRMED from the committed log + pinned drivers; the premise "timeout landed on the round-exit RESTORE+VERIFY" is **corrected**: the first timeout is the armed **payload pop**; the round-exit restore is the second timeout, in the `finally` |
| **Q3** | C′-vs-S1 contrast; what C′ executed after its own restore STR and survived nine times | **PASS** | CONFIRMED (decode + logs); nine clean rounds on the **unused** `L1[0]` |
| **Q4** | Grade the owner's hypothesis: "restoring a live, in-use L1 entry (plus its maintenance) is the wedge correlate"; LED red/green | **PROVISIONAL** — consistent with / not refuted; not CONFIRMED; causal mechanism **UNKNOWN** | **PROVISIONAL (n=3)**; the red/green LED is not mapped to any decoded state by the bytes (decoded P2-vs-S1 tail differences exist; LED semantics UNKNOWN) |

**Answers in plain terms.**
- The completing P1 **also** executed the same five maintenance op **classes** after its own live-slot STR (`DCCMVAU → DSB → TLBIMVA → DSB → ICIALLUIS`) and survived. What P2 and S1 have after their **restore** STR that P1 never had: (1) the live-slot STR writes the **stock RO word** (`0x7CF1D406` from `REQ+8`) — a RW→RO flip (P1 wrote the RW remap word `0x7CF15406`); (2) the maintenance quintet runs again **on the restored RO entry**; (3) a **post-maintenance L1-slot read-back + compare** (P2 `0x160..0x170`, S1 `0x164..0x170`) — P1's only slot read is pre-remap at `0x0c8`; (4) in S1 only, the final maintenance op is **ISB** (`MCR c7,c5,4`) instead of ICIALLUIS (`MCR c7,c1,0`), and the maintenance is entered via `adr lr` + `b` + `bx lr`; (5) in P2 only, a verdict-word load/branch at `0x148..0x150`. The maintenance MVA operand also differs: P2 `0x7CF34000` (page base), P1/S1 `0x7CF00000` (section base).
- **No post-restore payload instruction addresses section `0x7cf`**; the payload accesses only OUT/REQ (`0x40e…`) and the L1 slot (`0x3f0…`). After the tail (`ldr pc → 0x4005B8C4`) the APP's `0x1008` handler continues with the entry restored to RO (P1 left it RW). Where the spin actually happened after/tail is **not derivable from these bytes**.
- **The frozen defect is reproduced**: P1 `@0x108`, `@0x180` and P2 `@0x144` carry word `EE072F11` = `MCR p15,0,r2,c7,c1,0` = **ICIALLUIS**, not ISB; the rebuilt S1 `@0x18c` carries `EE072F95` = `MCR p15,0,r2,c7,c5,4` = **ISB**. The script's structural gate **fails P1/P2** and **passes S1/C′**; a self-test mutant that turns S1's ISB into ICIALLUIS is caught.
- **C′ executed the same maintenance class sequence after its restore STR** (`DCCMVAU → DSB → TLBIMVA → DSB → ISB`, then read-back `L1[0]`, compare, status/CPSR restore/tail) and survived **9/9** rounds — but on the **unused** `L1[0]` (0 → `0x3F006001` → 0), with hint-encoded DSB/ISB (`F57FF04F`/`F57FF06F`) and MVA 0, never touching a live mapping.
- **Run-6 timeout location (Q2 correction).** The traceback ends in `t437_session_driver.py` line **782** (`warm_pop` → `io.cmd_data(0x1008, [chosen])`) called from line **507** (`if not warm_pop(io, chosen):` **after** `arm(CODE_VA)` at line **505**). The logged `RESTORE+VERIFY: ERROR` (log line 438) is the `finally`'s restore attempt at line **531** after that pop timed out; its own `read16` also timed out. So the **armed S1 payload pop never returned**; whether the S1 payload itself reached its restore/tail before the wedge is **UNKNOWN** (the status read at line 511 was never reached; no counter/status readback exists). Same shape in run 5: first timeout line **408** (after `arm(CODE_VA)` line 406), `finally` restore line **432** logged ERROR at line 441.

---

## 1. Inputs, hashes, method

All inputs hash-verified in the script before any decoding (fail-closed on mismatch):

| Input | Size / SHA-256 |
|---|---|
| `build/payloads/t433_swap_p1.bin` (P1, run-5) | 472 B — `60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed` |
| `build/payloads/t433_swap_p2.bin` (P2, run-5) | 472 B — `66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4` |
| `build/payloads/t437_slice.bin` (S1, run-6) | 468 B — `0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0` |
| `build/payloads/t437_verify.bin` (context) | 316 B — `1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda` |
| `scripts/patches/t433_session_driver.py` (run-5) | `13f423f03d4e51d8c9e9d53ebe1b3cbb7afcfa8ffd55fad4838f7cbf3323dac1` |
| `scripts/patches/t437_session_driver.py` (run-6) | `90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152` |
| `research/sessions/logs/t433-session-2026-12-16-r5.log` | `493426c8a479b99a7a6412f09383b3e0503a3c50028b3ddf8cdd477cafe80e1f` |
| `research/sessions/logs/t437-session-2026-12-16.log` (committed `e9974fc`) | `daafd89a08620bcb57f61a02b70d99b35ac69e14e66d2638104dea427fc679fe` |
| `tools/h12/sidc-payload.py` (C′ image constants; pinned in log line 24) | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` |
| `scripts/disassembly/t289_cprime_image.py` | `4f78e3ce14b2a69db637b5524cc401567bc3c0640c3130dad4b54270fee3fe4b` |
| `research/captures/cprime-round1-2026-12-02.log` | `158f6b7f0a746537f511b3437a1ae1bdea9d6eaa4eccd4107825da545ab63ab9` |
| `research/captures/cprime-continuation-2026-12-02.log` | `b83263f9af931d44a8556d6a6ce7e0e78b2a2a443255d2833be2da88ccc11175` |
| `research/captures/cprime-service-region-2026-12-02.log` | `ee0001226a978c75ef936eb84924cbbb8cf0f85ecfc3979bcd9c3af14092d7f6` |
| `research/captures/cprime-continuation-capture-2026-12-02.txt` | `013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a` |
| `research/captures/l1-map-complete.json` (held map: `0x7cf → 0x7cf1d406`) | `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae` |

**Decoder method (owner's rule).** No source comments, labels, or prior-report names decide semantics. The script extracts every load-bearing field from the raw little-endian word:

- **CP15**: `cond[31:28] 1110[27:24] opc1[23:21] L[20] CRn[19:16] Rt[15:12] coproc[11:8] opc2[7:5] 1[4] CRm[3:0]`; MCR/MRC discriminated by **L (bit 20)**; names from a raw tuple table keyed `(L, CRn, CRm, opc2)` (`DCCMVAU=(0,7,11,1)`, `DSB_CP15=(0,7,10,4)`, `TLBIMVA=(0,8,7,1)`, `ISB_CP15=(0,7,5,4)`, `ICIALLUIS=(0,7,1,0)`, `DCCIMVAC=(0,7,14,1)`, and the C′ `MRC` reads `TTBR0=(1,2,0,0)`, `TTBCR=(1,2,0,2)`, `DACR=(1,3,0,0)`).
- **Barrier hints**: `F57FF04F` = `DSB SY`, `F57FF06F` = `ISB SY` (op in bits 7:4, option 0xF = SY).
- **Branches / literals / CPSR**: own A32 B/BL (`(va+8)+(sext24<<2)`), LDR-literal (`va+8±imm12`, Rn=15), MRS/MSR-register, BX decoders; branch and literal results cross-checked against `scripts/analysis/xhalf.py` and capstone 5.0.7.
- **Second decoder**: capstone 5.0.7 disassembles every code word; for every CP15 word the script parses capstone's operand tuple `(opc1, Rt, CRn, CRm, opc2)` and asserts tuple equality with the raw fields; for every branch it asserts capstone's target equals the recomputed target; for every barrier literal, MRS/MSR and BX the capstone mnemonic is asserted to match. A capstone/raw disagreement exits 1.
- **Pool boundary**: code is `[0, pool_start)`; every literal EA is asserted into the pool range; every branch target is asserted in-code; **zero BL** in any payload.

**C′ image extraction / hash:** `sidc-payload.py` `MR4_IMAGE_WORDS` = the proposed **424 B, SHA-256 `2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337`** mode-4 image, independently reproduced byte-for-byte by `t289_cprime_image.py`'s `assemble()`. The **live zero-pop** rounds execute the same image with **one word patched**: the tail literal at word 98 (mode-4) / word 99 (m4c) changes `0x4005B90C → 0x4005B8C4` (`zp_image()`), SHA-256 `95d2994f…` (mode-4) / `2dd870c5…` (m4c). No instruction changes. The continuation image `MR4C_IMAGE_WORDS` = 428 B, SHA-256 `76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72` (same map/restore/maintenance tail at shifted offsets).

---

## 2. Q1 — the decoded sequences and THE DIFF

### 2.1 CP15 census and the owner's structural gate

Every CP15 word in the payloads and C′ images, decoded from its own fields and cross-checked tuple-for-tuple with capstone (script prints all):

| Image | CP15 words (offset: raw word → raw tuple → name) |
|---|---|
| **P1** (8) | `0x0f8 ee073f3b → MCR p15,0,r3,c7,c11,1` **DCCMVAU**; `0x0fc ee073f9a → c7,c10,4` **DSB**; `0x100 ee082f37 → c8,c7,1` **TLBIMVA**; `0x104 ee072f9a → c7,c10,4` **DSB**; `0x108 ee072f11 → c7,c1,0` **ICIALLUIS**; `0x16c ee071f3e → c7,c14,1` **DCCIMVAC** (loop); `0x17c ee071f9a → c7,c10,4` **DSB**; `0x180 ee071f11 → c7,c1,0` **ICIALLUIS** |
| **P2** (5) | `0x134 ee073f3b` **DCCMVAU**; `0x138 ee073f9a` **DSB**; `0x13c ee082f37` **TLBIMVA**; `0x140 ee072f9a` **DSB**; `0x144 ee072f11 → c7,c1,0` **ICIALLUIS** |
| **S1** (8) | `0x134 ee071f3e` **DCCIMVAC** (loop); `0x144 ee071f9a` **DSB**; `0x148 ee071f95 → c7,c5,4` **ISB**; `0x17c ee073f3b` **DCCMVAU**; `0x180 ee073f9a` **DSB**; `0x184 ee082f37` **TLBIMVA**; `0x188 ee072f9a` **DSB**; `0x18c ee072f95 → c7,c5,4` **ISB** |
| **VERIFY** (0) | zero CP15 (and stores only to `[ip, …]`; never remaps) |
| **C′ mode-4** (7) | `0x060 ee122f10 → MRC p15,0,r2,c2,c0,0` **TTBR0**; `0x074 ee122f50 → c2,c0,2` **TTBCR**; `0x084 ee132f10 → c3,c0,0` **DACR**; `0x0d8 ee073f3b` **DCCMVAU**; `0x0e4 ee080f37 → c8,c7,1` **TLBIMVA**; `0x140 ee073f3b` **DCCMVAU**; `0x14c ee080f37` **TLBIMVA** (plus barrier hints `0x0dc/0x0e8/0x144/0x150 F57FF04F` DSB SY, `0x0ec/0x154 F57FF06F` ISB SY) |
| **C′ m4c** (7) | same 7 CP15 tuples at `0x060/0x074/0x084/0x0d8/0x0e4/0x144/0x150`; same 6 barrier hints at `0x0dc/0x0e8/0x0ec/0x148/0x154/0x158` |

**True semantics of the maintenance ops** (ARMv7-A CP15): `DCCMVAU` = clean data/unified cache line by MVA to Point of Unification; `DSB` = data synchronization barrier; `TLBIMVA` = invalidate TLB entry by MVA/ASID (local, non-`IS`); `ISB` = instruction synchronization barrier (context synchronization; CP15 encoding `MCR p15,0,Rt,c7,c5,4`); `ICIALLUIS` = invalidate all instruction caches to PoU, inner-shareable **— not ISB, not a context-synchronization instruction**; `DCCIMVAC` = clean and invalidate data cache line by MVA to Point of Coherency.

**Owner's structural gate result (script-enforced):**

| Image | Maintenance token sequence (address order) | Gate |
|---|---|---|
| P1 | `DCCMVAU, DSB, TLBIMVA, DSB, ICIALLUIS, DCCIMVAC, DSB, ICIALLUIS` | **FAIL (expected)** — `0x108`, `0x180` carry `EE07?F11 = c7,c1,0 = ICIALLUIS` where `ISB c7,c5,4` is required; the `DCCMVAU,DSB,TLBIMVA,DSB,ICIALLUIS` and `DCCIMVAC,DSB,ICIALLUIS` sequences fail |
| P2 | `DCCMVAU, DSB, TLBIMVA, DSB, ICIALLUIS` | **FAIL (expected)** — `0x144` `EE072F11 = c7,c1,0 = ICIALLUIS` |
| S1 | `DCCIMVAC, DSB, ISB, DCCMVAU, DSB, TLBIMVA, DSB, ISB` | **PASS** |
| VERIFY | `[]` | **PASS** |
| C′ mode-4 / m4c | `DCCMVAU, DSB, TLBIMVA, DSB, ISB, DCCMVAU, DSB, TLBIMVA, DSB, ISB` | **PASS** |

This is the historical defect the owner's rule required the check to catch: the frozen P1/P2's maintenance ends in `c7,c1,0` (**ICIALLUIS**) where the design demanded `c7,c5,4` (**ISB**). The script asserts the frozen payloads FAIL and S1/C′ PASS; its self-test mutates S1 `@0x18c` `EE072F95 → EE072F11` and the gate fails (5/5 mutants caught, including address/base mutants: S1 restore source offset `#8→#0xc @0x154`, P2 slot-base load `#0x30→#0x34 @0x120`, C′ map literal `0x3F006001→0x3F007001 @0x19c`, C′ restore ISB-hint→DSB-hint `@0x154`).

### 2.2 The live-slot STRs and their dataflow (the load-bearing anchors)

Common derived constants: `PA = 0x7CF34000`, `idx = 0x7cf`, `slot = 0x3F004000 + 4·0x7cf = 0x3F005F3C`; held stock word from `l1-map-complete.json` = `0x7CF1D406`; remap word = `stock ^ 0x8000 = 0x7CF15406`; the drivers put `l1_word_for(pa) = 0x7CF1D406` at `REQ+8` (`0x40E4EAC8 + 8`).

- **P1 — one live-slot STR, the remap (`0x0ec`, word `e5812000` = `str r2,[r1]`):**
  `0x0dc ldr r2,[ip,#0x38]` (MVA = `idx<<20` via `0x090 lsl r3,r2,#0x14` = `0x7CF00000`) → `0x0e0 ldr r1,=0x00015406` (literal `@0x1cc`) → `0x0e4 orr r2,r2,r1` → `0x0e8 ldr r1,[ip,#0x30]` (slot) → `0x0ec str r2,[r1]`. **Writes RW `0x7CF15406`. No restore STR exists anywhere in P1.** Its only slot-memory read is pre-remap `0x0c4/0x0c8 ldr r2,[r2]`.
- **P2 — one live-slot STR, the restore (`0x128`, word `e5812000` = `str r2,[r1]`):**
  `0x120 ldr r1,[ip,#0x30]` (slot) → `0x124 ldr r2,[r0,#8]` (`r0` = REQ `0x40E4EAC8`, reloaded at `0x104`/`0x114` on both branches; `[REQ+8]` = `0x7CF1D406`) → `0x128 str r2,[r1]`. **Writes RO `0x7CF1D406`.** P2 has no remap STR (it gates `L1[slot] == (idx<<20)|0x15406` at `0x084..0x0a4`, i.e. P1's left live remap).
- **S1 — two live-slot STRs: remap `0x0f4` and restore `0x158` (both `e5831000` = `str r1,[r3]`):**
  remap: `0x0e4 ldr r3,[ip,#0x30]` → `0x0e8 ldr r2,[ip,#0x38]` (MVA = section `idx<<20` via `0x09c/0x0a0`) → `0x0ec ldr r1,=0x00015406` (`@0x1cc`) → `0x0f0 orr r1,r2,r1` → `0x0f4 str r1,[r3]` (**RW `0x7CF15406`**).
  restore: `0x14c ldr r3,[ip,#0x30]` → `0x150 ldr r2,[ip,#0x38]` → `0x154 ldr r1,[r0,#8]` (`r0` = REQ from `0x034`; `[REQ+8]` = `0x7CF1D406`) → `0x158 str r1,[r3]` (**RO `0x7CF1D406`**). S1's slot reads: `0x0cc/0x0d0` (gate `L1[slot] == stock`) and `0x164` (post-restore verify).

### 2.3 The DIFF: what executes after the restore STR in P2/S1 vs what P1 executed instead

**P2 after the restore STR `@0x128`** (execution order; success path):
```
0x12c ldr r2,[ip,#0x38]        ; MVA = 0x7CF34000 (page base, BIC #0xFFF at 0x07c)
0x130 ldr r3,[ip,#0x30]        ; slot 0x3F005F3C
0x134 MCR p15,0,r3,c7,c11,1    ; DCCMVAU
0x138 MCR p15,0,r3,c7,c10,4    ; DSB
0x13c MCR p15,0,r2,c8,c7,1     ; TLBIMVA(MVA 0x7CF34000)
0x140 MCR p15,0,r2,c7,c10,4    ; DSB
0x144 MCR p15,0,r2,c7,c1,0     ; ICIALLUIS   <-- frozen defect (not ISB)
0x148 ldr r3,[ip,#0x3c]        ; verdict word (P2-only)
0x14c cmp r3,#0
0x150 bne 0x40E4F070           ; success path -> verify
0x160 ldr r1,[ip,#0x30]
0x164 ldr r2,[r1]              ; read back L1[slot]
0x168 ldr r1,[r0,#8]           ; stock word
0x16c cmp r2,r1
0x170 bne 0x40E4F09C           ; F1
0x174 mov r3,#1
0x178 str r3,[ip,#0x24]        ; status 1
0x17c b 0x40E4F0A4
0x194 ldr r3,[ip,#0x28]        ; saved CPSR
0x198 msr cpsr_fc,r3           ; unmask
0x19c ldr r1,[ip,#0x1c]
0x1a0 ldr r0,[ip,#0x18]
0x1a4 ldr pc,[pc,#0x28]        ; -> 0x4005B8C4
```
F0 branch (memcmp/record mismatch): `0x154 mov r3,#0xF0; 0x158 str r3,[ip,#0x24]; 0x15c b 0x40E4F0A4` (after restore+maint). F1 branch (verify mismatch): `0x18c mov r3,#0xF1; 0x190 str r3,[ip,#0x24]` (falls into `0x194`).

**S1 after the restore STR `@0x158`** (execution order; success path):
```
0x15c add lr,pc,#0             ; adr lr = 0x40E4F074 (after_maint2)
0x160 b 0x40E4F08C             ; -> maint block
0x17c MCR p15,0,r3,c7,c11,1    ; DCCMVAU(slot)   r3 = slot, r2 = MVA 0x7CF00000
0x180 MCR p15,0,r3,c7,c10,4    ; DSB
0x184 MCR p15,0,r2,c8,c7,1     ; TLBIMVA(MVA 0x7CF00000)
0x188 MCR p15,0,r2,c7,c10,4    ; DSB
0x18c MCR p15,0,r2,c7,c5,4     ; ISB  (EE072F95; CP15 encoding)
0x190 bx lr                    ; -> 0x40E4F074
0x164 ldr r2,[r3]              ; read back L1[slot]
0x168 ldr r1,[r0,#8]           ; stock word from REQ+8
0x16c cmp r2,r1
0x170 bne 0x40E4F0AC           ; F1
0x174 mov r3,#1
0x178 b 0x40E4F0B0             ; store_status
0x1a0 str r3,[ip,#0x24]        ; status
0x1a4 ldr r3,[ip,#0x28]        ; saved CPSR
0x1a8 msr cpsr_fc,r3
0x1ac ldr r1,[ip,#0x1c]
0x1b0 ldr r0,[ip,#0x18]
0x1b4 ldr pc,[pc,#0x14]        ; -> 0x4005B8C4
```
F1 branch: `0x19c mov r3,#0xF1` → falls through to `0x1a0`.

**P1 after its own remap STR `@0x0ec`** (what it executed instead of a restore-then-maintenance tail):
```
0x0f0 ldr r2,[ip,#0x38]        ; MVA = 0x7CF00000 (section base)
0x0f4 ldr r3,[ip,#0x30]        ; slot
0x0f8 MCR p15,0,r3,c7,c11,1    ; DCCMVAU
0x0fc MCR p15,0,r3,c7,c10,4    ; DSB
0x100 MCR p15,0,r2,c8,c7,1     ; TLBIMVA(MVA 0x7CF00000)
0x104 MCR p15,0,r2,c7,c10,4    ; DSB
0x108 MCR p15,0,r2,c7,c1,0     ; ICIALLUIS
```
and **after its 451-byte write** (the P1 counterpart of a post-write tail):
```
0x10c..0x13c  two byte-copy loops (336 B from PLACE 0x40E4E900; 115 B from OUT spare 0x40E4EB40)
0x140 movw r3,#451; 0x144 subs r1,r1,r3; ... compute clean start (low-12==0 -> 8 lines; else +0x300, 9 lines)
0x16c DCCIMVAC loop (MCR p15,0,r1,c7,c14,1; r1 += 0x40; 8 iterations for R40 PA 0x7CF34000)
0x17c MCR p15,0,r1,c7,c10,4    ; DSB
0x180 MCR p15,0,r1,c7,c1,0     ; ICIALLUIS
0x184 mov r3,#1; 0x188 str r3,[ip,#0x24]
0x19c ldr r3,[ip,#0x28]; 0x1a0 msr cpsr_fc,r3
0x1ac ldr r1,[ip,#0x1c]; 0x1b0 ldr r0,[ip,#0x18]; 0x1b4 ldr pc,[pc,#0x18] -> 0x4005B8C4
```

**The exact set-difference (restore-then-maintenance tail vs remap-then-maintenance head):**

| Element | P1 (completed) | P2 (hung) | S1 (hung) | New after restore? |
|---|---|---|---|---|
| live-slot STR value | remap `MVA\|0x15406` = `0x7CF15406` (RO→RW) at `0x0ec` | restore `[REQ+8]` = `0x7CF1D406` (RW→RO) at `0x128` | remap `0x0F4` then restore `0x7CF1D406` at `0x158` | **YES**: restore-to-RO of a live slot is absent in P1 |
| maintenance after that STR | `DCCMVAU, DSB, TLBIMVA, DSB, ICIALLUIS` (`0x0f8..0x108`), MVA `0x7CF00000` | **same 5 op classes**, MVA `0x7CF34000` (`0x134..0x144`) | `DCCMVAU, DSB, TLBIMVA, DSB, ISB` (`0x17c..0x18c`), MVA `0x7CF00000` | **classes not new** (P1 ran them); **new**: target is the restored RO entry, final op in S1 is ISB not ICIALLUIS; P2 MVA page-base |
| post-maintenance slot read-back + compare | **none** (its only slot read is `0x0c8`, pre-remap) | `0x160..0x170` (`ldr r2,[r1]`, `cmp`, `bne`) | `0x164..0x170` (`ldr r2,[r3]`, `cmp`, `bne`) | **YES** |
| verdict load/branch | none | `0x148..0x150` (`ldr r3,[ip,#0x3c]`, `cmp`, `bne`) | none | **YES (P2 only)** |
| maintenance control flow | inline | inline | `0x0f8/0x15c adr lr` + `b 0x40E4F08C` + `bx lr` | control-flow difference (S1) |
| status/CPSR restore/reload/tail | `0x184..0x1b4` | `0x174..0x1a4` | `0x174..0x1b4` | no (all three execute it) |
| pre-restore work | 451 B write + DCCIMVAC×8 (no memcmp) | 451 B memcmp `0x0b8..0x100` + record check `0x0a8..0x0b4` | 336 B slice write + DCCIMVAC×6, no memcmp | payload-specific (not the post-restore tail) |
| post-restore payload memory accesses | — | OUT/REQ (`0x40e…`) + slot (`0x3f0…`) only | OUT/REQ (`0x40e…`) + slot (`0x3f0…`) only | **no payload access to section `0x7cf` after the restore STR** |

**One-line answer to Q1's question.** After the restore STR, P2 and S1 execute (a) the same maintenance quintet P1 ran after its remap (classes identical in P2; S1's last op is ISB instead of ICIALLUIS), on the **restored RO live entry**, (b) a **post-maintenance L1-slot read-back + compare** that P1 never does, and (c) the status store/CPSR restore/tail (which P1 also does); P2 additionally loads its verdict word at `0x148`, S1 enters the maintenance via the `adr/b/bx lr` helper. The STR **value** (stock RO `0x7CF1D406` vs remap RW `0x7CF15406`) and the **post-maintenance read-back** are the two instruction-level items with no P1 precedent. The restored mapping is then live RO when the payload returns to `0x4005B8C4` (P1 left it live RW). Whether any post-return APP code touches section `0x7cf` is not in these payload bytes (T-436 found no Linux-window pointer literal in the 0x1008 closure); that boundary is **UNKNOWN**.

### 2.4 Verify payload (context)

`t437_verify.bin` (316 B) has zero CP15 words and stores only to `[ip, …]`; it never remaps (it gates `L1[slot] == stock`, `record == stock`, memcmp 336+115 B; status 1/0xE1/0xF0 only). Full listing in Appendix A.

---

## 3. Q2 — op-by-op reconstruction (logs + pinned drivers)

### 3.1 Driver traceback line map (verified against the pinned files)

| Driver | Line | Content |
|---|---|---|
| `t433_session_driver.py` | 376 / 380 / **408** | `if not warm_pop(io, chosen):` (warm-up / gadget / **payload** pop) |
| | **406** | `arm(mod, link, io, guarded_at, CODE_VA, ZP_WORKER)` |
| | 412 | `status_words = rd(link, OUT_OFF + 0x20)` |
| | 432 | `ok = restore_and_verify(mod, io, print_fn)` (the `finally`) |
| | 683 | `code_, _, _ = io.cmd_data(0x1008, [chosen])` (`warm_pop`) |
| | 1111 / 1313 | `leg_swap` → `run_round` call / `real_run` → `leg_swap` call |
| `t437_session_driver.py` | **505** | `arm(mod, link, io, guarded_at, CODE_VA, ZP_WORKER)` |
| | **507** | `if not warm_pop(io, chosen):` (**payload** pop) |
| | 511 | `status_words = rd(link, OUT_OFF + 0x20)` |
| | 531 | `ok = restore_and_verify(mod, io, print_fn)` (the `finally`) |
| | 782 | `code_, _, _ = io.cmd_data(0x1008, [chosen])` (`warm_pop`) |
| | 1221 / 1450 | `leg_swap` → `run_round` call / `real_run` → `leg_swap` call |

### 3.2 Run 5 — P1 completed, P2 wedged (log lines 421–481; driver `13f423f0`)

Event sequence after `leg SWAP` (line 421): 2 pre-arm read rounds (`BRN GUARD` + 2 `RESTORE+VERIFY PASS` pairs each, lines 422–431) → `pre-arm 0x7cf34000: {slot_vs_held: True, span_vs_stock: True, span_len: True} -> PASS` (line 432) → P1 round guard (line 433) + `RESTORE+VERIFY PASS` ×2 (lines 434–437) → P2 round guard (line 438) + `RESTORE+VERIFY PASS` ×1 (lines 439–440) → `RESTORE+VERIFY: ERROR USBTimeoutError` (line 441) → `HOOK RESTORE FAILED on round exit (fail-closed)` (line 442) → traceback `real_run:1313 → leg_swap:1111 → run_round:408 → warm_pop:683 → cmd_data(0x1008)` (lines 443–481). No `SWAP R40-P1 FAILED` line (leg_swap only continues to P2 if P1's record had `status == "OK"`; the record is `OK` only when `payload_status == 1` and `counter != COUNTER_SEED`).

**Run-5 P1 (completed — last ~11 host↔camera operations):**
1. pre-arm read rounds (2 × full read-payload rounds; each guard + warm/gadget/payload pops + restores) → PASS.
2. `guard()` (`brn_guard`: 0x1007 + 20 × 0x1008; log 433).
3. `wr_data_exact` INST (P1 472 B) + HDR (`REQ` 32 B) + PLACE (`pem1` 336 B) + OUT+0x40 (`pem2` 116 B), each with per-block readback.
4. `warm_pop 0x1008 #1` (slot = worker).
5. `arm(MERGED_GADGET 0x40002740)`: read 0x124A, write `[0x40002740,0,0,dword3]`, readback.
6. `warm_pop 0x1008 #2` (gadget) → `restore_and_verify 0x124A` PASS (**log 434–435**, mid restore).
7. rewrite HDR/PLACE/OUT+0x40 + read HDR; write seed block `OUT+0x20` = `[0x5A5A0000, 0xA5C3C3A5, 0, 0]`.
8. `arm(CODE_VA 0x40E4EF10)`: read/write/readback 0x124A (line 406).
9. `warm_pop 0x1008 #3` = **armed payload pop** (line 408 → 683): reply 0x2001; payload runs (invocation 1 counter seed→seed+1 acts; invocation 2 seed+2 no-op), tail `0x4005B8C4`.
10. `status_words = rd(link, OUT_OFF + 0x20)` (line 412): `payload_status == 1`, counter ≠ seed → record `OK`; no ceiling breach printed.
11. `finally restore_and_verify 0x124A` PASS (**log 436–437**) → `leg_swap` continues to P2.
**Last completed op:** the finally `RESTORE 0x124A` read-back (log 436–437). The P1 payload ran to completion (status-1 + counter-advanced acceptance); its remap is left live (no restore STR in P1).

**Run-5 P2 (wedged — last ~10 operations):**
1. pre-arm already PASS; P2 round `guard()` (20 × 0x1008 + 0x1007; log 438).
2. `wr_data_exact` INST (P2 472 B) + REQ + pem1 + pem2; `warm_pop #1`; `arm(MERGED_GADGET)`; `warm_pop #2`; `restore_and_verify` PASS (**log 439–440**).
3. rewrites HDR/PLACE/OUT+0x40 + HDR read; seed block OUT+0x20.
4. `arm(CODE_VA 0x40E4EF10)` PASS (line 406 arm returned True, since the traceback is at line 408, not 406/407) — **last completed op**.
5. `warm_pop 0x1008 #3` = **armed P2 payload pop** (line 408 → 683) → **USB read timeout** (the timed-out op).
6. `finally restore_and_verify 0x124A` (line 432): `read16` raises → **log 441 ERROR**, **442 HOOK RESTORE FAILED** (second timeout).
7. Status read line 412 **never reached** → no counter/status readback for P2 at the wedge. **P2 completion at the wedge: UNKNOWN.**

### 3.3 Run 6 — S1 wedged (log lines 423–478; driver `90330acd`)

Event sequence after `leg SWAP` (line 423): 2 pre-arm read rounds (lines 424–433: 4 `RESTORE+VERIFY PASS`) → `pre-arm 0x7cf34000 ... -> PASS` (line 434) → S1 round guard (line 435; 21 enumerated card objects in the guard) + `RESTORE+VERIFY PASS` ×1 (lines 436–437) → `RESTORE+VERIFY: ERROR USBTimeoutError` (line 438) → `HOOK RESTORE FAILED on round exit (fail-closed)` (line 439) → traceback `real_run:1450 → leg_swap:1221 → run_round:507 → warm_pop:782 → cmd_data(0x1008)` (lines 440–478). No `SWAP R40-S1 FAILED`, no second round guard.

**Run-6 S1 (wedged — last ~11 operations):**
1. pre-arm (2 full read-payload rounds; each guard + 3 `warm_pop`s + restores) → PASS.
2. `guard()` (21 × 0x1008 + 0x1007; log 435).
3. `wr_data_exact` INST (S1 468 B) + HDR (`REQ` 32 B slice fields `[16]=0,[20]=336,[24]=PLACE=0x40E4E900`) + PLACE (pem1 336 B) + OUT+0x40 (pem2 116 B).
4. `warm_pop #1`; `arm(MERGED_GADGET)`; `warm_pop #2`; `restore_and_verify` PASS (**log 436–437**).
5. rewrites HDR/PLACE/OUT+0x40 + HDR read; seed block `OUT+0x20`.
6. `arm(CODE_VA 0x40E4EF10)` PASS (line 505) — **last completed op**.
7. `warm_pop 0x1008 #3` = **armed S1 payload pop** (line 507 → 782) → **USB read timeout** (the timed-out op).
8. `finally restore_and_verify 0x124A` (line 531): `read16` raises → **log 438 ERROR**, **439 HOOK RESTORE FAILED** (second timeout).
9. Status read line 511 **never reached** → no counter/status readback for S1 at the wedge. **S1 completion at the wedge: UNKNOWN.**

### 3.4 Settling the two cases and the premise correction

- **Premise correction (from the bytes):** In run 6 the **first** timeout is the **armed S1 payload pop**: `warm_pop` line 782 called from `run_round` line 507, which is **after** `arm(CODE_VA)` line 505. The line that appears in the log before the traceback (`RESTORE+VERIFY: ERROR`, log 438) is the `finally`'s restore attempt at line 531 *after* that pop timeout — its own `read16` timed out too (caught by `restore_and_verify`'s `except`, which prints the ERROR line). The traceback contains line 507 and **not** line 531. Run 5 has the identical shape (first timeout line 408 after `arm(CODE_VA)` line 406; finally restore line 432 logged at 441).
- **What the evidence supports:** the pop **never returned** — the `0x1008` reply never came, and the camera was unresponsive to the finally restore. The "payload ran to completion and the worker's world broke after its return" case is **not supported as a log fact**: there is no status-1/counter readback, and the first failure is inside the `0x1008` call that invokes the hook. The remaining boundary — wedge *inside the payload at/after the restore STR* vs *payload returned into the `0x1008` handler and the handler wedged before replying* — is **UNKNOWN** from the log (both would leave the pop unanswered). What is settled is that the round-exit RESTORE+VERIFY was **not** the op that first timed out.
- **Counter/readback evidence:** P1 has the full acceptance evidence (status word = 1 at OUT+0x24, counter ≠ seed at OUT+0x20, no `SWAP R40-P1 FAILED`, P2 started). P2 and S1 have only the pre-pop seed write `[0x5A5A0000, 0xA5C3C3A5, 0, 0]` and the confirmed `arm(CODE_VA)` readback; no post-pop readback exists. The "counter advance proves the payload ran, thousands of times tonight" datum belongs to the earlier read/sweep rounds, not to the P2/S1 wedges.
- **Armed-pop non-discrimination (owner item 1):** all three rounds used the same `0x124A ← CODE_VA` arm + one `warm_pop` `0x1008` mechanism; P1's pop completed, P2's and S1's did not. Confirmed: the pop mechanism itself does not discriminate.

---

## 4. Q3 — the C′ contrast (every difference, C′ round vs S1 round)

### 4.1 C′ evidence (nine clean rounds)

- **Round 1** (`cprime-round1-2026-12-02.log`, `t289_cprime_round1.py`): mode-4 image (`MR4_IMAGE_WORDS`, 424 B proposed SHA `2f583e99…`; live zero-pop patch only word 98 tail literal → `0x4005B8C4`). Log: `P3: payload trigger 0x2001; n=2; verdict PASS`, `RESTORE 0x124A: PASS`, readback `state 0x1 count 88 sum match … obs_L1 0x00000000 CPSR 0x6000001f L1_post 0x00000000`. (The driver's inline content classifier printed INCONCLUSIVE for the FIQ-inline vector shape; F102's offline refinement classified PASS — the mechanical round PASS is what matters here.)
- **Rounds 2–4** (`cprime-continuation-2026-12-02.log`, `t289c_rounds.py`, m4c image SHA `76a9fef7…`, live tail patch word 99): 3 × PASS, n=2, `obs_L1 0x00000000`, `L1_post 0x00000000`.
- **Rounds 5–9** (`cprime-service-region-2026-12-02.log`): 5 × PASS, same readbacks.
- **Total 9/9 mechanical PASS**, every round `RESTORE 0x124A: PASS`, no timeout/error.

**C′ executed after ITS restore STR and survived nine times** (mode-4; execution order; m4c identical classes at `0x140..0x184`):
```
0x13c str r2,[r3]              ; RESTORE STR: L1[0] = 0 (r2=0 from 0x138 mov r2,#0)
0x140 MCR p15,0,r3,c7,c11,1    ; DCCMVAU(r3 = 0x3F004000 = TTB / L1[0] address)
0x144 DSB SY (F57FF04F)
0x148 mov r0,#0
0x14c MCR p15,0,r0,c8,c7,1     ; TLBIMVA(MVA 0)
0x150 DSB SY (F57FF04F)
0x154 ISB SY (F57FF06F)        ; hint-encoded ISB
0x158 ldr r2,[r3]              ; read back L1[0]
0x15c str r2,[ip,#0x3c]        ; RES_L1_POST
0x160 cmp r2,#0
0x164 movne r2,#0xE5
0x168 beq 0x40E4F080
0x16c str r2,[ip,#0x24]        ; status / refusal
0x170 ldr r2,[ip,#0x38]        ; saved CPSR
0x174 msr cpsr_c,r2            ; restore (C′ used cpsid if at 0x02c)
0x178 ldr r0,[ip,#0x18]
0x17c ldr r1,[ip,#0x1c]
0x180 ldr pc,[pc]              ; -> patched tail 0x4005B8C4
```
So C′ **did** run the same maintenance op classes after its restore STR (`DCCMVAU → DSB → TLBIMVA → DSB → ISB`) and a same-shaped read-back/compare/status/CPSR restore/tail. **It restores an UNUSED entry (`L1[0]`, observed 0 before the map, read back 0 after), with hint-encoded DSB/ISB and MVA 0; it never modified a live mapping.**

*Caveat on the C′ continuation rounds (carried, not hidden):* T-326/T-327 later found the m4c copy loop defective (its captured zeros were host pre-state, not PA-0 content). That does not change this contrast: in every m4c round the map STR, map maintenance, (zero-iteration) copy, restore STR, restore maintenance and L1 read-back still executed and returned state 1 / `obs_L1 0` / `L1_post 0`. The mode-4 round 1 copied correctly. So the restore-then-maintenance tail of C′ executed nine times.

*Encoding note:* C′ uses the hint encodings `F57FF04F` (DSB SY) and `F57FF06F` (ISB SY); S1 uses the CP15 encodings `MCR c7,c10,4` (DSB) and `MCR c7,c5,4` (ISB). Both are the architectural DSB/ISB operations (T-436b records `(7,5,4)` as the legacy CP15 ISB; T-437 validation V1 treats `(0,7,5,4)` as ISB; capstone decodes both). So C′ exonerates the maintenance classes on an unused entry, and the CP15-encoded ISB equivalence is architectural, not a byte-level difference to ignore.

### 4.2 C′-vs-S1 difference table (every difference)

| Dimension | C′ round (9/9 clean) | S1 round (run 6, hung) |
|---|---|---|
| **Entry identity** | `L1[0]` (VA `0x00000000`; table slot `0x3F004000`, offset 0); **unused** (`RES_OBS_L1 == 0` in all 9 rounds) | `L1[0x7cf]` (slot `0x3F005F3C`, table offset `0x5F3C`); **live, in-use** 1 MiB identity section mapping PA `0x7CF00000`, PL1 RO (the Linux-window page; pre-arm verifies the slot holds stock `0x7CF1D406`) |
| **Table value written** | `0x3F006001` (coarse page-table pointer to the PA-0 L2 at `0x3F006000`) | `0x7CF15406 = (0x7cf<<20)|0x15406` (1 MiB section descriptor, AP[2] cleared → RW) |
| **Table value restored** | `0` (`mov r2,#0` → `str r2,[r3]`; restores the prior 0) | constant stock word `0x7CF1D406` loaded from `REQ+8` (`0x40E4EAC8+8`), never the record |
| **Memory attributes** | L2 leaf `0x00005615`: 64 KB large page PA 0, XN=0, TEX=101 C=0 B=1 S=1 (Normal WB-WA), AP[2:1]=10 (PL1 RO under AFE=1), AF=1 | section: TEX=101 C=0 B=1 S=1 (Normal WB-WA), S=1, XN=0, AP[2:1]=10 RO → 00 RW (bit15 AP[2] cleared) → 10 RO restored |
| **Maintenance after restore STR** | `DCCMVAU(c7,c11,1, r3=0x3F004000)` → `DSB SY (F57FF04F)` → `TLBIMVA(c8,c7,1, r0=0, MVA 0)` → `DSB SY` → `ISB SY (F57FF06F)` | `DCCMVAU(c7,c11,1, r3=slot 0x3F005F3C)` → `DSB (MCR c7,c10,4)` → `TLBIMVA(c8,c7,1, r2=MVA 0x7CF00000)` → `DSB (MCR c7,c10,4)` → `ISB (MCR c7,c5,4, EE072F95)` |
| **After-restore survival** | 9/9 rounds clean; then `ldr r2,[r3]` readback `L1[0]==0` (+0x3C), compare, status/0xE5, `msr cpsr_c`, tail | same class sequence; readback at `0x164..0x170`; the one S1 pop **never returned** |
| **Data writes** | none into PA 0; copies 352 B `[0,0x160)` PA 0 → OUT+0x40; only OUT + `L1[0]` + header/result stores | writes 336 B slice `[0x7CF34000, 0x7CF34150)` from PLACE; `DCCIMVAC` ×6 over lines `[0x7CF34000, 0x7CF34150)`; no in-payload memcmp (verify round later) |
| **Scratch / counter** | OUT `0x40E4EB00`: request at `+0x00..`, `RES_STATE +0x24`, `COUNT +0x28`, `SUM +0x2C`, `MAGIC +0x30`, `RES_OBS_L1 +0x34`, `RES_CPSR +0x38`, `RES_L1_POST +0x3C`, data `+0x40..`; counter `+0x20` seeded; n=2 (2nd no-op) | OUT `0x40E4EB00`: counter `+0x20`, status `+0x24`, CPSR save `+0x28`, slot `+0x30`, record `+0x34`, MVA `+0x38`, slice dst scratch `+0x3C`; REQ 32 B at `0x40E4EAC8` (magic, PA, stock, 451, offset, len, src, 0); n=2 (2nd no-op) |
| **Arm/pop mechanics** | same `0x124A` slot; RMW-arm merged gadget `0x40002740` + one 0x1008; RMW-arm payload `0x40E4EF10` + one 0x1008; zero-pop round has no separate warm-up pop; P0 `read16(0x123A)` free-head check; P0b `0x1007`/`0x1008` JPG warm-up | same `0x124A` slot + merged gadget + `CODE_VA`; guard (`brn_guard`: 0x1007 + 21×0x1008), separate warm-up pop 0x1008 (slot=worker), gadget arm/pop, restore+verify, rewrites, seed, arm `CODE_VA`, payload pop 0x1008; 2 pre-arm read rounds before the swap round |
| **Round shape** | P0/P0b/P1/P2/P3/P4: write 27 image blocks + 26 request blocks (with readbacks); gadget arm+0x1008; payload arm+0x1008; read 26 output blocks; restore 0x124A + verify; one image per round, self-contained; 9 separate rounds | T-437 S6a: per copy `S1 [0,336) → S2 [336,451) → VERIFY`; S1 round is pre-arm → guard → write 468 B image + 32 B REQ + pem1/pem2 → warm-up pop → gadget arm/pop → restore → rewrites/seed → arm CODE_VA → payload pop (**hung**); no round ends remapped by design; S1 is the first swap round |
| **Boot state** | 2026-12-02 boots; measured T289-1: `MIDR 0x410FC075`, `MPIDR 0x80000000`, `SCTLR 0x20C5187D` (TRE=0, AFE=1, HA=0), `TTBR0 0x3F00404A`, `TTBCR 0x21`, `DACR=1`; `L1[0]==0` | 2026-12-16 run-6 boot; `pre-arm 0x7cf34000 PASS` (slot/span/len); `GONOGO NORMAL cpu1=24640 (0x6040) -> GO`; `L1[0]` not measured; slot verified stock `0x7CF1D406`; span verified stock PEM |
| **LED outcome** | no wedge; nine clean rounds; camera ends stock, switch responsive (LED not recorded) | hung at the S1 armed payload pop; **LED solid green** (commit `e9974fc` message: "THE LED SOLID GREEN this time (run 5 was red)"); switch unresponsive; battery pulled |
| **Image / tail** | mode-4 proposed 424 B `2f583e99…`; live zero-pop tail word 98 patched to `0x4005B8C4` (only diff); m4c 428 B `76a9fef7…`, tail word 99 patched | S1 468 B `0414a294…`; tail literal in pool `@0x1d0 = 0x4005B8C4` |

**What this exonerates / isolates.** The maintenance op classes after a restore STR (including an ISB as the last op) executed nine times clean on an unused entry. That exonerates the maintenance instructions *per se* only in the unused-entry context; the live-ness of the entry (and its consequences: the RO→RW→RO edit of an in-use section mapping, the MVA `0x7CF00000` invalidation vs MVA 0, the slot address, the data write in the section, and the restored RO translation becoming live after return) is not tested by C′. C′ supports the owner's "unused vs live" split rather than refuting it.

---

## 5. Q4 — the grade, and the LED datums

**Hypothesis under test (owner):** *"restoring a live, in-use L1 entry (plus its maintenance) is the wedge correlate."*

**Result: PROVISIONAL — consistent with the decoded evidence, not REFUTED, not CONFIRMED (capped at PROVISIONAL for n=3).** The causal mechanism remains **UNKNOWN**.

- **The n=3 split** (same PAGE target `0x7CF34000` both boots):
  - run-5 P1: remap live entry → write 451 B (336 + 115) → clean → **no restore** → completed (status 1, counter advanced, reply returned, restores PASS; live slot left `0x7CF15406`).
  - run-5 P2: under P1's live remap → memcmp → **restore live entry** `0x7CF1D406` → maintenance ending **ICIALLUIS** → readback → hung (LED solid red).
  - run-6 S1: self-contained → remap live entry → write 336 B slice → clean → **restore live entry** `0x7CF1D406` → maintenance ending **ISB** → readback → hung (LED solid green).
  - Two hangs with restore-live; one completion without. C′ (nine clean) restored an **unused** entry and never modified a live mapping.
- **The decoded diff supports the correlate:** the only post-restore instruction-level items without a P1 precedent are (i) the **stock RO restore STR** to the live slot (P1's only slot STR writes the RW remap word), (ii) the **post-maintenance L1-slot read-back + compare**, and (iii) P2's verdict load; in addition S1's final maintenance op is ISB while P1/P2's is ICIALLUIS. P1 **also** ran the same maintenance op classes after its remap STR and survived, so the maintenance classes alone do not discriminate; the restore-to-RO of the live entry is the common new element.
- **Why not CONFIRMED (confounds / alternatives that survive the bytes):**
  1. n=3; two hangs could be a hardware fault/stall in the masked window unrelated to the value direction (e.g., an unmodeled CP15/TLB/bus condition; T-436b §8.5's fatal-spin/stall class remains open).
  2. P2 differs from P1 also by the **451-byte memcmp read** of the remapped section and the second-round state; S1 differs from P1 also by the **slice size** (336 vs 451 B), the **ISB replacement** (both after the map/clean and the restore), the round structure (pre-arm/guard/etc.), and a different boot/session.
  3. The hangs are at the pop level; the bytes show the S1 payload has **no access to section `0x7cf` after the restore STR** — if the wedge is a fault it must occur in the restored mapping's post-return use (APP/CPU1), in the maintenance itself on the live entry, or in the handler around the hook; the payload's own post-restore path is clean in the modeled machine (T-436b) and in the bytes. The causal link is therefore a correlate, not a demonstrated mechanism.
  4. C′ differs in entry (unused vs live), values/attributes (coarse table pointer + 64 KB page vs 1 MB section), MVA (0 vs `0x7cf00000`), operands (TTB vs slot), encodings (hint DSB/ISB vs CP15 DSB/ISB), data write, boot, and round shape; its nine clean rounds exonerate the maintenance classes on an unused entry, not the live-entry edit.
- **LED red/green:** the decoded P2-vs-S1 post-restore sequences **do differ** — P2's maintenance ends in **ICIALLUIS (`c7,c1,0`, `EE072F11`)** and its TLBIMVA MVA is `0x7CF34000` (page base); S1's ends in **ISB (`c7,c5,4`, `EE072F95`)** and its TLBIMVA MVA is `0x7CF00000` (section base); P2 also has the verdict load at `0x148` and no `adr/b/bx lr` helper. So the two hangs could have different hang points. **But the mapping from LED colour to a decoded instruction/state is UNKNOWN** — these bytes contain no LED-state semantics; the run-6 commit only records the observation (green vs run 5 red). Both observations are compatible with a CPU0 fatal-spin/hang signature (the T-436b §8.5 classes did not distinguish spin vs stall); do not claim the LED proves a specific instruction.

**Q4 verdict line:** the decoded evidence does **not refute** the owner's correlate and narrows the post-restore diff exactly as above, but at n=3 it cannot confirm causation — **PROVISIONAL**; mechanism **UNKNOWN**.

---

## 6. Honest unknowns and what would change the grade

1. **Where the wedge actually is**: inside the payload at/after the restore STR vs after the payload returned into the `0x1008` handler before the reply; the log's last op is the unanswered payload pop. **UNKNOWN** (no readback, no console).
2. **Silicon behaviour of the maintenance on a live restored entry** (TLBIMVA MVA `0x7cf00000` after restoring RO; DSB/ISB vs ICIALLUIS; the restored translation becoming live for subsequent CPU0 accesses): not modeled by the payload bytes; the hardware fault/stall mechanism is **UNKNOWN**.
3. **Post-return APP/CPU1 access to section `0x7cf`**: the payload's post-restore code touches only `0x40e…` and `0x3f0…`; the APP's `0x1008` continuation and CPU1/Linux behaviour after the tail are outside these bytes (T-436 found no Linux-window pointer literal in the 0x1008 closure). **UNKNOWN** whether a post-return access is the first consumer of the restored RO entry.
4. **The exact cause of the LED colour difference**: decoded P2-vs-S1 tail differences exist (ICIALLUIS vs ISB; page vs section MVA; verdict load; helper), but the LED semantics are not decoded. **UNKNOWN.**
5. **CPU1/SCU/shareability state and cross-core effects**: T-436b §8.8; not re-derived here. **UNKNOWN.**
6. **C′ continuation content**: the m4c copy-loop defect (T-326/T-327) means the PA-0 data from rounds 2–9 is unsound; the mechanical map/restore/maintenance path executed and returned PASS nine times. **Content claim not relied on.**
7. **C′ vs S1 encoding equivalence**: `MCR c7,c5,4` vs `F57FF06F` ISB (and `c7,c10,4` vs `F57FF04F` DSB) are the same architectural operations per ARMv7-A encodings/records (T-436b, T-437 V1); if one doubted that equivalence, C′ would not exonerate the CP15-encoded ISB specifically.

**What would upgrade the grade:** a gated discriminating experiment that separates the two halves of the owner's statement without a live-entry write (see below), or a failure mode/console capture localizing the spin inside P2/S1; neither is available from the present bytes.

---

## 7. Single best next experiment

**One minimal discriminating round (Tier-3, after offline design + validation + plan-critic + owner go): a "maintenance-only on the live entry" payload.** Take S1's entry/gate/read-back/exit structure but **remove both live-slot STRs and the 336 B data write + DCCIMVAC**: gate `L1[slot] == stock 0x7CF1D406`, then execute the exact S1 post-remap/post-restore maintenance quintet `DCCMVAU(slot) → DSB → TLBIMVA(0x7CF00000) → DSB → ISB` **without changing the table word**, then read back/verify `L1[slot] == stock`, status 1, CPSR restore, tail. This is the smallest control that splits "restoring a live, in-use L1 entry (the STR/value flip)" from "its maintenance on a live entry":
- if it **completes**: the maintenance on the live entry is benign; the restore-STR RO value/direction (or the data write/flip cycle) is implicated;
- if it **wedges**: maintenance targeting a live entry (TLBIMVA/MVA/DSB/ISB) is implicated without any restore STR or permission flip.
It requires no new persistent change, touches no data, and its own gate/pre-arm proves the slot is stock before the pop (the same fail-closed discipline). Do not run it without the owner's fresh Tier-3 decision and the standing wedge protocol.

*Immediate offline follow-up (zero risk):* if the owner prefers no live round yet, the only remaining static question is whether `MCR p15,0,Rt,c7,c5,4` vs `F57FF06F` (and `c7,c10,4` vs `F57FF04F`) are treated as identical by the ARMv7-A ARM ARM text held in the record; the repo's T-437 validation V1 and T-436b already treat them as the DSB/ISB encodings, so this is a citation check, not a redesign.

---

## 8. Appendix A — complete decoded listings (as printed by `scripts/disassembly/t438_decode.py`)

All words little-endian; `off` = image-local byte offset from `BASE = 0x40E4EF10`; `va = BASE + off`; CP15 annotations show the raw field tuple and semantic name (cross-checked with capstone). `VERIFY` and `C_M4C` are printed in full by the script; `C_M4C` differs from `C_M4` in the gate/request/copy-loop blocks (its map/restore maintenance tail is at `0x0d8..0x0ec` / `0x144..0x158` as listed in §2.1). The three payloads and C′ mode-4 follow.

### A.1 run-5 P1 (`t433_swap_p1.bin`, 472 B, SHA `60abdfb6…`; pool starts `0x1b8`)

```
0x000 0x40e4ef10 e59fc1b0  ldr     ip, [pc, #0x1b0]; lit @0x1b8 = 0x40e4eb00
0x004 0x40e4ef14 e58c0018  str     r0, [ip, #0x18]
0x008 0x40e4ef18 e58c101c  str     r1, [ip, #0x1c]
0x00c 0x40e4ef1c e59c3020  ldr     r3, [ip, #0x20]
0x010 0x40e4ef20 e2833001  add     r3, r3, #1
0x014 0x40e4ef24 e58c3020  str     r3, [ip, #0x20]
0x018 0x40e4ef28 e59f219c  ldr     r2, [pc, #0x19c]; lit @0x1bc = 0x5a5a0001
0x01c 0x40e4ef2c e1530002  cmp     r3, r2
0x020 0x40e4ef30 1a000060  bne     #0x40e4f0b8
0x024 0x40e4ef34 e10f3000  mrs     r3, apsr
0x028 0x40e4ef38 e58c3028  str     r3, [ip, #0x28]
0x02c 0x40e4ef3c e38330c0  orr     r3, r3, #0xc0
0x030 0x40e4ef40 e129f003  msr     cpsr_fc, r3
0x034 0x40e4ef44 e59f0184  ldr     r0, [pc, #0x184]; lit @0x1c0 = 0x40e4eac8
0x038 0x40e4ef48 e5901000  ldr     r1, [r0]
0x03c 0x40e4ef4c e59f2180  ldr     r2, [pc, #0x180]; lit @0x1c4 = 0x53573433
0x040 0x40e4ef50 e1510002  cmp     r1, r2
0x044 0x40e4ef54 1a000051  bne     #0x40e4f0a0
0x048 0x40e4ef58 e5901004  ldr     r1, [r0, #4]
0x04c 0x40e4ef5c e590300c  ldr     r3, [r0, #0xc]
0x050 0x40e4ef60 e30021c3  movw    r2, #0x1c3
0x054 0x40e4ef64 e1530002  cmp     r3, r2
0x058 0x40e4ef68 1a00004c  bne     #0x40e4f0a0
0x05c 0x40e4ef6c e3002fff  movw    r2, #0xfff
0x060 0x40e4ef70 e0013002  and     r3, r1, r2
0x064 0x40e4ef74 e3530000  cmp     r3, #0
0x068 0x40e4ef78 0a000002  beq     #0x40e4ef88
0x06c 0x40e4ef7c e300233e  movw    r2, #0x33e
0x070 0x40e4ef80 e1530002  cmp     r3, r2
0x074 0x40e4ef84 1a000045  bne     #0x40e4f0a0
0x078 0x40e4ef88 e1a02a21  lsr     r2, r1, #0x14
0x07c 0x40e4ef8c e3003784  movw    r3, #0x784
0x080 0x40e4ef90 e0522003  subs    r2, r2, r3
0x084 0x40e4ef94 e3520078  cmp     r2, #0x78
0x088 0x40e4ef98 2a000040  bhs     #0x40e4f0a0
0x08c 0x40e4ef9c e0822003  add     r2, r2, r3
0x090 0x40e4efa0 e1a03a02  lsl     r3, r2, #0x14
0x094 0x40e4efa4 e58c3038  str     r3, [ip, #0x38]
0x098 0x40e4efa8 e1a02102  lsl     r2, r2, #2
0x09c 0x40e4efac e59f3124  ldr     r3, [pc, #0x124]; lit @0x1c8 = 0x3f004000
0x0a0 0x40e4efb0 e0833002  add     r3, r3, r2
0x0a4 0x40e4efb4 e58c3030  str     r3, [ip, #0x30]
0x0a8 0x40e4efb8 e3002fff  movw    r2, #0xfff
0x0ac 0x40e4efbc e1c13002  bic     r3, r1, r2
0x0b0 0x40e4efc0 e2833601  add     r3, r3, #0x100000
0x0b4 0x40e4efc4 e30021c3  movw    r2, #0x1c3
0x0b8 0x40e4efc8 e0812002  add     r2, r1, r2
0x0bc 0x40e4efcc e1520003  cmp     r2, r3
0x0c0 0x40e4efd0 8a000032  bhi     #0x40e4f0a0
0x0c4 0x40e4efd4 e59c2030  ldr     r2, [ip, #0x30]
0x0c8 0x40e4efd8 e5922000  ldr     r2, [r2]
0x0cc 0x40e4efdc e5901008  ldr     r1, [r0, #8]
0x0d0 0x40e4efe0 e1520001  cmp     r2, r1
0x0d4 0x40e4efe4 1a00002d  bne     #0x40e4f0a0
0x0d8 0x40e4efe8 e58c2034  str     r2, [ip, #0x34]
0x0dc 0x40e4efec e59c2038  ldr     r2, [ip, #0x38]
0x0e0 0x40e4eff0 e59f10e4  ldr     r1, [pc, #0xe4]; lit @0x1cc = 0x00015406
0x0e4 0x40e4eff4 e1822001  orr     r2, r2, r1
0x0e8 0x40e4eff8 e59c1030  ldr     r1, [ip, #0x30]
0x0ec 0x40e4effc e5812000  str     r2, [r1]
0x0f0 0x40e4f000 e59c2038  ldr     r2, [ip, #0x38]
0x0f4 0x40e4f004 e59c3030  ldr     r3, [ip, #0x30]
0x0f8 0x40e4f008 ee073f3b  mcr     p15, #0, r3, c7, c11, #1; opc1=0 L=0 CRn=7 Rt=3 CRm=11 opc2=1 = DCCMVAU
0x0fc 0x40e4f00c ee073f9a  mcr     p15, #0, r3, c7, c10, #4; opc1=0 L=0 CRn=7 Rt=3 CRm=10 opc2=4 = DSB_CP15
0x100 0x40e4f010 ee082f37  mcr     p15, #0, r2, c8, c7, #1; opc1=0 L=0 CRn=8 Rt=2 CRm=7 opc2=1 = TLBIMVA
0x104 0x40e4f014 ee072f9a  mcr     p15, #0, r2, c7, c10, #4; opc1=0 L=0 CRn=7 Rt=2 CRm=10 opc2=4 = DSB_CP15
0x108 0x40e4f018 ee072f11  mcr     p15, #0, r2, c7, c1, #0; opc1=0 L=0 CRn=7 Rt=2 CRm=1 opc2=0 = ICIALLUIS
0x10c 0x40e4f01c e5901004  ldr     r1, [r0, #4]
0x110 0x40e4f020 e59f20b8  ldr     r2, [pc, #0xb8]; lit @0x1d0 = 0x40e4e900
0x114 0x40e4f024 e3003150  movw    r3, #0x150
0x118 0x40e4f028 e4d20001  ldrb    r0, [r2], #1
0x11c 0x40e4f02c e4c10001  strb    r0, [r1], #1
0x120 0x40e4f030 e2533001  subs    r3, r3, #1
0x124 0x40e4f034 1afffffb  bne     #0x40e4f028
0x128 0x40e4f038 e29220f0  adds    r2, r2, #0xf0
0x12c 0x40e4f03c e3003073  movw    r3, #0x73
0x130 0x40e4f040 e4d20001  ldrb    r0, [r2], #1
0x134 0x40e4f044 e4c10001  strb    r0, [r1], #1
0x138 0x40e4f048 e2533001  subs    r3, r3, #1
0x13c 0x40e4f04c 1afffffb  bne     #0x40e4f040
0x140 0x40e4f050 e30031c3  movw    r3, #0x1c3
0x144 0x40e4f054 e0511003  subs    r1, r1, r3
0x148 0x40e4f058 e3003fff  movw    r3, #0xfff
0x14c 0x40e4f05c e0012003  and     r2, r1, r3
0x150 0x40e4f060 e3520000  cmp     r2, #0
0x154 0x40e4f064 0a000003  beq     #0x40e4f078
0x158 0x40e4f068 e1c11003  bic     r1, r1, r3
0x15c 0x40e4f06c e2811c03  add     r1, r1, #0x300
0x160 0x40e4f070 e3a03009  mov     r3, #9
0x164 0x40e4f074 ea000000  b       #0x40e4f07c
0x168 0x40e4f078 e3a03008  mov     r3, #8
0x16c 0x40e4f07c ee071f3e  mcr     p15, #0, r1, c7, c14, #1; opc1=0 L=0 CRn=7 Rt=1 CRm=14 opc2=1 = DCCIMVAC
0x170 0x40e4f080 e2811040  add     r1, r1, #0x40
0x174 0x40e4f084 e2533001  subs    r3, r3, #1
0x178 0x40e4f088 1afffffb  bne     #0x40e4f07c
0x17c 0x40e4f08c ee071f9a  mcr     p15, #0, r1, c7, c10, #4; opc1=0 L=0 CRn=7 Rt=1 CRm=10 opc2=4 = DSB_CP15
0x180 0x40e4f090 ee071f11  mcr     p15, #0, r1, c7, c1, #0; opc1=0 L=0 CRn=7 Rt=1 CRm=1 opc2=0 = ICIALLUIS
0x184 0x40e4f094 e3a03001  mov     r3, #1
0x188 0x40e4f098 e58c3024  str     r3, [ip, #0x24]
0x18c 0x40e4f09c ea000002  b       #0x40e4f0ac
0x190 0x40e4f0a0 e3a030e1  mov     r3, #0xe1
0x194 0x40e4f0a4 e58c3024  str     r3, [ip, #0x24]
0x198 0x40e4f0a8 eaffffff  b       #0x40e4f0ac
0x19c 0x40e4f0ac e59c3028  ldr     r3, [ip, #0x28]
0x1a0 0x40e4f0b0 e129f003  msr     cpsr_fc, r3
0x1a4 0x40e4f0b4 ea000000  b       #0x40e4f0bc
0x1a8 0x40e4f0b8 eaffffff  b       #0x40e4f0bc
0x1ac 0x40e4f0bc e59c101c  ldr     r1, [ip, #0x1c]
0x1b0 0x40e4f0c0 e59c0018  ldr     r0, [ip, #0x18]
0x1b4 0x40e4f0c4 e59ff018  ldr     pc, [pc, #0x18]; lit @0x1d4 = 0x4005b8c4
pool: @0x1b8=40e4eb00 @0x1bc=5a5a0001 @0x1c0=40e4eac8 @0x1c4=53573433 @0x1c8=3f004000 @0x1cc=00015406 @0x1d0=40e4e900 @0x1d4=4005b8c4
```

### A.2 run-5 P2 (`t433_swap_p2.bin`, 472 B, SHA `66147bc2…`; pool starts `0x1b4`)

```
0x000 0x40e4ef10 e59fc1ac  ldr     ip, [pc, #0x1ac]; lit @0x1b4 = 0x40e4eb00
0x004 0x40e4ef14 e58c0018  str     r0, [ip, #0x18]
0x008 0x40e4ef18 e58c101c  str     r1, [ip, #0x1c]
0x00c 0x40e4ef1c e59c3020  ldr     r3, [ip, #0x20]
0x010 0x40e4ef20 e2833001  add     r3, r3, #1
0x014 0x40e4ef24 e58c3020  str     r3, [ip, #0x20]
0x018 0x40e4ef28 e59f2198  ldr     r2, [pc, #0x198]; lit @0x1b8 = 0x5a5a0001
0x01c 0x40e4ef2c e1530002  cmp     r3, r2
0x020 0x40e4ef30 1a000060  bne     #0x40e4f0b8
0x024 0x40e4ef34 e10f3000  mrs     r3, apsr
0x028 0x40e4ef38 e58c3028  str     r3, [ip, #0x28]
0x02c 0x40e4ef3c e10f2000  mrs     r2, apsr
0x030 0x40e4ef40 e38220c0  orr     r2, r2, #0xc0
0x034 0x40e4ef44 e129f002  msr     cpsr_fc, r2
0x038 0x40e4ef48 e59f017c  ldr     r0, [pc, #0x17c]; lit @0x1bc = 0x40e4eac8
0x03c 0x40e4ef4c e5901000  ldr     r1, [r0]
0x040 0x40e4ef50 e59f2178  ldr     r2, [pc, #0x178]; lit @0x1c0 = 0x53573433
0x044 0x40e4ef54 e1510002  cmp     r1, r2
0x048 0x40e4ef58 1a00004c  bne     #0x40e4f090
0x04c 0x40e4ef5c e5901004  ldr     r1, [r0, #4]
0x050 0x40e4ef60 e590300c  ldr     r3, [r0, #0xc]
0x054 0x40e4ef64 e30021c3  movw    r2, #0x1c3
0x058 0x40e4ef68 e1530002  cmp     r3, r2
0x05c 0x40e4ef6c 1a000047  bne     #0x40e4f090
0x060 0x40e4ef70 e5902004  ldr     r2, [r0, #4]
0x064 0x40e4ef74 e1a02a22  lsr     r2, r2, #0x14
0x068 0x40e4ef78 e1a02102  lsl     r2, r2, #2
0x06c 0x40e4ef7c e59f3150  ldr     r3, [pc, #0x150]; lit @0x1c4 = 0x3f004000
0x070 0x40e4ef80 e0833002  add     r3, r3, r2
0x074 0x40e4ef84 e58c3030  str     r3, [ip, #0x30]
0x078 0x40e4ef88 e3002fff  movw    r2, #0xfff
0x07c 0x40e4ef8c e1c12002  bic     r2, r1, r2
0x080 0x40e4ef90 e58c2038  str     r2, [ip, #0x38]
0x084 0x40e4ef94 e5902004  ldr     r2, [r0, #4]
0x088 0x40e4ef98 e1a02a22  lsr     r2, r2, #0x14
0x08c 0x40e4ef9c e1a02a02  lsl     r2, r2, #0x14
0x090 0x40e4efa0 e59f1130  ldr     r1, [pc, #0x130]; lit @0x1c8 = 0x00015406
0x094 0x40e4efa4 e1822001  orr     r2, r2, r1
0x098 0x40e4efa8 e59c1030  ldr     r1, [ip, #0x30]
0x09c 0x40e4efac e5911000  ldr     r1, [r1]
0x0a0 0x40e4efb0 e1520001  cmp     r2, r1
0x0a4 0x40e4efb4 1a000035  bne     #0x40e4f090
0x0a8 0x40e4efb8 e59c1034  ldr     r1, [ip, #0x34]
0x0ac 0x40e4efbc e5902008  ldr     r2, [r0, #8]
0x0b0 0x40e4efc0 e1510002  cmp     r1, r2
0x0b4 0x40e4efc4 1a000014  bne     #0x40e4f024
0x0b8 0x40e4efc8 e5901004  ldr     r1, [r0, #4]
0x0bc 0x40e4efcc e59f2108  ldr     r2, [pc, #0x108]; lit @0x1cc = 0x40e4e900
0x0c0 0x40e4efd0 e3003150  movw    r3, #0x150
0x0c4 0x40e4efd4 e4d10001  ldrb    r0, [r1], #1
0x0c8 0x40e4efd8 e5d2e000  ldrb    lr, [r2]
0x0cc 0x40e4efdc e2822001  add     r2, r2, #1
0x0d0 0x40e4efe0 e150000e  cmp     r0, lr
0x0d4 0x40e4efe4 1a00000e  bne     #0x40e4f024
0x0d8 0x40e4efe8 e2533001  subs    r3, r3, #1
0x0dc 0x40e4efec 1afffff8  bne     #0x40e4efd4
0x0e0 0x40e4eff0 e59f20e8  ldr     r2, [pc, #0xe8]; lit @0x1d0 = 0x40e4eb40
0x0e4 0x40e4eff4 e3003073  movw    r3, #0x73
0x0e8 0x40e4eff8 e4d10001  ldrb    r0, [r1], #1
0x0ec 0x40e4effc e5d2e000  ldrb    lr, [r2]
0x0f0 0x40e4f000 e2822001  add     r2, r2, #1
0x0f4 0x40e4f004 e150000e  cmp     r0, lr
0x0f8 0x40e4f008 1a000005  bne     #0x40e4f024
0x0fc 0x40e4f00c e2533001  subs    r3, r3, #1
0x100 0x40e4f010 1afffff8  bne     #0x40e4eff8
0x104 0x40e4f014 e59f00b0  ldr     r0, [pc, #0xb0]; lit @0x1bc = 0x40e4eac8
0x108 0x40e4f018 e3a03001  mov     r3, #1
0x10c 0x40e4f01c e58c303c  str     r3, [ip, #0x3c]
0x110 0x40e4f020 ea000002  b       #0x40e4f030
0x114 0x40e4f024 e59f00a0  ldr     r0, [pc, #0xa0]; lit @0x1bc = 0x40e4eac8
0x118 0x40e4f028 e3a03000  mov     r3, #0
0x11c 0x40e4f02c e58c303c  str     r3, [ip, #0x3c]
0x120 0x40e4f030 e59c1030  ldr     r1, [ip, #0x30]
0x124 0x40e4f034 e5902008  ldr     r2, [r0, #8]
0x128 0x40e4f038 e5812000  str     r2, [r1]
0x12c 0x40e4f03c e59c2038  ldr     r2, [ip, #0x38]
0x130 0x40e4f040 e59c3030  ldr     r3, [ip, #0x30]
0x134 0x40e4f044 ee073f3b  mcr     p15, #0, r3, c7, c11, #1; opc1=0 L=0 CRn=7 Rt=3 CRm=11 opc2=1 = DCCMVAU
0x138 0x40e4f048 ee073f9a  mcr     p15, #0, r3, c7, c10, #4; opc1=0 L=0 CRn=7 Rt=3 CRm=10 opc2=4 = DSB_CP15
0x13c 0x40e4f04c ee082f37  mcr     p15, #0, r2, c8, c7, #1; opc1=0 L=0 CRn=8 Rt=2 CRm=7 opc2=1 = TLBIMVA
0x140 0x40e4f050 ee072f9a  mcr     p15, #0, r2, c7, c10, #4; opc1=0 L=0 CRn=7 Rt=2 CRm=10 opc2=4 = DSB_CP15
0x144 0x40e4f054 ee072f11  mcr     p15, #0, r2, c7, c1, #0; opc1=0 L=0 CRn=7 Rt=2 CRm=1 opc2=0 = ICIALLUIS
0x148 0x40e4f058 e59c303c  ldr     r3, [ip, #0x3c]
0x14c 0x40e4f05c e3530000  cmp     r3, #0
0x150 0x40e4f060 1a000002  bne     #0x40e4f070
0x154 0x40e4f064 e3a030f0  mov     r3, #0xf0
0x158 0x40e4f068 e58c3024  str     r3, [ip, #0x24]
0x15c 0x40e4f06c ea00000c  b       #0x40e4f0a4
0x160 0x40e4f070 e59c1030  ldr     r1, [ip, #0x30]
0x164 0x40e4f074 e5912000  ldr     r2, [r1]
0x168 0x40e4f078 e5901008  ldr     r1, [r0, #8]
0x16c 0x40e4f07c e1520001  cmp     r2, r1
0x170 0x40e4f080 1a000005  bne     #0x40e4f09c
0x174 0x40e4f084 e3a03001  mov     r3, #1
0x178 0x40e4f088 e58c3024  str     r3, [ip, #0x24]
0x17c 0x40e4f08c ea000004  b       #0x40e4f0a4
0x180 0x40e4f090 e3a030e1  mov     r3, #0xe1
0x184 0x40e4f094 e58c3024  str     r3, [ip, #0x24]
0x188 0x40e4f098 ea000001  b       #0x40e4f0a4
0x18c 0x40e4f09c e3a030f1  mov     r3, #0xf1
0x190 0x40e4f0a0 e58c3024  str     r3, [ip, #0x24]
0x194 0x40e4f0a4 e59c3028  ldr     r3, [ip, #0x28]
0x198 0x40e4f0a8 e129f003  msr     cpsr_fc, r3
0x19c 0x40e4f0ac e59c101c  ldr     r1, [ip, #0x1c]
0x1a0 0x40e4f0b0 e59c0018  ldr     r0, [ip, #0x18]
0x1a4 0x40e4f0b4 e59ff028  ldr     pc, [pc, #0x28]; lit @0x1d4 = 0x4005b8c4
0x1a8 0x40e4f0b8 e59c101c  ldr     r1, [ip, #0x1c]
0x1ac 0x40e4f0bc e59c0018  ldr     r0, [ip, #0x18]
0x1b0 0x40e4f0c0 e59ff01c  ldr     pc, [pc, #0x1c]; lit @0x1d4 = 0x4005b8c4
pool: @0x1b4=40e4eb00 @0x1b8=5a5a0001 @0x1bc=40e4eac8 @0x1c0=53573433 @0x1c4=3f004000 @0x1c8=00015406 @0x1cc=40e4e900 @0x1d0=40e4eb40 @0x1d4=4005b8c4
```

### A.3 run-6 S1 (`t437_slice.bin`, 468 B, SHA `0414a294…`; pool starts `0x1b8`)

```
0x000 0x40e4ef10 e59fc1b0  ldr     ip, [pc, #0x1b0]; lit @0x1b8 = 0x40e4eb00
0x004 0x40e4ef14 e58c0018  str     r0, [ip, #0x18]
0x008 0x40e4ef18 e58c101c  str     r1, [ip, #0x1c]
0x00c 0x40e4ef1c e59c3020  ldr     r3, [ip, #0x20]
0x010 0x40e4ef20 e2833001  add     r3, r3, #1
0x014 0x40e4ef24 e58c3020  str     r3, [ip, #0x20]
0x018 0x40e4ef28 e59f219c  ldr     r2, [pc, #0x19c]; lit @0x1bc = 0x5a5a0001
0x01c 0x40e4ef2c e1530002  cmp     r3, r2
0x020 0x40e4ef30 1a000061  bne     #0x40e4f0bc
0x024 0x40e4ef34 e10f3000  mrs     r3, apsr
0x028 0x40e4ef38 e58c3028  str     r3, [ip, #0x28]
0x02c 0x40e4ef3c e38330c0  orr     r3, r3, #0xc0
0x030 0x40e4ef40 e129f003  msr     cpsr_fc, r3
0x034 0x40e4ef44 e59f0184  ldr     r0, [pc, #0x184]; lit @0x1c0 = 0x40e4eac8
0x038 0x40e4ef48 e5901000  ldr     r1, [r0]
0x03c 0x40e4ef4c e59f2180  ldr     r2, [pc, #0x180]; lit @0x1c4 = 0x53573433
0x040 0x40e4ef50 e1510002  cmp     r1, r2
0x044 0x40e4ef54 1a000052  bne     #0x40e4f0a4
0x048 0x40e4ef58 e5901004  ldr     r1, [r0, #4]
0x04c 0x40e4ef5c e590300c  ldr     r3, [r0, #0xc]
0x050 0x40e4ef60 e30021c3  movw    r2, #0x1c3
0x054 0x40e4ef64 e1530002  cmp     r3, r2
0x058 0x40e4ef68 1a00004d  bne     #0x40e4f0a4
0x05c 0x40e4ef6c e5903014  ldr     r3, [r0, #0x14]
0x060 0x40e4ef70 e3530000  cmp     r3, #0
0x064 0x40e4ef74 0a00004a  beq     #0x40e4f0a4
0x068 0x40e4ef78 e5902010  ldr     r2, [r0, #0x10]
0x06c 0x40e4ef7c e0823003  add     r3, r2, r3
0x070 0x40e4ef80 e30021c3  movw    r2, #0x1c3
0x074 0x40e4ef84 e1530002  cmp     r3, r2
0x078 0x40e4ef88 8a000045  bhi     #0x40e4f0a4
0x07c 0x40e4ef8c e1a0e003  mov     lr, r3
0x080 0x40e4ef90 e3002fff  movw    r2, #0xfff
0x084 0x40e4ef94 e0013002  and     r3, r1, r2
0x088 0x40e4ef98 e3530000  cmp     r3, #0
0x08c 0x40e4ef9c 0a000002  beq     #0x40e4efac
0x090 0x40e4efa0 e300233e  movw    r2, #0x33e
0x094 0x40e4efa4 e1530002  cmp     r3, r2
0x098 0x40e4efa8 1a00003d  bne     #0x40e4f0a4
0x09c 0x40e4efac e1a02a21  lsr     r2, r1, #0x14
0x0a0 0x40e4efb0 e1a03a02  lsl     r3, r2, #0x14
0x0a4 0x40e4efb4 e58c3038  str     r3, [ip, #0x38]
0x0a8 0x40e4efb8 e1a02102  lsl     r2, r2, #2
0x0ac 0x40e4efbc e59f3114  ldr     r3, [pc, #0x114]; lit @0x1c8 = 0x3f004000
0x0b0 0x40e4efc0 e0833002  add     r3, r3, r2
0x0b4 0x40e4efc4 e58c3030  str     r3, [ip, #0x30]
0x0b8 0x40e4efc8 e081200e  add     r2, r1, lr
0x0bc 0x40e4efcc e59c3038  ldr     r3, [ip, #0x38]
0x0c0 0x40e4efd0 e2833601  add     r3, r3, #0x100000
0x0c4 0x40e4efd4 e1520003  cmp     r2, r3
0x0c8 0x40e4efd8 8a000031  bhi     #0x40e4f0a4
0x0cc 0x40e4efdc e59c2030  ldr     r2, [ip, #0x30]
0x0d0 0x40e4efe0 e5922000  ldr     r2, [r2]
0x0d4 0x40e4efe4 e5901008  ldr     r1, [r0, #8]
0x0d8 0x40e4efe8 e1520001  cmp     r2, r1
0x0dc 0x40e4efec 1a00002c  bne     #0x40e4f0a4
0x0e0 0x40e4eff0 e58c2034  str     r2, [ip, #0x34]
0x0e4 0x40e4eff4 e59c3030  ldr     r3, [ip, #0x30]
0x0e8 0x40e4eff8 e59c2038  ldr     r2, [ip, #0x38]
0x0ec 0x40e4effc e59f10d8  ldr     r1, [pc, #0xd8]; lit @0x1cc = 0x00015406
0x0f0 0x40e4f000 e1821001  orr     r1, r2, r1
0x0f4 0x40e4f004 e5831000  str     r1, [r3]
0x0f8 0x40e4f008 e28fe000  add     lr, pc, #0
0x0fc 0x40e4f00c ea00001e  b       #0x40e4f08c
0x100 0x40e4f010 e5901004  ldr     r1, [r0, #4]
0x104 0x40e4f014 e5902010  ldr     r2, [r0, #0x10]
0x108 0x40e4f018 e0811002  add     r1, r1, r2
0x10c 0x40e4f01c e5902018  ldr     r2, [r0, #0x18]
0x110 0x40e4f020 e5903014  ldr     r3, [r0, #0x14]
0x114 0x40e4f024 e58c103c  str     r1, [ip, #0x3c]
0x118 0x40e4f028 e4d2e001  ldrb    lr, [r2], #1
0x11c 0x40e4f02c e4c1e001  strb    lr, [r1], #1
0x120 0x40e4f030 e2533001  subs    r3, r3, #1
0x124 0x40e4f034 1afffffb  bne     #0x40e4f028
0x128 0x40e4f038 e1a03001  mov     r3, r1
0x12c 0x40e4f03c e59c103c  ldr     r1, [ip, #0x3c]
0x130 0x40e4f040 e3c1103f  bic     r1, r1, #0x3f
0x134 0x40e4f044 ee071f3e  mcr     p15, #0, r1, c7, c14, #1; opc1=0 L=0 CRn=7 Rt=1 CRm=14 opc2=1 = DCCIMVAC
0x138 0x40e4f048 e2811040  add     r1, r1, #0x40
0x13c 0x40e4f04c e1510003  cmp     r1, r3
0x140 0x40e4f050 3afffffb  blo     #0x40e4f044
0x144 0x40e4f054 ee071f9a  mcr     p15, #0, r1, c7, c10, #4; opc1=0 L=0 CRn=7 Rt=1 CRm=10 opc2=4 = DSB_CP15
0x148 0x40e4f058 ee071f95  mcr     p15, #0, r1, c7, c5, #4; opc1=0 L=0 CRn=7 Rt=1 CRm=5 opc2=4 = ISB_CP15
0x14c 0x40e4f05c e59c3030  ldr     r3, [ip, #0x30]
0x150 0x40e4f060 e59c2038  ldr     r2, [ip, #0x38]
0x154 0x40e4f064 e5901008  ldr     r1, [r0, #8]
0x158 0x40e4f068 e5831000  str     r1, [r3]
0x15c 0x40e4f06c e28fe000  add     lr, pc, #0
0x160 0x40e4f070 ea000005  b       #0x40e4f08c
0x164 0x40e4f074 e5932000  ldr     r2, [r3]
0x168 0x40e4f078 e5901008  ldr     r1, [r0, #8]
0x16c 0x40e4f07c e1520001  cmp     r2, r1
0x170 0x40e4f080 1a000009  bne     #0x40e4f0ac
0x174 0x40e4f084 e3a03001  mov     r3, #1
0x178 0x40e4f088 ea000008  b       #0x40e4f0b0
0x17c 0x40e4f08c ee073f3b  mcr     p15, #0, r3, c7, c11, #1; opc1=0 L=0 CRn=7 Rt=3 CRm=11 opc2=1 = DCCMVAU
0x180 0x40e4f090 ee073f9a  mcr     p15, #0, r3, c7, c10, #4; opc1=0 L=0 CRn=7 Rt=3 CRm=10 opc2=4 = DSB_CP15
0x184 0x40e4f094 ee082f37  mcr     p15, #0, r2, c8, c7, #1; opc1=0 L=0 CRn=8 Rt=2 CRm=7 opc2=1 = TLBIMVA
0x188 0x40e4f098 ee072f9a  mcr     p15, #0, r2, c7, c10, #4; opc1=0 L=0 CRn=7 Rt=2 CRm=10 opc2=4 = DSB_CP15
0x18c 0x40e4f09c ee072f95  mcr     p15, #0, r2, c7, c5, #4; opc1=0 L=0 CRn=7 Rt=2 CRm=5 opc2=4 = ISB_CP15
0x190 0x40e4f0a0 e12fff1e  bx      lr
0x194 0x40e4f0a4 e3a030e1  mov     r3, #0xe1
0x198 0x40e4f0a8 ea000000  b       #0x40e4f0b0
0x19c 0x40e4f0ac e3a030f1  mov     r3, #0xf1
0x1a0 0x40e4f0b0 e58c3024  str     r3, [ip, #0x24]
0x1a4 0x40e4f0b4 e59c3028  ldr     r3, [ip, #0x28]
0x1a8 0x40e4f0b8 e129f003  msr     cpsr_fc, r3
0x1ac 0x40e4f0bc e59c101c  ldr     r1, [ip, #0x1c]
0x1b0 0x40e4f0c0 e59c0018  ldr     r0, [ip, #0x18]
0x1b4 0x40e4f0c4 e59ff014  ldr     pc, [pc, #0x14]; lit @0x1d0 = 0x4005b8c4
pool: @0x1b8=40e4eb00 @0x1bc=5a5a0001 @0x1c0=40e4eac8 @0x1c4=53573433 @0x1c8=3f004000 @0x1cc=00015406 @0x1d0=4005b8c4
```

### A.4 C′ mode-4 (`MR4_IMAGE_WORDS`, 424 B, proposed SHA `2f583e99…`; pool starts `0x188`)

```
0x000 0x40e4ef10 e59fc184  ldr     ip, [pc, #0x184]; lit @0x18c = 0x40e4eb00
0x004 0x40e4ef14 e58c0018  str     r0, [ip, #0x18]
0x008 0x40e4ef18 e58c101c  str     r1, [ip, #0x1c]
0x00c 0x40e4ef1c e59c3020  ldr     r3, [ip, #0x20]
0x010 0x40e4ef20 e2833001  add     r3, r3, #1
0x014 0x40e4ef24 e58c3020  str     r3, [ip, #0x20]
0x018 0x40e4ef28 e59f2170  ldr     r2, [pc, #0x170]; lit @0x190 = 0x5a5a0001
0x01c 0x40e4ef2c e1530002  cmp     r3, r2
0x020 0x40e4ef30 1a000054  bne     #0x40e4f088
0x024 0x40e4ef34 e10f2000  mrs     r2, apsr
0x028 0x40e4ef38 e58c2038  str     r2, [ip, #0x38]
0x02c 0x40e4ef3c f10c00c0  cpsid   if
0x030 0x40e4ef40 e59c0004  ldr     r0, [ip, #4]
0x034 0x40e4ef44 e59c1008  ldr     r1, [ip, #8]
0x038 0x40e4ef48 e59c200c  ldr     r2, [ip, #0xc]
0x03c 0x40e4ef4c e3500004  cmp     r0, #4
0x040 0x40e4ef50 13a020e0  movne   r2, #0xe0
0x044 0x40e4ef54 1a000048  bne     #0x40e4f07c
0x048 0x40e4ef58 e3510000  cmp     r1, #0
0x04c 0x40e4ef5c 13a020e0  movne   r2, #0xe0
0x050 0x40e4ef60 1a000045  bne     #0x40e4f07c
0x054 0x40e4ef64 e3520e16  cmp     r2, #0x160
0x058 0x40e4ef68 13a020e0  movne   r2, #0xe0
0x05c 0x40e4ef6c 1a000042  bne     #0x40e4f07c
0x060 0x40e4ef70 ee122f10  mrc     p15, #0, r2, c2, c0, #0; opc1=0 L=1 CRn=2 Rt=2 CRm=0 opc2=0 = MRC_TTBR0
0x064 0x40e4ef74 e59f3128  ldr     r3, [pc, #0x128]; lit @0x194 = 0x3f00404a
0x068 0x40e4ef78 e1520003  cmp     r2, r3
0x06c 0x40e4ef7c 13a020e2  movne   r2, #0xe2
0x070 0x40e4ef80 1a00003d  bne     #0x40e4f07c
0x074 0x40e4ef84 ee122f50  mrc     p15, #0, r2, c2, c0, #2; opc1=0 L=1 CRn=2 Rt=2 CRm=0 opc2=2 = MRC_TTBCR
0x078 0x40e4ef88 e3520021  cmp     r2, #0x21
0x07c 0x40e4ef8c 13a020e2  movne   r2, #0xe2
0x080 0x40e4ef90 1a000039  bne     #0x40e4f07c
0x084 0x40e4ef94 ee132f10  mrc     p15, #0, r2, c3, c0, #0; opc1=0 L=1 CRn=3 Rt=2 CRm=0 opc2=0 = MRC_DACR
0x088 0x40e4ef98 e3520001  cmp     r2, #1
0x08c 0x40e4ef9c 13a020e2  movne   r2, #0xe2
0x090 0x40e4efa0 1a000035  bne     #0x40e4f07c
0x094 0x40e4efa4 e59f1108  ldr     r1, [pc, #0x108]; lit @0x1a4 = 0x3f006000
0x098 0x40e4efa8 e3052615  movw    r2, #0x5615
0x09c 0x40e4efac e3a00010  mov     r0, #0x10
0x0a0 0x40e4efb0 e4913004  ldr     r3, [r1], #4
0x0a4 0x40e4efb4 e1530002  cmp     r3, r2
0x0a8 0x40e4efb8 13a020e4  movne   r2, #0xe4
0x0ac 0x40e4efbc 1a00002e  bne     #0x40e4f07c
0x0b0 0x40e4efc0 e2500001  subs    r0, r0, #1
0x0b4 0x40e4efc4 1afffff9  bne     #0x40e4efb0
0x0b8 0x40e4efc8 e59f30d8  ldr     r3, [pc, #0xd8]; lit @0x198 = 0x3f004000
0x0bc 0x40e4efcc e5932000  ldr     r2, [r3]
0x0c0 0x40e4efd0 e58c2034  str     r2, [ip, #0x34]
0x0c4 0x40e4efd4 e3520000  cmp     r2, #0
0x0c8 0x40e4efd8 13a020e3  movne   r2, #0xe3
0x0cc 0x40e4efdc 1a000026  bne     #0x40e4f07c
0x0d0 0x40e4efe0 e59f20c4  ldr     r2, [pc, #0xc4]; lit @0x19c = 0x3f006001
0x0d4 0x40e4efe4 e5832000  str     r2, [r3]
0x0d8 0x40e4efe8 ee073f3b  mcr     p15, #0, r3, c7, c11, #1; opc1=0 L=0 CRn=7 Rt=3 CRm=11 opc2=1 = DCCMVAU
0x0dc 0x40e4efec f57ff04f  dsb     sy; DSB_SY (option 0xf)
0x0e0 0x40e4eff0 e3a00000  mov     r0, #0
0x0e4 0x40e4eff4 ee080f37  mcr     p15, #0, r0, c8, c7, #1; opc1=0 L=0 CRn=8 Rt=0 CRm=7 opc2=1 = TLBIMVA
0x0e8 0x40e4eff8 f57ff04f  dsb     sy; DSB_SY (option 0xf)
0x0ec 0x40e4effc f57ff06f  isb     sy; ISB_SY (option 0xf)
0x0f0 0x40e4f000 e28c0040  add     r0, ip, #0x40
0x0f4 0x40e4f004 e3a01000  mov     r1, #0
0x0f8 0x40e4f008 e3a0c000  mov     ip, #0
0x0fc 0x40e4f00c e3510e16  cmp     r1, #0x160
0x100 0x40e4f010 2a000003  bhs     #0x40e4f024
0x104 0x40e4f014 e4912004  ldr     r2, [r1], #4
0x108 0x40e4f018 e4802004  str     r2, [r0], #4
0x10c 0x40e4f01c e08cc002  add     ip, ip, r2
0x110 0x40e4f020 eafffff9  b       #0x40e4f00c
0x114 0x40e4f024 e1a0200c  mov     r2, ip
0x118 0x40e4f028 e59fc06c  ldr     ip, [pc, #0x6c]; lit @0x18c = 0x40e4eb00
0x11c 0x40e4f02c e58c202c  str     r2, [ip, #0x2c]
0x120 0x40e4f030 e3a00058  mov     r0, #0x58
0x124 0x40e4f034 e58c0028  str     r0, [ip, #0x28]
0x128 0x40e4f038 e59f2070  ldr     r2, [pc, #0x70]; lit @0x1a0 = 0x52454144
0x12c 0x40e4f03c e58c2030  str     r2, [ip, #0x30]
0x130 0x40e4f040 e3a02001  mov     r2, #1
0x134 0x40e4f044 e58c2024  str     r2, [ip, #0x24]
0x138 0x40e4f048 e3a02000  mov     r2, #0
0x13c 0x40e4f04c e5832000  str     r2, [r3]
0x140 0x40e4f050 ee073f3b  mcr     p15, #0, r3, c7, c11, #1; opc1=0 L=0 CRn=7 Rt=3 CRm=11 opc2=1 = DCCMVAU
0x144 0x40e4f054 f57ff04f  dsb     sy; DSB_SY (option 0xf)
0x148 0x40e4f058 e3a00000  mov     r0, #0
0x14c 0x40e4f05c ee080f37  mcr     p15, #0, r0, c8, c7, #1; opc1=0 L=0 CRn=8 Rt=0 CRm=7 opc2=1 = TLBIMVA
0x150 0x40e4f060 f57ff04f  dsb     sy; DSB_SY (option 0xf)
0x154 0x40e4f064 f57ff06f  isb     sy; ISB_SY (option 0xf)
0x158 0x40e4f068 e5932000  ldr     r2, [r3]
0x15c 0x40e4f06c e58c203c  str     r2, [ip, #0x3c]
0x160 0x40e4f070 e3520000  cmp     r2, #0
0x164 0x40e4f074 13a020e5  movne   r2, #0xe5
0x168 0x40e4f078 0a000000  beq     #0x40e4f080
0x16c 0x40e4f07c e58c2024  str     r2, [ip, #0x24]
0x170 0x40e4f080 e59c2038  ldr     r2, [ip, #0x38]
0x174 0x40e4f084 e121f002  msr     cpsr_c, r2
0x178 0x40e4f088 e59c0018  ldr     r0, [ip, #0x18]
0x17c 0x40e4f08c e59c101c  ldr     r1, [ip, #0x1c]
0x180 0x40e4f090 e59ff000  ldr     pc, [pc]; lit @0x188 = 0x4005b90c
0x184 0x40e4f094 e320f000  nop
pool: @0x188=4005b90c @0x18c=40e4eb00 @0x190=5a5a0001 @0x194=3f00404a @0x198=3f004000 @0x19c=3f006001 @0x1a0=52454144 @0x1a4=3f006000
```

The tail literal `@0x188` is `0x4005B90C` in the proposed image and is patched to `0x4005B8C4` (`ZP_WORKER`) by `zp_image()` for the live zero-pop round (only word 98 changed; SHA `95d2994f…`). For `C_M4C` (428 B, SHA `76a9fef7…`; pool starts `0x18c`), the script's full decode shows the gate/request/copy-loop changes (107 words; `0x048 mov r0,#0x10000`, `0x04c add r3,r1,#0x160`, `0x050 cmp r3,r0`, `0x054 bhi`, `0x058 str r3,[ip,#0x3c]`, `0x05c nop`; copy loop at `0x0f0..0x118`; tail at `0x184 ldr pc`, `0x188 nop`, pool starts `0x18c`); its map maintenance is at `0x0d8..0x0ec` and its restore STR + maintenance + readback/verify at `0x140..0x184` with the same classes as `C_M4` (`DCCMVAU, DSB SY, TLBIMVA(0), DSB SY, ISB SY`; `0x15c ldr r2,[r3]`, `0x160 str [ip,#0x3c]`, `0x164 cmp`, `0x168 movne 0xE5`, `0x16c beq`, `0x170 str status`, `0x174..0x184 CPSR restore/tail`).

### A.5 VERIFY (`t437_verify.bin`, 316 B; printed in full by the script)

Zero CP15; all stores target `[ip, …]` (OUT); gates `L1[slot] == REQ+8`, record `OUT+0x34 == REQ+8`, memcmp 336 B PLACE + 115 B OUT-spare; status 1 / 0xE1 / 0xF0; tail `0x4005B8C4` (pool at `0x11c`). Full 71-word listing is in the script output (`decode VERIFY`).

---

## 9. Appendix B — script output summary

```
== INPUT HASH GATE ==  16/16 PASS (payloads, drivers, logs, tool source, C' builder, C' logs/capture, held L1 map)
== FULL INDEPENDENT DECODE ==  P1 110 code words, P2 109, S1 110, VERIFY 71, C_M4 98, C_M4C 99; all pool EAs in pool, all branches in-code, 0 BL
== CP15 CENSUS ==  8/5/8 words P1/P2/S1; 0 VERIFY; 7+7 C_M4/C_M4C; all capstone tuples agree
== OWNER'S GATE ==  frozen P1 FAIL @0x108,0x180; frozen P2 FAIL @0x144; S1 PASS; VERIFY PASS; C_M4 PASS; C_M4C PASS
== Q1 DIFF ==  P1 remap 0x0ec (0x7CF15406); P2 restore 0x128 (0x7CF1D406); S1 remap 0x0f4 + restore 0x158
== Q2 LOGS ==  run-5: 7 PASS pairs + ERROR; traceback 1313→1111→408→683; run-6: 5 PASS pairs + ERROR; traceback 1450→1221→507→782
== Q3 C' ==  9/9 zero-pop rounds PASS n=2; obs_L1=0, L1_post=0; C' restore-then-maintenance tail executed nine times
SELFTEST: 5/5 mutants caught (S1 ISB→ICIALLUIS, S1 restore src, P2 slot base, C' map literal, C' restore ISB→DSB)
checks: 396  fails: 0
```

*Offline, read-only, static. Report defects in this report/script; do not edit other agents' files. The lead owns canonical grades and Linear integration.*
