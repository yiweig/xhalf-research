# T-441 — The `lr`-clobber verification from the primary bytes

**Task:** T-441 (Linear `XHF-686`, under the route issue `XHF-652`; the HOLD comment of 2026-12-16; the failure record Failure X124 = `XHF-685`).
**Role:** `disassembly-analyst`. **Date:** 2026-12-16.
**Mode:** offline, read-only, static, decoder-only. No payload executed, no camera/USB/flash work, no Linear writes, no input modified, no firmware bytes committed. Payload binaries stay git-ignored; this report carries offsets, words and hashes only. Address model: APP slice `VA = 0x40000000 + file offset` (T-245 PROVISIONAL, same as T-438); payloads and C′ `BASE = 0x40E4EF10` (layout-B `CODE_VA`), `VA = BASE + offset`; every range is end-exclusive `[start, end)`.

**Owner's HOLD carried as hypothesis, bytes as judge (2026-12-16):** the seventh sitting (`OWNER-GO-T440-DRYRUN`) is VOID, nothing runs live, the camera stays off and stock. The owner's independent fresh-eyes review found the `lr`-clobber defect in every wedging/pending swap payload.

**Deliverable script:** `scripts/disassembly/t441_lr_clobber.py`
**SHA-256:** `be5099e463f4f859bff57818bd0ae81d616dc77026e67402218bd9d604d309e2`

```sh
.venv/bin/python3 scripts/disassembly/t441_lr_clobber.py             # 154/154 checks PASS (exit 0)
.venv/bin/python3 scripts/disassembly/t441_lr_clobber.py --self-test # 7/7 mutants caught, 154/154 PASS (exit 0)
```

Deterministic (two runs byte-identical), hash-gated (every pinned input verified before any decode; fail closed), read-only. Own ARMv7-A32 field decoder (all words classified, no unknown); capstone 5.0.7 and `scripts/analysis/xhalf.py` are the second decoders (word-by-word LR-write agreement with capstone; branch targets and literal EAs cross-checked against capstone and xhalf).

---

## 0. Claims at a glance

| # | Claim | Result | Grade |
|---|---|---|---|
| **1** | Hook entry `0x4005C6EC: blx r3` enters the payload with `lr = 0x4005C6F0` | **PASS** | CONFIRMED (slice bytes + own/capstone decode) |
| **2** | Tail-callee `0x4005B8C4` consumes `lr` (`push {r4,lr}` … `pop {r4,pc}`) and is the claimed 8-instruction body | **PASS** | CONFIRMED (slice bytes) |
| **3** | `memset 0x4000CDF0` leaves `r3 = 0` on the 4-byte-aligned 0x18-byte node case | **PASS** | CONFIRMED (decode + own instruction simulation; address-base mutant bites) |
| **4** | Exact tail-entry `lr` per payload + resulting path | **PASS** | CONFIRMED (static bytes; abort-class conditional on VA 0 unmapped; see §8) |
| **5** | The T-245 skeleton contract preserved `r0/r1/lr/sp`; the defect is a regression | **PASS** | CONFIRMED (T-245 report + script + decoded T-245 image + consumer 0x4005B90C) |
| **6** | Confounding: T-438's live-entry correlate is CONFOUNDED; lr-clobber has the complete mechanism; live-entry-restore safety stays UNKNOWN | **PASS** | CONFIRMED as documentation of the n=3 record + C′ 9/9 |

No input hash mismatch; no contradiction with a **validated** finding (two T-438/T-437 wording overstatements are scoped in §9).

**Answers in one paragraph.** The hook caller `0x4005C6EC` (`E12FFF33`, `blx r3`) leaves `lr = 0x4005C6F0`, and the payload's mandated tail-callee `0x4005B8C4` is exactly `push {r4,lr}; mov r0,r1; mov r4,r1; mov r2,#0x18; mov r1,#0; bl 0x4000CDF0; mov r0,r4; pop {r4,pc}` — it pops the *saved entry `lr`* into `pc`; `memset` leaves `r3 = 0` for the 4-aligned node. The acting paths of P2, S1, VERIFY and T440 all write `lr`: P2's second-loop `ldrb lr,[r2]` and VERIFY's `ldrb lr,[r1],#1` leave `lr = pem[450] = 0x0000000A` → `pop pc = 0x0000000A` (Prefetch-Abort path in the unmapped VA-0 page); S1's last write `add lr,pc,#0` @`0x15c` leaves `lr = 0x40E4F074` → pop returns to payload offset `0x164` (`ldr r2,[r3]`), with `r3 = 0` from the tail-callee's memset → Data-Abort path at VA 0; T440's last write wins over its copy-loop `ldrb lr`: `add lr,pc,#0` @`0x158` leaves `lr = 0x40E4F070` → pop returns to payload offset `0x160` (`ldr r2,[r3]`), `r3 = 0` → Data-Abort path at VA 0. P1 and all live-passing baselines (`t422_read`, `t424_sweep`, C′ m4/m4c proposed + zero-pop) never write `lr` → `lr = 0x4005C6F0` → normal return after `blx r3`. This was always the skeleton contract (T-245 preserved `r0/r1/lr/sp`, checked `lr` never written, and carried an `lr`-clobber mutant). The n=3 live record has restored-live-entry and clobbered-lr perfectly correlated; T-438's correlate survives only as a CONFOUNDED hypothesis, and live-entry-restore safety stays UNKNOWN until tested without the `lr` bug.

---

## 1. Inputs and method (all hashes verified by the script, fail closed)

| Input | Size / SHA-256 |
|---|---|
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (APP slice, READ-ONLY) | 14,910,464 B — `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| `build/payloads/t433_swap_p1.bin` (P1) | 472 B — `60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed` |
| `build/payloads/t433_swap_p2.bin` (P2) | 472 B — `66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4` |
| `build/payloads/t437_slice.bin` (S1) | 468 B — `0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0` |
| `build/payloads/t437_verify.bin` (VERIFY) | 316 B — `1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda` |
| `build/payloads/t440_alias.bin` (T440) | 464 B — `e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249` |
| `build/payloads/t422_read_code.bin` (T422) | 320 B — `79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2` |
| `build/payloads/t424_sweep_code.bin` (T424) | 456 B — `468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f` |
| `tools/h12/sidc-payload.py` (C′ image words) | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` |
| `scripts/disassembly/t289_cprime_image.py` (C′ builder) | `4f78e3ce14b2a69db637b5524cc401567bc3c0640c3130dad4b54270fee3fe4b` |
| C′ mode-4 image (`MR4_IMAGE_WORDS`, independently reproduced by `assemble()`) | 424 B — `2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337` |
| C′ continuation image (`MR4C_IMAGE_WORDS`) | 428 B — `76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72` |
| C′ zero-pop patches (`zp_image`: word 98/99 `0x4005B90C → 0x4005B8C4`, 1-word diff) | `95d2994f…` / `2dd870c5…` (full hex printed by the script) |
| `research/disassembly/T-245-readout-payload.md` | `c482a3c5f3f178e3548349930806a6fadd75cc81e4b80525b14ff1a6599ee5f4` |
| `scripts/disassembly/t245_readout_payload.py` | `84f9cb795e86b2383a2eaaff8de4ef55191848b6f841408427b3bb5688d60e1f` |
| `research/disassembly/T-438-wedge-restore-diff.md` | `27872a0ab848264a302bbdfc65a08f0305f7f75ac309d1cbc4f1da7a004022ab` |
| `scripts/disassembly/t438_decode.py` | `462eb02cda805bf5fada140a7bc3d503ea7a4339ef786b3e812778e790895c01` |
| `research/sessions/logs/t433-session-2026-12-16-r5.log` (run 5) | `493426c8a479b99a7a6412f09383b3e0503a3c50028b3ddf8cdd477cafe80e1f` |
| `research/sessions/logs/t437-session-2026-12-16.log` (run 6) | `daafd89a08620bcb57f61a02b70d99b35ac69e14e66d2638104dea427fc679fe` |
| `scripts/patches/t433_session_driver.py` (run 5 driver) | `13f423f03d4e51d8c9e9d53ebe1b3cbb7afcfa8ffd55fad4838f7cbf3323dac1` |
| `scripts/patches/t437_session_driver.py` (run 6 driver) | `90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152` |
| C′ logs (round 1; continuation; service region) | `158f6b7f…`; `b83263f9…`; `ee000122…` (full hashes in the script) |

**Supplementary (untracked, not committed, not a gate input):** the 451-B `owner_pub.pem` in the worktree (`14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608`), last byte **`0x0A`**. Both run logs record `owner_pub.pem: 451 B (the 451 B gate)`; both drivers split it `part1, part2 = pem[:336], pem[336:]`. The script checks the last byte when the file is present (and prints a symbolic note if absent, so the committed script remains runnable on a clean checkout).

**Method.** Each code region is decoded word-by-word from the little-endian word by the script's own decoder (class, raw fields, registers written/read, branch targets recomputed `(va+8)+(sext24<<2)`, literal EAs recomputed `va+8±imm12`); capstone must decode every word to one 4-byte instruction and must agree on LR-write for every word; branches and literal EAs are also cross-checked against `xhalf.branch_target` / `xhalf._ldr_literal_fields`. Literal loads in payload/C′/T-245 code are asserted into their pool range and their values read from the bytes. The script fails closed on any hash or decoder disagreement.

---

## 2. Claim 1 — the hook entry `0x4005C6EC: blx r3` → `lr = 0x4005C6F0` (PASS)

Decoded from the hash-verified APP slice (slice offsets `[0x5C6D8, 0x5C6F4)`; VA = `0x40000000 + offset`):

| VA | slice off | word | own decode | capstone |
|---|---|---|---|---|
| `0x4005C6D8` | `0x5C6D8` | `E592388C` | `ldr r3, [r2, #0x88c]` | `ldr r3, [r2, #0x88c]` |
| `0x4005C6DC` | `0x5C6DC` | `E3530000` | `cmp r3, #0x0` | `cmp r3, #0` |
| `0x4005C6E0` | `0x5C6E0` | `0A00000A` | `beq 0x4005C710` | `beq #0x4005c710` |
| `0x4005C6E4` | `0x5C6E4` | `E1A00005` | `mov r0, r5` | `mov r0, r5` |
| `0x4005C6E8` | `0x5C6E8` | `E1A01004` | `mov r1, r4` | `mov r1, r4` |
| **`0x4005C6EC`** | `0x5C6EC` | **`E12FFF33`** | **`blx r3`** | **`blx r3`** |
| **`0x4005C6F0`** | `0x5C6F0` | `E2507000` | `subs r7, r0, #0x0` | `subs r7, r0, #0` |

- Own decoder classifies `E12FFF33` as **BLX(register)**: fixed bits `27:4 = 0x12FFF3` (`(w & 0x0FFFFFF0) == 0x012FFF30`), `Rm = 3`; it writes `lr = address of next instruction = 0x4005C6EC + 4 = 0x4005C6F0` in ARM state (bit0 = 0). Capstone agrees (`blx r3`).
- The instruction at `0x4005C6F0` is `subs r7,r0,#0`; the hook consumes `r0 != 0` as success (`bne 0x4005C710`). The call is guarded by the null-slot test `cmp r3,#0; beq 0x4005C710` on the pointer loaded at `[r2,#0x88c]` (`0x40E4F14C = REC+0x124A` for k=1 per T-276/T-280; installed worker `0x4005B8C4`).
- Sibling hook (the T-245 k=0 FreeNode hook, for claim 5): `0x4005C528` is also `E12FFF33` (`blx r3`), next instruction `0x4005C52C` → `lr = 0x4005C52C`.

**Result: PASS.** The caller at `0x4005C6EC` enters the payload with `lr = 0x4005C6F0`.

---

## 3. Claim 2 — the tail-callee `0x4005B8C4` consumes `lr` (PASS)

Full body `[0x4005B8C4, 0x4005B8E4)` (slice offsets `[0x5B8C4, 0x5B8E4)`, 8 words; next function starts `0x4005B8E4`):

| VA | slice off | word | own decode | capstone |
|---|---|---|---|---|
| `0x4005B8C4` | `0x5B8C4` | `E92D4010` | `push {r4, lr}` | `push {r4, lr}` |
| `0x4005B8C8` | `0x5B8C8` | `E1A00001` | `mov r0, r1` | `mov r0, r1` |
| `0x4005B8CC` | `0x5B8CC` | `E1A04001` | `mov r4, r1` | `mov r4, r1` |
| `0x4005B8D0` | `0x5B8D0` | `E3A02018` | `mov r2, #0x18` | `mov r2, #0x18` |
| `0x4005B8D4` | `0x5B8D4` | `E3A01000` | `mov r1, #0x0` | `mov r1, #0` |
| `0x4005B8D8` | `0x5B8D8` | `EBFEC544` | `bl 0x4000cdf0` | `bl #0x4000cdf0` |
| `0x4005B8DC` | `0x5B8DC` | `E1A00004` | `mov r0, r4` | `mov r0, r4` |
| `0x4005B8E0` | `0x5B8E0` | `E8BD8010` | `pop {r4, pc}` | `pop {r4, pc}` |

- `push {r4,lr}` (`STMDB sp!`): register list `0x4010` = `{r4, lr}` — the **saved lr** is stored in its stack slot.
- `pop {r4,pc}` (`LDMIA sp!`): register list `0x8010` = `{r4, pc}` — **pc is loaded from exactly the slot where lr was pushed**. Therefore the return target of the tail-callee is the caller's `lr` at `0x4005B8C4` entry.
- `bl 0x4000CDF0` at `0x4005B8D8`: branch target recomputed `(0x4005B8D8+8)+(sext24(0xFEC544)<<2) = 0x4000CDF0` (capstone and xhalf agree). Note: the BL itself writes `lr = 0x4005B8DC` inside the callee; `memset` returns through that `lr`, and the final `pop {r4,pc}` restores `pc` from the **stack-saved entry lr**, not from the live `lr` register. The owner's "consumes lr as its return address" is exact via the stack slot.
- Sibling consumer (T-245's tail target) `0x4005B90C`: `E92D4038` = `push {r3,r4,r5,lr}` (list `0x4038`, includes lr); its two returns at `0x4005B9E0` and `0x4005B9F0` are `E8BD8038` = `pop {r3,r4,r5,pc}` (list `0x8038`). It also consumes lr the same way.

**Result: PASS.** The claimed instruction sequence is byte-exact; `lr` is consumed as the tail-callee's return address.

---

## 4. Claim 3 — `memset 0x4000CDF0` register effects (PASS)

Full body `[0x4000CDF0, 0x4000CEB0)` (48 words; next function starts `0x4000CEB0`), decoded by the script. The path executed for `r0 = node` (4-byte aligned), `r1 = 0`, `r2 = 0x18` (called from `0x4005B8C4` with `r0 = r1_original = node`, `r1 = 0`, `r2 = 0x18`):

```
0x4000CDF0  E1A0C000  mov  ip, r0                 ; ip = node
0x4000CDF4  E3520004  cmp  r2, #4                 ; 0x18 >= 4 -> not below
0x4000CDF8  3A000028  blo  0x4000CEA0             ; not taken
0x4000CDFC  E21110FF  ands r1, r1, #0xff          ; r1 = 0, Z=1
0x4000CE00  11811401  orrne r1, r1, r1, lsl #8    ; skipped (Z=1)
0x4000CE04  11811801  orrne r1, r1, r1, lsl #16   ; skipped
0x4000CE08  E26C3000  rsb  r3, ip, #0             ; r3 = -node
0x4000CE0C  E2133003  ands r3, r3, #3             ; node 4-aligned -> r3 = 0, Z=1
0x4000CE10  0A000003  beq  0x4000CE24             ; taken
0x4000CE24  E3520040  cmp  r2, #0x40              ; 0x18 < 0x40 -> C=0
0x4000CE28  3A000015  blo  0x4000CE84             ; taken
0x4000CE84  E212303C  ands r3, r2, #0x3c          ; r3 = 0x18 = 24, Z=0
0x4000CE88  0A000002  beq  0x4000CE98             ; not taken
0x4000CE8C  E2533004  subs r3, r3, #4             ; 0x18 -> 0x14 ... -> 0
0x4000CE90  E48C1004  str  r1, [ip], #4           ; 6 word stores of 0, ip += 4
0x4000CE94  1AFFFFFC  bne  0x4000CE8C             ; loop back until r3=0
0x4000CE98  E2122003  ands r2, r2, #3             ; 0x18 & 3 = 0, Z=1
0x4000CE9C  012FFF1E  bxeq lr                     ; return, r3 = 0, r2 = 0
```

- The script's own simulation of these real decoded words (node base `0x40E62C58`, the recorded k=1 node0, 4-aligned) terminates with **`r3 = 0`**, `r2 = 0`, 6 word zero-stores over `[node, node+0x18)` (`[0x40E62C58, 0x40E62C70)`).
- **Address/base mutant (script, and checked in `--self-test`):** with the node base changed to `node+2` (2-byte unaligned) the alignment compare at `0x4000CE0C` is non-zero and the byte-align loop at `0x4000CE14..0x4000CE20` executes — a different store pattern (byte stores). The `r3 = 0` result thus depends on the compared node **address**, not just a branch flip; the script asserts the mutant takes the alternate path. The alternate `ands r3,r3,#3` mask mutant (`#3 -> #0`) is also caught.
- The script separately asserts the word-level branch targets/words for the other paths (`0xCDF8 -> 0xCEA0`, `0xCE50..0xCE80` large-block path, `0xCEA0..0xCEAC` byte tail + `bx lr`).

**Result: PASS.** On the 4-byte-aligned node case (`r2 = 0x18`), `memset` returns with **`r3 = 0`** (and performs 6 word zero-stores over the 0x18-byte node). This is what the S1/T440 re-entry relies on.

---

## 5. Claim 4 — exact tail-entry `lr` and resulting path per payload (PASS)

### 5.1 LR-write census (own decode + capstone/xhalf cross-checked)

Every code word of every image is decoded; the complete list of instructions that write register 14 (`lr`) in each image:

| Image | code range | lr-writing instructions (offset, VA, word, decode) |
|---|---|---|
| **P1** (472 B) | `[0x0,0x1b8)` (110 w) | **none** |
| **P2** (472 B) | `[0x0,0x1b4)` (109 w) | `0x0c8` `0x40E4EFD8` `E5D2E000` `ldrb lr,[r2]`; `0x0ec` `0x40E4EFFC` `E5D2E000` `ldrb lr,[r2]` |
| **S1** (468 B) | `[0x0,0x1b8)` (110 w) | `0x07c` `0x40E4EF8C` `E1A0E003` `mov lr,r3`; `0x0f8` `0x40E4F008` `E28FE000` `add lr,pc,#0`; `0x118` `0x40E4F028` `E4D2E001` `ldrb lr,[r2],#1`; `0x15c` `0x40E4F06C` `E28FE000` `add lr,pc,#0` |
| **VERIFY** (316 B) | `[0x0,0x11c)` (71 w) | `0x0b8` `0x40E4EFC8` `E4D1E001` `ldrb lr,[r1],#1`; `0x0d8` `0x40E4EFE8` `E4D1E001` `ldrb lr,[r1],#1` |
| **T440** (464 B) | `[0x0,0x1b0)` (108 w) | `0x0e4` `0x40E4EFF4` `E28FE000` `add lr,pc,#0`; `0x114` `0x40E4F024` `E4D2E001` `ldrb lr,[r2],#1`; `0x158` `0x40E4F068` `E28FE000` `add lr,pc,#0` |
| **T422** (320 B) | `[0x0,0x11c)` (71 w) | **none** |
| **T424** (456 B) | `[0x0,0x1a0)` (104 w) | **none** |
| **C′ m4** (424 B) | `[0x0,0x188)` (98 w) | **none** |
| **C′ m4c** (428 B) | `[0x0,0x18c)` (99 w) | **none** |
| **C′ m4/m4c zero-pop** (1-word tail patch) | same code | **none** (instruction words unchanged) |
| **T-245** (280 B) | `[0x0,0xfc)` (63 w) | **none** |

### 5.2 Tail sites (all `ldr pc,[pc,#imm]`, EA recomputed, pool word read)

| Image | tail offset / VA | instruction | literal pool @off = value |
|---|---|---|---|
| P1 | `0x1b4` / `0x40E4F0C4` | `ldr pc,[pc,#0x18]` | `@0x1d4 = 0x4005B8C4` |
| P2 | `0x1a4` / `0x40E4F0B4`; `0x1b0` / `0x40E4F0C0` | `ldr pc,[pc,#0x28]`; `ldr pc,[pc,#0x1c]` | `@0x1d4 = 0x4005B8C4` (both) |
| S1 | `0x1b4` / `0x40E4F0C4` | `ldr pc,[pc,#0x14]` | `@0x1d0 = 0x4005B8C4` |
| VERIFY | `0x118` / `0x40E4F028` | `ldr pc,[pc,#0x18]` | `@0x138 = 0x4005B8C4` |
| T440 | `0x1ac` / `0x40E4F0BC` | `ldr pc,[pc,#0x18]` | `@0x1cc = 0x4005B8C4` |
| T422 | `0x118` / `0x40E4F028` | `ldr pc,[pc,#0x1c]` | `@0x13c = 0x4005B8C4` |
| T424 | `0x19c` / `0x40E4F0AC` | `ldr pc,[pc,#0x20]` | `@0x1c4 = 0x4005B8C4` |
| C′ m4 (proposed) | `0x180` / `0x40E4F090` | `ldr pc,[pc,#0]` | `@0x188 = 0x4005B90C` |
| C′ m4c (proposed) | `0x184` / `0x40E4F094` | `ldr pc,[pc,#0]` | `@0x18c = 0x4005B90C` |
| C′ m4/m4c zero-pop | same | same | `@0x188`/`@0x18c` patched to `0x4005B8C4` |
| T-245 | `0x0f4` / `0x40E4E9F4` | `ldr pc,[pc,#0]` | `@0xfc = 0x4005B90C` |

Every payload/C′/T-245 literal load resolves into its pool; all tail targets are `0x4005B8C4` (k=1 worker) or `0x4005B90C` (k=0 installed hook), both of which consume `lr` via `push`/`pop {…,pc}` (§2, §3).

### 5.3 Per-image exact `lr` at the tail call and the resulting path

Entry `lr = 0x4005C6F0` from the hook `0x4005C6EC: blx r3` for every image. Each payload has a counter guard (`cmp r3, 0x5A5A0001; bne tail-only`) so a pop has one **acting** invocation and one **no-op** invocation; the no-op path of every payload executes only the tail reload and writes no `lr` (checked per image below). The acting path is the one that clobbers.

#### P1 — `t433_swap_p1.bin` (untouched completing control) — PASS

- `lr` writes: **none anywhere** (both acting and no-op paths). The copy loop's byte temp is `r0` (`ldrb r0,[r2],#1`), not `lr`.
- Tail-entry `lr` = entry `0x4005C6F0` → tail-callee saves it, `bl memset` uses `lr = 0x4005B8DC` internally, `pop {r4,pc}` loads `pc = 0x4005C6F0` = the instruction after `blx r3` (`subs r7,r0,#0`; tail-callee returns `r0 = node` non-zero → `bne 0x4005C710` success). **Normal return.**
- This is the completing live payload of run 5 (status 1, counter advanced; T-438 §3.2).

#### P2 — `t433_swap_p2.bin` (run-5 wedge, red LED) — PASS

- `lr` writes: exactly `0x0c8` and `0x0ec`, both `ldrb lr,[r2]` (capstone: `ldrb lr, [r2]`). Each loop compares a span byte (`r0 = ldrb [r1],#1`) with an expected PEM byte in `lr`.
- First loop: `movw r3,#0x150` = 336; expected stream `r2 = PLACE 0x40E4E900` (pem1). Second loop: `0x0e0 ldr r2,=0x40E4EB40` (pool `@0x1d0`; `OUT+0x40` = pem2, 115 B); `0x0e4 movw r3,#0x73` = **115**; body `0x0e8 ldrb r0,[r1],#1; 0x0ec ldrb lr,[r2]; 0x0f0 add r2,r2,#1; 0x0f4 cmp r0,lr; 0x0f8 bne fail; 0x0fc subs r3,r3,#1; 0x100 bne 0x40E4EFF8` (target = offset `0x0e8`, recomputed). On the **matching-data success path** the 115th iteration executes `0x0ec ldrb lr,[r2]` with `r2 = 0x40E4EB40 + 114 = 0x40E4EBB2` → **`lr = pem2[114] = pem[450]`**.
- The 451-B PEM is split by both drivers as `pem[:336]` / `pem[336:]` (pinned source lines; run logs record owner_pub.pem 451 B). The worktree's 451-B `owner_pub.pem` ends **`0x0A`** (line 451, `-----END PUBLIC KEY-----\n`); so **`lr = 0x0000000A`** under matching data. (Mismatch path branches to the F0 verdict with `lr` = the mismatching expected PEM byte — also clobbered.)
- No `lr` write after `0x0ec`; tail site `0x1a4` (and no-op `0x1b0`; the no-op path `0x1a8..0x1b0` has no `lr` write) → `0x4005B8C4`. Tail-callee `mov r0,r1; mov r4,r1; mov r2,#0x18; mov r1,#0; bl memset; mov r0,r4; pop {r4,pc}` → **`pc = 0x0000000A`**.
- **Path:** instruction fetch at `0x0000000A` lies in the VA-0 page (bits `[12)` zero, bit1 = 1); with VA 0 unmapped (recorded stock state `L1[0] == 0`, T-438 §4.1/T-289; per-boot L1[0] not re-measured in run 5/6 — see §8) this is a **Prefetch Abort**. Even if the core first aligns pc to `0x00000008`, the fetch is still in the unmapped VA-0 page → Prefetch Abort.

#### S1 — `t437_slice.bin` (run-6 wedge, green LED) — PASS

- `lr` writes in code order: `0x07c mov lr,r3` (slice-end value used at `0x0b8 add r2,r1,lr`); `0x0f8 add lr,pc,#0` (value `0x40E4F008+8 = 0x40E4F010`, after_maint1; maintenance block returns via `0x190 bx lr`); `0x118 ldrb lr,[r2],#1` (336-byte slice copy loop byte temp); **`0x15c add lr,pc,#0` — the last `lr` write before the tail**, value `(0x40E4F06C)+8 = 0x40E4F074 = BASE + 0x164` ("after_maint2").
- After `0x15c`: `0x160 b 0x40E4F08C` (maintenance block), `0x17c..0x18c` CP15 quintet ending `0x18c MCR p7,c5,4` (ISB), `0x190 bx lr` → returns to `0x40E4F074` (offset `0x164`). The range `(0x15c, 0x1b8)` contains **no `lr` write** (checked). Tail site `0x1b4` → `0x4005B8C4`. **Tail-entry `lr = 0x40E4F074`.**
- Tail-callee: `push {r4,lr}` saves `0x40E4F074`; `bl memset` with `r0 = node` → **`r3 = 0`** (claim 3); after memset only `mov r0,r4` and `pop {r4,pc}` execute (neither writes `r3`). **`pop pc = 0x40E4F074`** → re-enters the payload at offset **`0x164`**, which is word `E5932000` = **`ldr r2,[r3]`** (capstone `ldr r2, [r3]`).
- **Path:** on re-entry `r3 = 0` (from memset; the intended first pass had `r3 = slot 0x3F005F3C` loaded at `0x14c`, but the tail-callee's memset overwrote `r3`). `ldr r2,[r3=0]` is a **data load from VA 0**; with VA 0 unmapped this is a **Data Abort**. (If VA 0 were mapped, the path would continue through `0x168..0x178`, reach the tail `0x1b4` with `lr` still `0x40E4F074`, and re-enter `0x164` again — a loop; the first access is VA 0.) The no-op path (`0x020 bne 0x1ac` → `0x1ac..0x1b4`) has no `lr` write and returns cleanly.

#### VERIFY — `t437_verify.bin` — PASS

- `lr` writes: `0x0b8` and `0x0d8`, both `ldrb lr,[r1],#1` (post-index byte loads; capstone agrees). First loop compares 336 B (`movw r3,#0x150`; expected stream `r2 = PLACE 0x40E4E900`, pem1); second loop: `0x0d0 ldr r2,=0x40E4EB40` (pool `@0x134`, pem2); `0x0d4 movw r3,#0x73` = 115; body `0x0d8 ldrb lr,[r1],#1; 0x0dc ldrb r0,[r2],#1; 0x0e0 cmp lr,r0; 0x0e4 bne fail(0x40E4F010); 0x0e8 subs r3,r3,#1; 0x0ec bne 0x40E4EFE8` (target = offset `0x0d8`). Under matching data the 115th iteration loads span byte 450 → **`lr = pem[450] = 0x0000000A`**.
- No `lr` write after `0x0d8`; tail site `0x118` → `0x4005B8C4`; tail-callee pops **`pc = 0x0000000A`** → **Prefetch-Abort path** (same as P2). Note: on a data-mismatch (F0) the loop exits early with `lr` = the mismatching span byte (still a corrupted return address); only an E1 gate-refusal before the loops leaves `lr = 0x4005C6F0` (clean). The acting swap verify with gates passing therefore clobbers `lr` on both match and mismatch.
- **Still present in the pending package** (T-437 verify is reused unchanged by T-440).

#### T440 — `t440_alias.bin` (pending seventh-sitting alias payload) — PASS (last-lr-wins)

- `lr` writes in code order: `0x0e4 add lr,pc,#0` → `0x40E4EFF4+8 = 0x40E4EFFC` (after_maint1; return from first maint via `0x188 bx lr`); `0x114 ldrb lr,[r2],#1` (slice copy loop into the alias; byte temp = copied PEM byte); **`0x158 add lr,pc,#0` — the last `lr` write before the tail**, value `(0x40E4F068)+8 = 0x40E4F070 = BASE + 0x160` (after_maint2).
- **Last-lr-wins analysis:** the copy loop at `0x114` (which executes on the acting path before the restore/clear section) writes a PEM byte into `lr`, but the later `0x158 adr lr` overwrites it before the tail. The script asserts `0x114 < 0x158`, that no `lr` write exists after `0x158` (`(0x158,0x1b0)`), and tail site `0x1ac` → `0x4005B8C4`. **Surviving tail-entry `lr = 0x40E4F070`.**
- Tail-callee saves `0x40E4F070`, calls memset (`r3 = 0`), pops **`pc = 0x40E4F070`** → re-enters the payload at offset **`0x160`**, word `E5932000` = **`ldr r2,[r3]`** (capstone `ldr r2, [r3]`). With `r3 = 0` from memset → **Data-Abort path at VA 0**. No-op path (`0x1a4..0x1ac`) has no `lr` write.

#### Passing baselines — PASS

| Image | `lr` writes | tail-entry `lr` | tail target | pop `pc` | outcome |
|---|---|---|---|---|---|
| T422 `t422_read_code.bin` | none | `0x4005C6F0` | `0x4005B8C4` | `0x4005C6F0` | normal return |
| T424 `t424_sweep_code.bin` | none | `0x4005C6F0` | `0x4005B8C4` | `0x4005C6F0` | normal return |
| C′ m4 (proposed) | none | `0x4005C6F0` | `0x4005B90C` | `0x4005C6F0` | normal return (0x4005B90C consumes lr same way) |
| C′ m4c (proposed) | none | `0x4005C6F0` | `0x4005B90C` | `0x4005C6F0` | normal return |
| C′ m4/m4c live zero-pop | none | `0x4005C6F0` | `0x4005B8C4` | `0x4005C6F0` | normal return |

The C′ m4/m4c images are extracted from the pinned `MR4_IMAGE_WORDS` / `MR4C_IMAGE_WORDS`, hashes re-verified, `assemble()` reproduces the 424-B m4 image byte-for-byte, and the zero-pop patch is exactly one word (word 98 for m4 / word 99 for m4c: `0x4005B90C → 0x4005B8C4`), instruction words unchanged. The nine clean C′ rounds are therefore consistent with a clean `lr` (`0x4005C6F0`) returning normally.

**Result: PASS.** All six pending/wedging payloads' acting paths and the passing baselines are accounted for from the bytes.

---

## 6. Claim 5 — the T-245 skeleton contract preserved `r0/r1/lr/sp` (PASS)

- **T-245 report** (`research/disassembly/T-245-readout-payload.md`, SHA gated):
  - D3 row: "only `r2/r3/r12` written; `r0/r1/lr/sp` preserved; … tail `ldr pc,[pc,#0]` to `0x4005B90C`" (line 24).
  - §5.2: "Written registers: `r2`, `r3`, `r12` only … `lr` is never written; `sp` is never touched" and "the tail `ldr pc,[pc,#0]` performs no link, so `lr = 0x4005C52C` reaches the installed hook exactly as FreeNode's `blx` left it, and the installed hook's `bx lr` returns to FreeNode" (lines 246–248).
  - A2 checklist: "`r2/r3/r12` only; `r0/r1/lr/sp` preserved" (line 395); A7 mutations: "(cap, slot-address shift, **lr clobber**, tail bit) are each caught by the named check(s)" (line 400).
- **T-245 script** (SHA gated) asserts `D3.9 r0/r1/lr/sp are never written`, `D1.3 the tail contract holds (r0/r1/lr/sp intact, pc = hook)`, includes the `MUTANT mov lr,r3` (`0xE1A0E003`) under mutation `clobber` and expects `D3.8`/`D3.9` to catch it; its image SHA pin is `66e37acf45f10e2806c3623204b3c139868c5b92e7ec78a61266553c655acc43` (280 B).
- **Decoded T-245 image** (from the pinned script's `HAND`, SHA re-verified): code `[0,0xfc)` = 63 words; **zero `lr` writes** by own decoder + capstone; tail `0xf4 ldr pc,[pc,#0]` → literal `@0xfc = 0x4005B90C`. The T-245 hook at `0x4005C528` is `E12FFF33 blx r3` → `lr = 0x4005C52C` (decoded from the slice), and its tail consumer `0x4005B90C` saves `lr` in `push {r3,r4,r5,lr}` and returns via `pop {r3,r4,r5,pc}` (decoded from the slice). The contract's rationale is exactly the same: the tail consumer consumes `lr`.
- **Conclusion:** preserving `lr` was an explicit, checked part of the original payload contract (with a dedicated lr-clobber mutant). The T-433/T-437/T-440 payloads' use of `lr` as a scratch register is a **regression from the skeleton convention**, not a new convention.

**Result: PASS.**

---

## 7. Claim 6 — the confounding analysis (PASS as documentation)

### 7.1 The n=3 live record + C′ contrast

| Run / payload | Outcome | Restored the live L1 entry? | Clobbered `lr`? | Predicted path from bytes | LED recorded |
|---|---|---|---|---|---|
| run-5 **P1** (`60abdfb6…`, completed) | completed (status 1, counter advanced; slot left remapped RW) | **No** (remap only; no restore STR in P1) | **No** (`lr` untouched = `0x4005C6F0`) | normal return after `blx r3` | — |
| run-5 **P2** (`66147bc2…`, hung) | hung at the armed payload pop | **Yes** (restore STR `0x128`, stock RO `0x7CF1D406`) | **Yes** (`ldrb lr,[r2]` → `0x0A` on match) | `pop pc = 0x0000000A` → Prefetch Abort (VA-0 page) | **solid red** |
| run-6 **S1** (`0414a294…`, hung) | hung at the armed payload pop | **Yes** (restore STR `0x158`, stock RO `0x7CF1D406`) | **Yes** (`add lr,pc,#0` @`0x15c` → `0x40E4F074`) | `pop pc = 0x40E4F074` → re-entry `0x164 ldr r2,[r3=0]` → Data Abort (VA 0) | **solid green** |
| **C′** m4/m4c ×9 (clean) | 9/9 clean rounds (`1 + 3 + 5` PASS n=2 counted from the pinned logs) | **No** (unused `L1[0]`; `obs_L1==0`, `L1_post==0`) | **No** (`lr` untouched = `0x4005C6F0`) | normal return after `blx r3` | not recorded |

### 7.2 The statement

- The n=3 live record has **two binary factors perfectly correlated**: restored-the-live-entry (yes/no) and clobbered-lr (yes/no). Run-5 P1 has neither; run-5 P2 and run-6 S1 have both. C′ ×9 has neither (an unused entry **and** a clean `lr`) and is therefore consistent with **both** explanations.
- **T-438's live-entry-restore correlate survives as a hypothesis but is CONFOUNDED** — not refuted, not confirmed. T-438 correctly graded it PROVISIONAL (n=3) with mechanism UNKNOWN; the `lr`-clobber now supplies a complete, byte-level mechanism for both hangs.
- **The `lr`-clobber has the complete mechanism**: P2 and S1 (and VERIFY/T440) each write `lr` on the acting path; the tail-callee consumes the saved `lr` into `pc`; the two distinct corrupted return values produce the two distinct predicted abort classes (pc=`0x0A` instruction fetch in VA-0 page → Prefetch-Abort path; re-entry `ldr r2,[r3=0]` → Data-Abort path).
- **Live-entry-restore safety stays UNKNOWN until tested without the `lr` bug.** (The alias route (c) never writes the live entry and with a fixed `lr` would test the alias sequence, not the live-entry restore; a lr-preserving rebuild of the T-437 live-entry slice/verify (route option 1) is the experiment that unconfounds the restore hypothesis.)
- **What T-438's decode DID see:** the decode was correct — the lr-writing instructions were decoded and listed:
  - T-438 report §2.3 lists S1 `0x15c add lr,pc,#0 ; adr lr = 0x40E4F074 (after_maint2)` (line 147) and `0x190 bx lr ; -> 0x40E4F074` (line 154);
  - Appendix A.2 lists P2 `0x0c8 … ldrb lr, [r2]` (line 562) and `0x0ec … ldrb lr, [r2]` (line 571);
  - Appendix A.3 lists S1 `0x07c … mov lr, r3` (line 658), `0x0f8 … add lr, pc, #0` (line 689), `0x118 … ldrb lr, [r2], #1` (line 697), `0x15c … add lr, pc, #0` (line 714).
  - The T-437 validation V4 (§ lines 185–196) even recomputed `lr = 0x40E4F010 / 0x40E4F074` for the `adr lr,after` helper return and verified the `bx lr` trace; it treated `lr` only as the helper's return register, not as a live-out value at the payload tail.
  - The **lethality interpretation** was missing, not the decode: every emulator initialised `lr = 0` (`t433_gates.py:207`, `t437_gates.py:199`, `t440_emulator.py:78`, `tests/t440-validate.py:201`), halted at the tail target / checked `final_pc == 0x4005B8C4` and `r4–r11`/`sp`, and **never asserted `lr` preserved at tail entry** (`t437_gates.py:538–539`; `tests/t440-validate.py:365` `r4-r11 untouched, sp preserved, tail 0x4005B8C4`).

**Result: PASS** (documented; no live conclusions promoted; live-entry safety remains UNKNOWN).

---

## 8. LED / abort-class mapping status

- **Static mechanisms (from the bytes):** P2 and VERIFY `pop pc = 0x0000000A` → instruction fetch from the VA-0 page → **Prefetch-Abort path**; S1 `pop pc = 0x40E4F074` → `ldr r2,[r3=0]` and T440 `pop pc = 0x40E4F070` → `ldr r2,[r3=0]` → **Data-Abort path** at VA 0. The register/instruction mechanisms are CONFIRMED (vector/instruction fetch at `0x0A`; data load at `r3=0`).
- **Conditional premise — VA 0 unmapped:** the recorded stock state is `L1[0] == 0` (observed in all nine C′ rounds, T-438 §4.1; TTBCR.N = 1 measured on 2026-12-02), and T-438 records that `L1[0]` was **not re-measured** on the run-6 boot (nor in run 5). The abort-class prediction is therefore CONFIRMED conditional on the recorded stock L1[0]=0 state; per-boot L1[0]=0 on 2026-12-16 is UNKNOWN from these inputs (a power cycle restores stock RAM state; no observation contradicts it). Also note `0x0A` has bit1=1: if the core aligns pc on fetch the fault is a translation fault; if it takes an alignment fault first it is still in the instruction-abort (Prefetch Abort) class.
- **LED colour ↔ abort-class mapping:** **PROVISIONAL / not proved by these bytes.** The two observed LED colours (run-5 P2 red, run-6 S1 green — logged in the run-6 commit message `e9974fc` and route record) match the two distinct predicted abort classes (P2 prefetch vs S1 data), but the firmware slice contains no LED-state semantics and there is no console/abort-status capture; "red = Prefetch Abort, green = Data Abort" is a two-sample inference, not an established mapping. Do not claim the LED proves a specific abort class from the bytes alone.

---

## 9. Corrections / contradictions scoped (none with a validated hardware finding)

- **T-437 validation V6 "READY" / T-438 "the payload's own post-restore path is clean … in the bytes" (T-438 §5 item 3, line 356):** scoped. T-438's statement is true of the *post-restore memory accesses/CP15 sequence* it was grading, but the acting paths are **not** clean in the bytes: they clobber `lr`, which the tail-callee consumes. T-437 validation V4 decoded `lr = 0x40E4F074` but did not carry it to payload return; its `lr`-preservation claim was not in its check set. This is the same class of gap the owner's HOLD already records; no validated (INDEPENDENT) finding is contradicted, and the T-438 correlate grade (PROVISIONAL) stands with the confound now documented.
- **Earlier corroboration:** T-280 §2.1 already documented the hook `0x4005C6EC blx r3 (lr = 0x4005C6F0)` and the worker `0x4005B8C4 push {r4,lr} … pop {r4,pc}` (lines 105, 135) — the bytes have always agreed; the later swap chain did not carry the lr-preservation invariant into its payloads or emulators.
- **T-437 verify and T-440 alias are still defective** (`1b6877c5…`, e3089259…); both are in the pending package, and running them as built would clobber `lr` on their acting invocations (verify: Prefetch-Abort path; alias: Data-Abort path). No rebuild was performed under T-441 (Tier-0 verification only; no Tier-1 rebuild without the owner's route decision).

---

## 10. Reproduce / artifacts

```sh
.venv/bin/python3 scripts/disassembly/t441_lr_clobber.py             # 154/154 PASS, exit 0
.venv/bin/python3 scripts/disassembly/t441_lr_clobber.py --self-test # + 7/7 mutants caught, exit 0
```

- Script: `scripts/disassembly/t441_lr_clobber.py`, SHA-256 `be5099e463f4f859bff57818bd0ae81d616dc77026e67402218bd9d604d309e2`; deterministic; hash-gated; read-only; exits 2 on input hash mismatch (BLOCKED), 1 on a failed check.
- Self-test mutants (all caught): tail-callee `push` without lr; `pop {r4,lr}` (no pc pop); P2 `ldrb lr → ldrb r0`; hook `blx → bx`; S1 `adr lr` immediate +4 (address mutant); S1 tail literal `0x4005B8C4 → 0x4005B90C`; memset alignment-mask mutant. The memset address/baseline mutant (`node+2` → byte-align path) is checked in the main run.
- No payload/firmware bytes committed; payloads remain in the git-ignored `build/payloads/`; the report carries only offsets/words/hashes.
- No camera, USB, flash, or Linear writes; no live work; the owner's HOLD stands.

---

## 11. Remaining unknowns + single best next experiment

**Unknowns (kept UNKNOWN):**
1. **Live-entry-restore safety** without the `lr` bug — CONFOUNDED in the n=3 record; requires a lr-preserving live-entry round after the owner's route decision.
2. **LED colour ↔ abort-class mapping** — two-sample inference matching the two predicted abort classes; no direct abort-status/LED-semantics evidence.
3. **Per-boot `L1[0] == 0`** on the 2026-12-16 boots (recorded stock state from 2026-12-02 C′ rounds; not re-measured in run 5/6) — conditions the Prefetch/Data-Abort classification at VA 0.
4. Whether the two wedges' unhappiness actually reached the predicted abort handlers (no console/abort capture; the pop never returned) — the mechanism predicts the abort classes; the wedge record cannot show the handler dumping.

**Single best next experiment (offline first; Tier-1 rebuild requires the owner's route decision; any live round requires a fresh Tier-3 go):**
**Rebuild the T-437 live-entry slice + verify with `lr` preserved** (never write `lr` in either payload; use another scratch register or save/restore it around any temporary use), fold in the owner's §2 co-defect fixes, and make a **non-zero `lr` sentinel `0x4005C6F0` preservation gate + an `lr`-clobber mutant** mandatory in the emulator, gate suite, validator and every future payload test (asserting the saved `lr` slot at tail entry equals `0x4005C6F0`, not just `final_pc == 0x4005B8C4`). Then, under the owner's route decision and a fresh Tier-3 go with the standing wedge protocol, the smallest discriminating live round is the lr-preserving T-437 live-entry restore (sitting-1 scope, NO INSTALL): it tests both the `lr` mechanism and—if it completes—unconfounds the live-entry-restore safety that the current n=3 record cannot settle.
