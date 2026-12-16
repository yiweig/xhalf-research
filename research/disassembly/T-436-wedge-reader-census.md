# T-436 — Run-5 wedge: the reader-safety census of the 0x1008/GetObjectInfo path

**Task:** T-436 (the reader-safety census under the owner's correction on XHF-652 @ `08d36adc`). **Role:** `disassembly-analyst`. **Date:** 2026-12-16. **Mode:** offline, read-only, static, Tier 0. No firmware execution, no new extraction, no camera/USB/flash work, no Linear writes; no firmware bytes committed. Address model: VA = `0x40000000` + file offset (PROVISIONAL, inherited); all ranges end-exclusive `[start, end)`.

**Script:** `scripts/disassembly/t436_reader_census.py`, SHA-256 `96821c3b95ffd9a4a75f4dd552d9f9f4de087085aeaa111f914933f041a60cd9`.

```sh
.venv/bin/python3 scripts/disassembly/t436_reader_census.py             # 156/156 PASS, exit 0
.venv/bin/python3 scripts/disassembly/t436_reader_census.py --self-test # 4/4 mutants caught, exit 0
```

Deterministic (two runs byte-identical); writes nothing; fails closed on the pinned hashes (APP slice `80350bd2…`, pinned driver `13f423f0…`, owner PEM `14a06c83…`, P1 `60abdfb6…`, P2 `66147bc2…`, T-350/T-354/T-422/T-424/T-424-HDR payload hashes, run-5 log `493426c8…`).

## 0. Answers in plain terms

| # | Question | Answer | Grade |
|---|---|---|---|
| **Q1** | Does the 0x1008/GetObjectInfo path **read the OBJ0 long-name buffer**? | **YES.** `Fat_finfo` at `0x40059AFC` and `ExFat_finfo` at `0x4005E3FC` (and a second `strcpy` in `ExFat_finfo` at `0x4005E408`, source `r7`, not `r7+0x200`) copy **OBJ+0x0** out with the unbounded `strcpy` `0x40008D10`. They are reached from the handler: `0x402E9A38` → open#1 `0x402E9BF8` (`0x401B8D08`) → `vfs_open_like 0x4001019C` → `posix_open 0x4002ED9C` (succeeds) → `posix_finfo 0x4002F10C` → descriptor slot `+0x78` (`0x40D65014 = 0x40059AB4` FAT, `0x40D650B8 = 0x4005E3B4` exFAT). | **CONFIRMED** (raw words + reachable CFG; live execution of the 0x1008 open/finfo path is the same path every clean 0x1008 uses — **CONFIRMED-static-path / live-path basis T-425/T-422**) |
| **Q1b** | Does it read **any byte this round wrote** (pem1 `OBJ0+0x48..0x198`, req `OBJ0+0x210..0x230`, pem2 `OBJ0+0x288..0x2FC`, P1/P2 code `OBJ1+0x228..0x400`)? | **Only the long-name string `OBJ+0` can overlap the written spans**, and it is **reset before the read**: the same `Fat_finfo`/`ExFat_finfo` calls the writer `FUN_40034D48` at `0x40059AD0` / `0x4005E3D0` (strictly before the `strcpy` at `0x40059AFC`/`0x4005E3FC`), which stores `0` at `OBJ[0]` (`0x40034E0C strb r3,[r4]`, r3=0 from the loop exit) and conditionally `strcpy`s the node's NUL-terminated long name (`0x40034E28`, source `node+0x9c`, gated `node+0x30 > 0x20`). **No scalar or fixed-length load anywhere in the 0x1008 path reads any of the four written non-string spans.** | **CONFIRMED** (raw words + order + ranges) |
| **Q2** | Could NUL-free pem1 at `OBJ0+0x48..+0x198` cause an **unbounded read/copy**, a **bad length**, or a **loop**? | **No — on the executed 0x1008 path.** The unbounded `strcpy` reads from `OBJ+0` and stops at the NUL the writer just placed (at `OBJ[0]` for FAT/skip, or at the end of the node long name, ≤ 256 B for exFAT; if the name is ≥ 0x48 long the writer's copy overwrote the pem1 prefix anyway). No length field is read from the written spans; the only loop over the bytes is `strcpy`'s byte loop (`0x40008D14..0x40008D20`), bounded by that NUL. | **CONFIRMED** (code path); **PROVISIONAL** only on the runtime node's long name being NUL-terminated, which T-255 already established for both FS parsers (`0x4007F814` exFAT; `0x40034E28` source NUL-terminated) |
| **Q3** | What is **new tonight** byte-for-byte? | (a) one **new written span**: `[0x40E4F0E0, 0x40E4F0E8)` = window `[0x11DE, 0x11E6)` = **8 B** (the P1/P2 tail literals `{0x40E4E900|0x40E4EB40, 0x4005B8C4}`), 8 B beyond T-424/T-427's 464 B code write; (b) **new content class at an old span**: 336 B of **NUL-free owner-PEM text** at window `[0x9FE, 0xB4E)` (the span itself was written live before: T-354's 336 B trampoline at the same base, T-350's 432 B, T-348's 16 B ASCII marker at `[0x9FE,0xA0E)`); (c) OUT+0x40 `[0xC3E,0xCB2)` held NUL-free **stock-PEM** text from read-round captures before (same content class); HDR `[0xBC6,0xBE6)` is inside the prior 40 B sweep HDR (which carried a 26-B NUL-free PEM-head). | **CONFIRMED** (files/drivers/manifests/logs; §3) |
| **Q4** | What did the run-5 log + pinned driver actually show? | **Material correction to the framing.** The timeout traceback is `run_round` **line 408** of the pinned driver `13f423f0`, which is the **third** `warm_pop` — **after `arm(CODE_VA)` at line 406** — in the **second** `run_round` call (P2 round). The log shows two post-pre-arm cycles: one **completed** round (guard + two `RESTORE+VERIFY: PASS` pairs, lines 433–437) followed by a second round's guard + mid restore (438–440) then the line-408 timeout (441–442). A completed `run_round` can only return as `OK` with `payload_status == 1` and counter ≠ seed (driver lines 412–421; `leg_swap` stops on any non-OK at 1114–1117 with a printed `SWAP … FAILED` that is absent). ⇒ **the P1 payload ran and returned status 1**; the timed-out 0x1008 was the **armed P2 pop** of the P2 round; and **five clean 0x1008s** followed pem1 writes at PLACE before the timeout (P1 round lines 376/380/408, incl. the P1 payload pop that itself reads PLACE; P2 round lines 376/380). | **CONFIRMED (primary log + pinned driver hash)** — contradicts the owner's correction phrase “no arm/pop of the payload” and the commit-message “no window write/remap/swap”; see §4.1 |
| **Q5** | Reader-safety verdict, stated plainly | **The 0x1008 path reads the long-name buffer — YES — but it does not read the PEM text there, because the writer call immediately before the read resets `OBJ+0` to a NUL-terminated string; and the live log shows five clean 0x1008s with the same 336 B pem1 at PLACE before the hang. The reader-safety candidate is therefore FAIL as a sufficient cause of the run-5 wedge.** | **FAIL (as a cause); the read site itself CONFIRMED** |

---

## 1. Provenance and method

| Input | Hash / size | Use |
|---|---|---|
| APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B; `80350bd2…2f1d923` | all instruction/word evidence; hash/size verified by `xhalf.load_slice("app")` |
| Pinned run-5 driver `scripts/patches/t433_session_driver.py` | `13f423f0…3323dac1` | constants, write spans, round order, line numbers for the log traceback |
| Run-5 log `research/sessions/logs/t433-session-2026-12-16-r5.log` (commit `23f4db0`) | `493426c8…cafe80e1f` | log-sequence facts (§4.1) |
| `owner_pub.pem` | 451 B; `14a06c83…cc4b608`; 0 NULs | pem1 (`[:336]`), pem2 (`[336:451]`) |
| `build/payloads/t433_swap_p1.bin` / `p2.bin` | 472 B each; `60abdfb6…` / `66147bc2…` | INST code written by the swap rounds |
| `build/payloads/t350_trampoline_placement.bin` | 432 B; `e0ac7a1c…`; 80 NULs | prior PLACE content class (T-351 era) |
| `build/payloads/t354_trampoline_placement.bin` | 336 B; `69d9ea0e…`; 38 NULs | prior PLACE span (exact same 336 B) |
| `build/payloads/t422_read_code.bin` / `t424_sweep_code.bin` / `t424_example_hdr.bin` | `79f8e71d…` (320 B) / `468c6a1b…` (456 B) / `71ebc24a…` (40 B) | prior INST/HDR footprints |
| `scripts/disassembly/t348_marker_round.py` | — | T-348 16 B ASCII marker at `0x9FE`/`0xBFE` |
| T-425 report, T-255 report, T-428b report, T-433b/c validations, T-427 log | committed | carried geometry/writer map/payload semantics |

Method: raw A32 instruction words asserted in the script for every critical load/store/call; branch targets and pool words recomputed mechanically; reachability from the handler `0x402E9A38` via direct `BL`, literal-loaded `BLX`, and VFS descriptor-slot edges (10 reachable FAT/exFAT slot functions; 306 functions in the reachable closure). Capstone is used for disassembly/CFG only. All reads in the 14 VFS selector-caller functions were enumerated (table §2.2) and intersected with the swap round's write spans.

---

## 2. Q1 — the read census of the 0x1008 path over the OBJ0/OBJ1 structures

### 2.1 The path from the 0x1008 handler to the OBJ readers (all words asserted)

- **Handler** `0x402E9A38` (`GetObjectInfo`, 0x6E8 B): response buffer `r4 = [0x4136BD14]` (`0x402E9A3C` / `0x402E9A44`); PIMA object handle `r5 = FUN_402E84A8(...)` (`0x402E9A70` pool `0x402EA130 = 0x402E84A8`, `0x402E9A7C subs r5,r0,#0`).
  - **open #1**: `0x402E9BF8 blx r3` with pool `0x402EA170 = 0x401B8D08` (for fileType `0x3801` JPG; `0x402E9B00..`).
  - **read**: `0x402E9C7C blx ip` with pool `0x402EA17C = 0x401B8D80` (`vfs_read_like`).
  - **close**: `0x402E9CE0/0x402E9CEC` pool `0x402EA180 = 0x401B8DE8`.
  - **stat tail**: `0x402E9F4C blx r3` with pool `0x402EA1AC = 0x401B918C` → `0x40011BF0` (`0x401B91D0` literal) → `posix_open(path, 0x8001)` at `0x40011C28` (open #2; `0x40011C24 movw r1,#0x8001`) → `posix_fstat` → `posix_close`.
- **Open wrapper** `0x401B8D08`: `0x401B8D44 blx r3` with pool `0x401B8D78 = 0x4001019C` (`vfs_open_like`).
- **`vfs_open_like`** `0x4001019C`: `0x4001023C bl 0x4002ED9C` (`posix_open`); on success `0x40010274 bl 0x4002F10C` (`posix_finfo`).
- **`posix_open`** `0x4002ED9C`: `0x4002EE38 ldr r3,[r3,#0x38]` → `0x4002EE68 blx r3` (**open slot +0x38**); then `0x4002EE94 ldr r3,[r3,#0x40]` → `0x4002EEF0 blx r3` (**fstat slot +0x40**; close slot +0x48 on error).
- **`posix_finfo`** `0x4002F10C`: `0x4002F178 ldr r3,[r2,#0x264]` (descriptor pointer) → `0x4002F184 ldr r3,[r3,#0x78]` (**slot +0x78**) → `0x4002F1B0 blx r3`.
- **Descriptor tables** (raw words, script-asserted):
  - FAT base `0x40D64F9C` (`"FAT "` `0x00544146`): `+0x1C` `0x4005AAB4` Fat_readdirEx; `+0x38` `0x4005A428` Fat_open; `+0x3C` `0x40059D34` Fat_stat; `+0x40` `0x40059C00` Fat_fstat; `+0x48` `0x4005AD00` Fat_close; `+0x4C` `0x4005A8DC` Fat_read; `+0x54` `0x40059F10` Fat_lseek; `+0x78` `0x40059AB4` Fat_finfo; `+0x7C` `0x4005AD38` Fat_fileinfo.
  - exFAT base `0x40D65040` (`"exFAT"` `0x41467865`): `+0x1C` `0x4005F330`; `+0x38` `0x4005ECD0`; `+0x3C` `0x4005E634`; `+0x40` `0x4005E500`; `+0x48` `0x4005F554`; `+0x4C` `0x4005F158`; `+0x54` `0x4005E81C`; `+0x78` `0x4005E3B4`; `+0x7C` `0x4005F58C`.
- **Reachability result (from `0x402E9A38`, with slot edges):** the 0x1008 path reaches exactly these 10 slot functions —
  FAT: `Fat_open` (+0x38), `Fat_fstat` (+0x40), `Fat_close` (+0x48), `Fat_read` (+0x4C), `Fat_finfo` (+0x78);
  exFAT: the five mirrors.
  **Not reached**: `Fat_readdirEx`/`ExFat_readdirEx` (+0x1C), `Fat_stat`/`ExFat_stat` (+0x3C), `Fat_lseek`/`ExFat_lseek` (+0x54), `Fat_fileinfo`/`ExFat_fileinfo` (+0x7C); `posix_readdirEx 0x4002E6F0` is not in the reachable closure and none of its six callers (`0x400105DC`, `0x4001078C`, `0x40010918`, `0x400120D0`, `0x4002414C`, `0x4002420C`) is.
- **Only two literal uses of the OBJ addresses in the whole APP slice** (raw word census): `0x4005C488 = OBJ0` inside the VFS lock/unlock helper `FUN_4005C44C` (address compare only) and `0x4005C448 = OBJ1` inside the selector `FUN_4005C3B4` (returns the object pointer); no MOVW/MOVT pair forms `0xE8B8`/`0xECE8`/`0xE900`; `0x40E4E900` (PLACE) never appears as a word in the APP slice. No code outside the 14 selector callers obtains an OBJ pointer.

### 2.2 Every read site in the reachable 0x1008 path (OBJ-relative)

Grade convention: **CONFIRMED** = executed-code bytes + reachable path; **PROVISIONAL** = path static but live execution of this specific site not independently instrumented.

| Function (slot) | Site VA | Instruction / effect | OBJ range | Semantics | Grade / basis |
|---|---|---|---|---|---|
| `Fat_open` (+0x38) | `0x4005A5C0` | `ldr r3,[r6,#0x428]` | `+0x428..+0x42C` | 4-B scalar (type byte word) | CONFIRMED static path; outside written spans |
| | `0x4005A608` | `ldrb r3,[r6,#0x401]` | `+0x401` | 1-B attr | CONFIRMED |
| `ExFat_open` (+0x38) | `0x4005EE68` / `0x4005EEB0` | same two loads | `+0x428`, `+0x401` | scalars | CONFIRMED |
| `Fat_fstat` (+0x40) | `0x40059C40, 0x40059C5C, 0x40059C6C, 0x40059C80, 0x40059C94, 0x40059CA8, 0x40059CC0 (ldrd), 0x40059CD0, 0x40059CE0, 0x40059CF0, 0x40059CF8, 0x40059D08, 0x40059D10` | loads of `+0x428, +0x401, +0x400, +0x402, +0x403, +0x418, +0x420..+0x427 (8 B ldrd), +0x405, +0x40A, +0x40E, +0x40C, +0x408, +0x406` | `+0x400..+0x42C` | metadata scalars (attrs/timestamps/size) | CONFIRMED; outside written spans |
| `ExFat_fstat` (+0x40) | `0x4005E540..0x4005E610` | identical offset set | `+0x400..+0x42C` | metadata scalars | CONFIRMED |
| **`Fat_finfo` (+0x78)** | **`0x40059AFC`** | **`bl 0x40008D10` `strcpy(dst, OBJ+0)`** (src `r1 = r7` at `0x40059AF4`) | **`+0x000..NUL`** | **NUL-terminated string copy of the long-name buffer** | **CONFIRMED static path; the only reachable reader of the written long-name span (after writer reset)** |
| | `0x40059B08` | `bl 0x40008D10` `strcpy(dst+0x200, OBJ+0x200)` (`0x40059B04 add r1,r7,#0x200`) | `+0x200..NUL` | short-name string copy | CONFIRMED; not written by this round (req starts `+0x210`) |
| | `0x40059B0C..0x40059BE4` | metadata loads `+0x428, +0x401, +0x400, +0x402, +0x403, +0x418, +0x420 (ldrd), +0x405, +0x40A, +0x40E, +0x40C, +0x408, +0x406` | `+0x400..+0x42C` | metadata scalars | CONFIRMED |
| **`ExFat_finfo` (+0x78)** | **`0x4005E3FC`** | **`bl 0x40008D10` `strcpy(dst, OBJ+0)`** (src `r1 = r7` at `0x4005E3F4`) | **`+0x000..NUL`** | **long-name string copy** | **CONFIRMED** |
| | **`0x4005E408`** | **`bl 0x40008D10` `strcpy(dst+0x200, OBJ+0)`** — **quirk: `0x4005E404 mov r1,r7`, source is `OBJ+0`, not `+0x200`** | **`+0x000..NUL`** | **second string copy of the long-name buffer** | **CONFIRMED (raw word `e1a01007`)** |
| | `0x4005E40C..0x4005E4E4` | metadata loads (same set) | `+0x400..+0x42C` | metadata scalars | CONFIRMED |
| `Fat_read` (+0x4C) | `0x4005A96C` | `ldrd r6,r7,[r8,r3]` with `0x4005A968 mov r3,#0x420` | `+0x420..+0x428` | 8-B timestamp compare | CONFIRMED |
| `ExFat_read` (+0x4C) | `0x4005F1E8` | same | `+0x420..+0x428` | timestamp compare | CONFIRMED |
| `Fat_close`/`ExFat_close` (+0x48) | — | no selector call, no OBJ access (operates on node handle via `0x40033454`) | none | — | CONFIRMED no OBJ read |
| `Fat_stat`/`ExFat_stat` (+0x3C) | `0x40059DBC..0x40059E94` / `0x4005E6B4..0x4005E7A0` | same metadata scalar set only (no string copy) | `+0x400..+0x42C` | metadata scalars | **NOT reachable from 0x1008** (slot +0x3C never invoked on the path) |
| `Fat_lseek`/`ExFat_lseek` (+0x54) | `0x40059F64` / `0x4005E87C` | `ldrd` `+0x420` | `+0x420..+0x428` | timestamp scalar | **NOT reachable** |
| `Fat_readdirEx`/`ExFat_readdirEx` (+0x1C) | `0x4005AB1C/0x4005AB28`, `0x4005F398/0x4005F3A4` | selector → `FsReadDir_S` (`0x4003385C`/`0x4007CCA0`) fills OBJ → `strcpy(dst, OBJ+0)` + `strcpy(dst+0x200, OBJ+0x200)` (ExFat: twice `OBJ+0`) + metadata | `+0x000`, `+0x200`, `+0x400..` | string copies after `FsReadDir_S` (no writer call) | **NOT reachable from 0x1008** (`posix_readdirEx` not in closure) — scope-only |
| `Fat_fileinfo`/`ExFat_fileinfo` (+0x7C) | `0x4005AD80` / `0x4005F5D4` call `Fat_finfo`/`ExFat_finfo` | — | — | — | **NOT reachable** |

**Non-OBJ reader checks (the rest of the handler path):**

- **Filename build / UTF-16 conversion**: the handler adds `+0x1c` to the **PIMA object handle** `r5` (`0x402E9EDC e285501c add r5,r5,#0x1c`), calls `strlen` (`0x402E9EE4` pool `0x402EA1A4 = 0x40008CAC`) and the UTF-16 conversion `0x40011F50` (`0x402E9F00` pool `0x402EA1A8 = 0x40011F50`, `0x402E9F04 blx r3`) writing into the response buffer `r4+0x35`. `r5` comes from `FUN_402E84A8` (the PIMA object list rooted at `0x4136BD28`), not from OBJ0/OBJ1; the handler body contains no literal of VFS/OBJ0/OBJ1 and no `VFS`-base load. **CONFIRMED static distinctness**. The response buffer `r4 = [0x4136BD14]` is a distinct global pointer (runtime target not proven never to alias OBJ0/OBJ1 — UNKNOWN, §6).
- **`FUN_402E82FC`** (path join, called at `0x402E9B9C`): walks the PIMA object parent chain (`r5+0x10`) and joins `r5+0x1c` strings — no OBJ access.
- **`FUN_40034D48` (writer)** — writes OBJ, **never reads it**: script asserts zero `ldr* [r4,...]` loads in the writer body; it reads only the handle/node (`r5+0x14` → node fields `+0x30`, `+0x8c..`, `+0x9c`, `+0x71`, `+0x80`, etc.).
- **Our own payload (P1/P2)** reads the written spans by design: P1 literal `0x40E4E900` (PLACE) at code offset 464, `0x40E4EAC8` (REQ) at 448, `0x40E4EB00` (OUT) at 440; P2 adds `0x40E4EB40` (OUT+0x40) at 464. These are our validated payload data reads (not the firmware 0x1008 path); P1's successful pop (`status == 1`, §4.1) is direct live evidence that reading the 336 B pem1 as bytes did not hang anything: the P1 code's copy loop at `0x40E4F020..0x40E4F034` reads 0x150 (336) bytes from `0x40E4E900`, then `0x40E4F038 adds r2,r2,#0xf0` arrives at `0x40E4EB40` (PLACE+336+0xF0) and `0x40E4F040..0x40E4F04C` reads 0x73 (115) bytes of pem2 (asserted in the script from `t433_swap_p1.bin`).

### 2.3 Executed-path basis of the reads

The 0x1008 path's activity on every clean call is live-proven in the record (T-425 D1/D4: two opens per 0x1008, the writer `FUN_40034D48` runs twice per 0x1008 and its `+0x428` store was seen in the T-424 refusal signature; T-283; T-422's 183,080 accepted rounds; the run-5 log's 81 `BRN GUARD` sweeps ≈ 1,620 `0x1008` GetObjectInfo calls plus all round `warm_pop`s). The specific `Fat_finfo`/`ExFat_finfo` read is on the direct `open#1 → vfs_open_like → posix_open (success) → posix_finfo → slot +0x78` branch with **no conditional gate other than open success**; T-425/T-255 identified `0x40059AB4`/`0x4005E3B4` as the consumer of the same status record. Grade: **CONFIRMED static path; live execution CONFIRMED for the 0x1008 open/finfo path class (not individually instrumented at the `strcpy`)**.

---

## 3. Q2 — the NUL-free-content hazard analysis

### 3.1 The strcpy read is preceded by the writer that terminates the string

In **both** `Fat_finfo` (`0x40059AB4`) and `ExFat_finfo` (`0x4005E3B4`):

1. `bl 0x4005C3B4` (selector → `OBJ0` by default) — `0x40059AC0` / `0x4005E3C0`.
2. `bl 0x40034D48` (**writer**, `r0 = handle`, `r1 = OBJ`) — `0x40059AD0` / `0x4005E3D0`.
3. `cmp r0,#0; bge <copy block>` — `0x40059AD4/0x40059AD8` / `0x4005E3D4/0x4005E3D8`; on `<0` the function logs and returns **without** any OBJ read.
4. `bl 0x40008D10` (`strcpy(dst, OBJ+0)`) — `0x40059AFC` / `0x4005E3FC` (and ExFat again at `0x4005E408` from `OBJ+0`).

The writer's normalization (raw words asserted):

- Short-name loop `0x40034DF8 ldrb r3,[r3,#0x8c]` … `0x40034DFC cmp r3,#0` … `0x40034E00 bne 0x40034DC0` exits with **r3 = 0**.
- `0x40034E0C strb r3,[r4]` → **`OBJ[0] = 0`** on every success path.
- `0x40034E14 ldr r3,[r1,#0x30]` (node gate field); `0x40034E18 cmp r3,#0x20`; `0x40034E1C bls 0x40034E2C` (skip long copy if ≤ 0x20).
- If the gate passes: `0x40034E20 mov r0,r4` (dst = OBJ); `0x40034E24 add r1,r1,#0x9c` (src = node's long-name field); `0x40034E28 bl 0x40008D10` (`strcpy`).

The `strcpy` callee `0x40008D10` is a pure byte loop with only a NUL test and no length argument: `0x40008D10 mov r3,r0`; `0x40008D14 ldrb r2,[r1],#1`; `0x40008D18 strb r2,[r3],#1`; `0x40008D1C cmp r2,#0`; `0x40008D20 bne 0x40008D14`; `0x40008D24 bx lr`.

### 3.2 Case analysis at the reader

- **FAT volume** (T-255 §2.4): the gate field `node+0x30` is `0x20` for ordinary names → `bls` skips the long copy; `OBJ[0]=0` → the later `strcpy(dst, OBJ+0)` copies **0 bytes**. A single-chunk LFN (`node+0x30 = 0x40`) copies at most 13 chars + NUL (≤ 14 B, ending before `+0x48`).
- **exFAT volume**: `node+0x30 = (flags+1)<<5 ≥ 0x40` → gate passes; `strcpy(OBJ+0, node+0x9c)` writes the NUL-terminated converted long name (`0x4007F814 strb r2,[r3,#0x9c]` NUL-terminates, T-255) of length `L ≤ 256`.
  - If `L−1 < 0x48`: the NUL lands **before** `OBJ0+0x48`; `strcpy(dst, OBJ+0)` stops before pem1.
  - If `L−1 ≥ 0x48`: the writer's copy **overwrites** the pem1 prefix up to its own NUL; the read string is the node's long name, not pem1.
  - In neither case can the strcpy read past the writer's NUL into pem1.
- **Writer failure / open failure**: the caller bails before the copy (no read).
- **pem1 at `+0x48..+0x198` vs the long-name read at `OBJ+0`**: the only way pem1 is part of the C string is if `OBJ[0..]` had no NUL — which is exactly what the writer call immediately before guarantees cannot happen on a successful open. This is the same guarantee T-255 used for the *destination* of the long-name copy.

### 3.3 Bad-length and loop verdicts

- **Bad length**: the reachable scalar reads are all in `OBJ+0x400..+0x42C` (table §2.2); no length/index/count field is read from any of the four written ranges (`OBJ0+0x48..0x198`, `OBJ0+0x210..0x230`, `OBJ0+0x288..0x2FC`, `OBJ1+0x228..+0x400`). The length-like values the handler uses come from the PIMA handle/stat block, not OBJ. **No bad-length path from the written bytes.**
- **Loop**: the only loop over OBJ bytes is the `strcpy` byte loop (`0x40008D14..0x40008D20`), bounded by the NUL discussed above. The writer's short-name loop reads `node+0x8c..` (node field, not OBJ). The handler's loops (PIMA parent join, UTF-16 conversion) read PIMA strings/stat data, not OBJ. **No loop hazard from the written bytes.**
- **Scope note on `readdirEx`**: `Fat_readdirEx`/`ExFat_readdirEx` also `strcpy` out `OBJ+0`, but they are filled by `FsReadDir_S` (`0x4003385C`/`0x4007CCA0` → `FUN_40064708`) instead of the writer, and they are **not reachable** from the 0x1008 path (§2.1). If a future op reaches slot `+0x1C`, the NUL-termination guarantee of `FsReadDir_S`'s output needs its own check (not analyzed here).

**Q2 verdict: FAIL as a hazard (no unbounded read/copy, no bad length, no loop from NUL-free pem1 on the executed 0x1008 path).** The writer reset is the load-bearing fact; the live log gives the second, independent refutation: five clean 0x1008s with the same pem1 at PLACE before the timeout (§4.1).

---

## 4. Q3 — the byte-for-byte footprint comparison

### 4.1 Q4 first: the run-5 log sequence (material correction to the framing)

The pinned driver `13f423f0` (`sha256` verified against the run-5 `PIN PASS`) has three `warm_pop` calls in `run_round`:

- line **376** — first warm-up pop (after the 4 writes at lines 365–374);
- line **380** — gadget pop (after `arm(MERGED_GADGET)` at line 378);
- line **406** — `arm(mod, link, io, guarded_at, CODE_VA, ZP_WORKER)` (**hook slot 0x124A ← CODE_VA = 0x40E4EF10**);
- line **408** — `if not warm_pop(io, chosen):` (**the payload trigger pop**).

The run-5 log's traceback (`research/sessions/logs/t433-session-2026-12-16-r5.log` lines 443–481) names **`line 408, in run_round`** and `line 1111, in leg_swap`. The log lines after `leg SWAP` (421):

| Log lines | Driver path |
|---|---|
| 422–426 | `pre_arm` read round 1 (`_read_round`: guard + mid restore + finally restore) |
| 427–431 | `pre_arm` read round 2 |
| 432 | `pre-arm 0x7cf34000: {…} -> PASS` |
| 433 | `run_round` **call #1** guard (`line 362`) — the P1 round |
| 434–435 | call #1 mid restore (`line 382`) — after warm_pop#1 (376) + arm gadget (378) + warm_pop#2 (380) succeeded |
| 436–437 | call #1 `finally` restore (`line 432`) — the round returned to `leg_swap` |
| 438 | `run_round` **call #2** guard — the P2 round |
| 439–440 | call #2 mid restore (`line 382`) — after its warm_pop#1 and #2 succeeded |
| 441 | `RESTORE+VERIFY: ERROR USBTimeoutError` — call #2 `finally` (`line 432`) after the line-408 exception |
| 442 | `HOOK RESTORE FAILED on round exit` |

Because `leg_swap` prints `SWAP R40-P1 FAILED …` and returns on any non-OK record (`driver lines 1114–1117`), and no such line exists, **call #1 (the P1 round) returned with `status == "OK"`**. `run_round` only returns `status == "OK"` when `payload_status == 1` (the seeded status word `SENTINEL 0xA5C3C3A5` at `OUT+0x24` was replaced by `1`) and the counter at `OUT+0x20` advanced past `COUNTER_SEED` (driver lines 412–421). The only writer of those words is the payload at `CODE_VA`; therefore:

> **The R40-P1 payload executed and returned status 1 in call #1** (per T-433c V2: status 1 = success, `span == PEM`, remap live `(idx<<20)|0x15406`, tail exit `0x4005B8C4`). The timed-out 0x1008 was the **post-`arm(CODE_VA)` warm_pop of the R40-P2 round** (call #2, line 408), i.e. the P2 payload was **armed** when the 0x1008 timed out.

Consequences for the framing:

- The owner's correction comment's “**no arm/pop of the payload**” is **contradicted by the log's own traceback line 408 + the pinned driver** (line 408 is after `arm(CODE_VA)` at 406; the P1 round already completed with a status-1 payload). The record's earlier `no window write / no remap / no swap` is likewise contradicted: P1 ran the 451 B write at the R40 page PA and left the one-bit L1 remap live in RAM until the wedge (RAM-only; discarded by the battery pull).
- The timing premise “**the hang came on the FIRST 0x1008 after the new footprint**” is also not what the log shows: after the pem1 writes at PLACE (lines 372 and 389 of each round), **five 0x1008s completed cleanly before the hang** — P1 round: line 376, 380, 408 (the last is the P1 payload pop, where the P1 payload itself reads PLACE); P2 round: line 376, 380.
- The one thing unique to the timed-out 0x1008 is that **the hook slot `0x124A` was armed with `CODE_VA`** and the P2 payload was in `OBJ1+0x228..+0x400`, with P1's live remap state on the camera — i.e. the established **payload-execution wedge class** (not a clean 0x1008). This needs the lead/validator's reconciliation before the “no-code-write wedge datum” is used.

Note: this is a primary-evidence finding from the committed log and the pinned driver; the owner's correction comment (`08d36adc`) is the source of the prompt's “no arm/pop” line, so the lead should re-read log lines 433–441 + traceback line 408 against the pinned driver.

### 4.2 The swap round's write spans (before the timed-out warm_pop)

Derived from the driver constants and the files (window offsets; `REC_BASE 0x40E4DF02`):

| Write (driver line) | Window offset | VA range | Size | Object-relative | Content |
|---|---:|---|---:|---|---|
| INST code (`365`, `wr_data_exact`) | `[0x100E, 0x11E6)` | `[0x40E4EF10, 0x40E4F0E8)` | 472 B | OBJ1 `+0x228..+0x400` | P1/P2 A32 code (63/62 NULs) |
| HDR REQ (`370`, 32 B; rewritten `387`) | `[0xBC6, 0xBE6)` | `[0x40E4EAC8, 0x40E4EAE8)` | 32 B | OBJ0 `+0x210..+0x230` | `33 34 57 53 00 40 f3 7c 06 d4 f1 7c c3 01 00 00` + 16 zero bytes |
| PLACE pem1 (`372`; rewritten `389`) | `[0x9FE, 0xB4E)` | `[0x40E4E900, 0x40E4EA50)` | 336 B | **OBJ0 `+0x48..+0x198`** | **owner PEM[:336] — 0 NULs** |
| OUT+0x40 pem2 (`374`; rewritten `391`) | `[0xC3E, 0xCB2)` | `[0x40E4EB40, 0x40E4EBB4)` | 116 B | OBJ0 `+0x288..+0x2FC` | owner PEM[336:451] (115 B, 0 NULs) + 1 NUL pad |
| OUT+0x20 seed (`402`) | `[0xC1E, 0xC2E)` | `[0x40E4EB20, 0x40E4EB30)` | 16 B | OBJ0 `+0x268..+0x278` | `[0x5A5A0000, 0xA5C3C3A5, 0, 0]` |
| HOOK arm (`406`, `arm CODE_VA`) | `[0x124A, 0x125A)` | `[0x40E4F14C, 0x40E4F15C)` | 16 B | VFS slot | `[0x40E4EF10, 0, 0, keep]` |

The driver's write helpers are exact-length with per-block readback (`wr_data_exact`: 4-word blocks including the `n−16` overlap tail; no forward pad); the pem2 write deliberately pads its last byte with a NUL to 116 B (the final byte is re-written in the overlap tail).

### 4.3 Previous live footprints followed by clean 0x1008s (byte-for-byte spans)

| Prior footprint | Written spans (window offsets) | Content class | Clean-0x1008 evidence |
|---|---|---|---|
| **T-422 read rounds** (2026-12-14, attempt2/3: 183,080 accepted sweep rounds + R0/GONOGO) | INST `[0x100E, ≤0x11BA)` (image = 320 B code + table at `0x40E4F050`, table ≤ 108 B); OUT+0x20 `[0xC1E,0xC2E)` seed; OUT+0x40 `[0xC3E, 0xD9E)` read capture up to 352 B; hook `0x124A` | A32 code + table + captured memory (incl. **NUL-free stock-PEM text** whenever a read chunk captured the key pages) | 183,080 accepted rounds, each 3 × 0x1008 (warm-up/gadget/payload) + guard sweeps; 0 FAIL |
| **T-424 round 1** (refused) / **T-427 sweep 62/62** (`t427-sweep-2026-12-15.log`) | INST `[0x100E, 0x11DE)` (464 B: code 456 B + 8 zero pad; log “wrote code 464B”); HDR `[0xBC6, 0xBEE)` (40 B template, NUL-free 26-B PEM-head at +12..+38); B64 OUT+0x170 = window `[0xD6E,0xD8E)` = VA `[0x40E4EC70,0x40E4EC90)`; DER OUT+0x1A0 = window `[0xD9E,0xDB6)` = VA `[0x40E4ECA0,0x40E4ECB8)`; seed `[0xC1E,0xC2E)`; hook `0x124A` | code + REQ split patterns | T-424 warm-up/gadget pops + **T-427 62/62 chunks** × 3 × 0x1008 = 186 clean 0x1008s |
| **T-351-era trampolines** (T-350 payload, 2026-12-07) | PLACE `[0x9FE, 0xBAE)` (432 B); OUT `[0xBFE, 0xD9E)` (416 B); INST `[0x100E, 0x118E)` (384 B); hook | A32 trampolines/log — **80 NULs in the 432 B placement, longest NUL-free run 15** | placement written+verified, P0b JPG sweep + warm-up + publish pop + reads clean before the armed install pop (which wedged) |
| **T-354 placements/stages** (2026-12-08) | PLACE **`[0x9FE, 0xB4E)` 336 B — the exact pem1 span**; OUT `[0xBFE, 0xD2E)` (304 B); INST `[0x100E, 0x11B2)` (stage-1 420 B), `[0x100E, 0x1186)` (stage-2/3 376 B); hook | A32 trampolines — **38 NULs in 336 B, longest NUL-free run 45** | placement written+verified → publish pop → armed stage-1 pop (reply status 1) → **separate probe round** → stage-2 copy clean; no hang until the stage-2 patched sink |
| **T-348 marker round** (2026-12-07) | PLACE `[0x9FE, 0xA0E)` (16 B) and OUT `[0xBFE, 0xC0E)` (16 B): `"T348-M2-RAMTEST1"` | **16 B NUL-free ASCII** at the first 16 B of the long-name buffer | after replug the BRN GUARD ran **14 clean 0x1008s** with M2 intact at `0x9FE` (log `t348-marker-round-2026-12-07.log`) |
| **T-433 runs 1–4 + run-5 pre-swap legs** (SCAN sweep, REVERIFY, GONOGO, pre-arm) | INST `[0x100E, 0x11D6)` (456 B sweep code) / read image ≤ `0x11BA`; HDR `[0xBC6, 0xBEE)` 40 B; B64/DER at OUT+0x170/+0x1A0; OUT+0x20 seed; OUT+0x40 read captures (pre-arm rounds: 352 B = 4-B L1 word + stock PEM[0:348], then 103 B = stock PEM[348:451] — **NUL-free stock PEM text**); hook | code + REQ + captured memory + stock PEM text | run 3/4/5 sweep rounds; run-5 pre-arm read rounds; the guards (20 × 0x1008 each) after each round |

### 4.4 The swap round's spans intersected with the prior union

| Swap span | Prior coverage | New span bytes | Content class new? |
|---|---|---|---|
| INST `[0x100E, 0x11E6)` | `[0x100E, 0x11DE)` covered by T-424/T-427 464 B (max prior); read image ≤ 0x11BA; T-354 stage1 ≤ 0x11B2 | **NEW: `[0x11DE, 0x11E6)` = 8 B**, VA `[0x40E4F0E0, 0x40E4F0E8)` — P1 tail `00 e9 e4 40 c4 b8 05 40` = `{0x40E4E900, 0x4005B8C4}`; P2 tail `40 eb e4 40 c4 b8 05 40` = `{0x40E4EB40, 0x4005B8C4}` (both contain NUL bytes; binary literals) | binary literals; new span |
| HDR `[0xBC6, 0xBE6)` (32 B) | subset of prior 40 B `[0xBC6, 0xBEE)` (T-424/T-427/T-433 sweep) | none | content differs (binary req vs SWP1 template + 26-B NUL-free PEM-head); **no new class** |
| **PLACE `[0x9FE, 0xB4E)` (336 B)** | **exactly covered by T-354 336 B placement**; also inside T-350 432 B; T-348 16 B at `[0x9FE,0xA0E)` | none | **NEW CONTENT CLASS: 336 B NUL-free owner-PEM text**; previously A32 code with 38 NULs (T-354) / 80 NULs (T-350), and only the first 16 B ever NUL-free text (T-348 marker) |
| OUT+0x40 `[0xC3E, 0xCB2)` (116 B) | subset of prior read-capture span `[0xC3E, 0xD9E)` (352 B) and T-350/T-354 output spans | none | **same class**: prior read captures put NUL-free **stock PEM** text here (round-2 capture = stock PEM[348:451] at `[0xC3E,0xCA5)`, rest from round-1's stock PEM); owner text differs only in payload bytes |
| seed `[0xC1E, 0xC2E)` | every prior round | none | same |
| hook `[0x124A, 0x125A)` | every armed prior round | none | same (target COD_VA) |

**Exactly what is NEW tonight:**

1. **8 new span bytes**: `[0x40E4F0E0, 0x40E4F0E8)` (window `[0x11DE, 0x11E6)`) — the P1/P2 literal tail (`0x4005B8C4` + PLACE/OUT literal), never covered by any prior live write (prior max INST end = 464 B → `0x40E4F0E0`). Binary, contains NULs.
2. **New content class on an old span**: **336 B of NUL-free owner-PEM text at window `[0x9FE, 0xB4E)`** (OBJ0 `+0x48..+0x198`). The span itself was written live before (T-354 exact same 336 B; T-350 432 B; T-348 16-B ASCII marker at its start), so it is not a never-written span; what is new is a **336-byte NUL-free text** occupying the whole span — previously the trampolines were NUL-interrupted code (38/80 NULs; max NUL-free run 45/15 B) and only a 16-B ASCII marker ever sat at the span's start.
3. The OUT+0x40 owner-PEM tail is **not** a new content class (prior read captures placed NUL-free stock-PEM text there, followed by clean 0x1008s).
4. HDR/seed/hook/INST-prefix are old spans/classes (binary code/REQ).

So the owner's predicted “336 B of NUL-free PEM text at the long-name buffer's heart, never before written live” is confirmed as to the **content** (336 B NUL-free PEM text at OBJ0+0x48..+0x198 — new), with two corrections: the span was live-written before (T-350/T-354/T-348), and there is also an 8-byte never-written span at the INST tail. Neither fact makes the reader read it (§2–§3; §4.1).

---

## 5. Q4 — ranking under the timing discipline

The owner's ranking asked each alternative to explain why the hang came on the “first 0x1008 after the new footprint”. The log's actual timing (§4.1) is: **five clean 0x1008s after pem1 writes at PLACE**, then the hang at the **post-arm** 0x1008 of the P2 round. Ranking under that evidence:

| Rank | Candidate | Verdict / grade | Timing + evidence argument |
|---:|---|---|---|
| **1** | **Armed P2 payload pop / P1-left live state** | **LEADING CORRELATE (from the log)** — mechanism to be established by the wedge investigation | The only factor unique to the timed-out 0x1008: hook slot `0x124A` armed with `CODE_VA` at driver line 406; the P2 payload lies at `0x40E4EF10`; P1 had completed with status 1 (451 B write at the R40 PA + one-bit L1 remap live per the S6a design). P1's armed pop (same path, P1 code) succeeded; P2's did not. Matches the established wedge class (payload execution with CPSR masking/cache maintenance/L1 state) rather than a clean-0x1008 hang. |
| **2** | **Reader-safety of NUL-free pem1 at the long-name buffer** (owner's lead) | **FAIL as cause** | **Code path**: the 0x1008 path's only long-name read (`Fat_finfo 0x40059AFC` / `ExFat_finfo 0x4005E3FC/0x4005E408`) is preceded in the same function by writer `FUN_40034D48` which writes `OBJ[0]=0` and (if the gate passes) the NUL-terminated node long name — pem1 at `+0x48` cannot be part of the read string (§3). **Log**: five clean 0x1008s with the same 336 B pem1 at PLACE before the hang (P1 376/380/408 incl. the P1 payload pop that reads PLACE; P2 376/380); the hang is at the post-arm P2 pop, not the first pem1-exposed 0x1008. |
| **3** | **Accumulation** (~81 guard sweeps ≈ 1,620 GetObjectInfo × 20 handles + round warm_pops; the record's ~2043 opens) | **FAIL as an explanation of the timing** | The T-422 session alone accepted **183,080 clean sweep rounds** (each 3 × 0x1008 → ~549k clean 0x1008s, plus guards) in one sitting with 0 FAIL; T-427 ran 62 clean sweep rounds; T-354 survived multiple rounds. Accumulation gives no reason for the hang to land exactly on the armed P2 pop after five clean 0x1008s in the same round pair. (It could only be a co-factor for a payload-state fault; its timing claim fails.) |
| **4** | **Idle timer / Auto Power Off (1 min)** | **FAIL** | The session had continuous USB traffic; the timeout came immediately after `arm(CODE_VA)`/the hook readback, with no idle interval; a 1-min idle timer cannot fire mid-stream or explain the armed-pop specificity. |
| **5** | **USB flake** | **UNKNOWN / weak** | The timeout is the first observed symptom, but a pure host/USB flake would leave the firmware running (the switch would respond); the owner records the camera wedge signature (LED solid red, switch unresponsive) and the fail-closed restore's own USB ops also timed out (log line 441), consistent with firmware no longer servicing USB. It also cannot explain the armed-pop coincidence. Not disproven as a trigger but low. |

---

## 6. Q5 — the read-map methodology for the eventual fix (validator requirement)

The owner's gate stands: no sixth sitting until the wedge is resolved. If the fix direction is to relocate the owner PEM (and anything else new) to bytes shown **reader-safe as well as writer-safe**, the validator's check must map **READS**, not just writes. Methodologically, for every round write span `W` (window offsets → VA):

1. **Input pins and geometry**: hash-verify the APP slice, the driver, the payloads and the log; derive `W` from the driver's own write calls (constant + length + exact-length padding) — not from prose.
2. **Enumerate every reader of `W` in the firmware layer**, by class:
   - **(a) literal-direct**: every `LDR`-literal pool word / MOVW-MOVT value equal to an address in `W` or to the object base (`OBJ0` `0x40E4E8B8`, `OBJ1` `0x40E4ECE8`, `VFS` `0x40E4E8A0`); scan aligned + unaligned raw words and both MOVW/MOVT forms.
   - **(b) pointer-derived**: every function that obtains the object base — the selector `FUN_4005C3B4` callers (currently 14) and `VFS+offset` computations — and every load, scalar read, string copy (read source), `strlen`, `memcpy`, `memcmp`, `snprintf` with source in the object; track the base register through the function and count called primitives as readers (the `strcpy` callee `0x40008D10` is an unbounded byte loop over the source).
   - **(c) descriptor/vtable dispatch**: map the FAT/exFAT descriptor tables (FAT base `0x40D64F9C`, exFAT base `0x40D65040`) for all slots (`+0x1C readdirEx, +0x38 open, +0x3C stat, +0x40 fstat, +0x48 close, +0x4C read, +0x54 lseek, +0x78 finfo, +0x7C fileinfo`); for the op under test (`0x1008`), compute the reachable slot set from the handler's direct/literal calls and the POSIX wrapper slot edges; list each reachable slot function's loads from the object with offset, width, access class (string/scalar), and mark unreachable slot functions with the basis.
   - **(d) ordering/precondition**: for every string read, prove the **nearest preceding writer** in the executed path (same function or an earlier call on the path) resets/terminates the string before the read; assert the branch condition (e.g., `cmp r0,#0; bge` after the writer call) so a writer failure cannot fall through to the read. Do not accept “a writer exists somewhere” — the order is the safety property.
   - **(e) access-class test**: classify each read as fixed-length, NUL-terminated string, or scalar length/index; intersect with `W`; fail closed if any read is a NUL-terminated string and the preceding writer does not guarantee a NUL before `W`, or if a length/index read overlaps `W`.
   - **(f) live-footprint precondition**: intersect `W` with the union of all prior live-written spans followed by clean 0x1008s (from the driver logs/manifests), and record both **span novelty** and **content-class novelty** (NUL-free text vs code/binary) — a span seen before with a different content class is not automatically safe.
3. **Executed-path evidence**: derive the reachable set from the handler with direct `BL` + literal-loaded `BLX` + vtable edges; enumerate unresolved indirect calls as scope gaps; state scoped negatives (“no scalar load in `[0x48,0x198)` on the reachable path”, not “never read”).
4. **Deterministic gates + mutants**: a script that asserts the raw words of each load/strcpy/writer/branch, computes the reachable set and the `W ∩ reads` result, and refuses on any mismatch. At least these in-memory mutants must be caught (the T-436 script does 4/4): (i) change the writer's `OBJ[0]=0` store to a non-resetting register; (ii) retarget the object vtable slot (cross-FS target swap); (iii) retarget the handler's open literal; (iv) change the finfo `strcpy` source from `OBJ+0` to `OBJ+0x48` (direct PEM read). A green assertion count over checks that do not encode these does not prove the read map (the T-334/T-425 lesson).
5. **Relocation criterion**: a candidate span is **reader-safe** iff (reader-map no-hit or a same-path writer-preconditioned NUL) **and** (not in any reachable NUL-terminated string range unless reset first) **and** (not in any reachable scalar read) **and** (live-footprint clean). For OBJ0/OBJ1 currently: the two middle spans `[0x40E4EAC8,0x40E4ECB8)` (OBJ0 `+0x210..+0x400`) and `[0x40E4EEF8,0x40E4F0E8)` (OBJ1 `+0x210..+0x400`) have **no reachable read** at all in the 0x1008 path (T-425's writer-safe spans are also reader-safe for the reads mapped here); the long-name buffer `[+0x000,+0x200)` is read (by finfo's `strcpy`) and is only conditionally safe because of the preceding writer — it should not be treated as reader-safe for arbitrary content. Note this would have to be confirmed for the other PTP ops the camera runs, not only 0x1008 (scope).

---

## 7. Honest unknowns and scope

1. **Run-5 log sequence vs the owner's correction** (§4.1): by the committed log and the pinned driver `13f423f0`, the timeout is at line 408 (post-`arm(CODE_VA)`) in the second `run_round`, and the P1 round completed with status 1 (payload executed). This contradicts the owner's correction phrase “no arm/pop of the payload” and the original record's “no window write/remap/swap”. I have **not** re-run anything; the finding is from the log bytes + driver text + the driver's own status gating. **Recommend the lead/validator re-read log lines 432–442 and driver lines 341–442/1096–1121.** Until reconciled, both the “no-armed-payload wedge” classification and the reader-safety framing carry that caveat.
2. **Card FS type and node fields at run 5** (FAT vs exFAT; `node+0x30` / `node+0x9c` of the chosen JPG): runtime values — **UNKNOWN/PROVISIONAL**. The Q2 verdict holds for both branches (gate-skip → `OBJ[0]=0`; gate-pass → NUL-terminated long-name copy), but whether the writer's long-name copy partially overwrote pem1 at `+0x48` can't be said without the node dump. This is not needed for the safety verdict.
3. **Live execution of `Fat_finfo`'s `strcpy`** is static-path CONFIRMED (the open-success branch has no further gate); not individually instrumented on the camera. The `vfs_open_like → posix_finfo` sequence is the only path for the handler's open #1 and is executed on every 0x1008.
4. **Response buffer `r4 = [0x4136BD14]`** and the PIMA object `r5` runtime addresses: static evidence shows they are distinct globals from OBJ0/OBJ1 and not computed from the VFS base; their runtime heap/buffer targets are not proven never to alias a written span (**UNKNOWN**, low concern — the handler's writes to `r4` are to a PTP response buffer, and no static pointer to `0x40E4E900` exists in the slice).
5. **`FsReadDir_S` path (`Fat_readdirEx`/`ExFat_readdirEx`)**: `OBJ+0` is filled by `FsReadDir_S` without the writer; the NUL-termination of its output was not analyzed because the slot `+0x1C` is not reachable from the 0x1008 path. If a later op/design uses readdir, check it.
6. **Indirect/computed dispatch blind spots**: reachability covers direct `BL`, literal-loaded `BLX`, and the POSIX descriptor-slot edges; unresolved `blx rN` sites exist in the reachable closure (function-pointer callbacks in logging/SIDC layers) and are not exhaustively resolved; negative claims (“readdirEx not reachable”, “no reads of the written spans”) are scoped to this search.
7. **The wedge mechanism itself** (P2 payload / P1-live-remap state / cache-L1 maintenance) was not investigated here beyond the log-sequence fact; that belongs to the wedge-record reconciliation.
8. **Payload semantics** (P1 status 1 = success + remap live; P2 design) are carried from the T-433b/T-433c validations (independently validated), not re-emulated here.

*Offline, read-only, static. Report defects in this report/script; the lead owns canonical grades and Linear integration. No Linear/Notion writes; no firmware bytes changed; nothing executed on any camera.*

---

# Follow-up (T-436b) — what hung at the second payload pop under the P1-left live state?

**Task:** the owner-framed wedge-hypothesis analysis following the T-436 census (`11ac16b`). **Role:** `disassembly-analyst`. **Mode:** offline, read-only, static, Tier 0; nothing runs on any camera. **Script (new):** `scripts/disassembly/t436b_p2_wedge_analysis.py`, SHA-256 `7bbf66eda799cd3fb7f64d124e9688bf805b09bcf9bed304ac0aa1c19e756c99` — `67/67 PASS`, `--self-test` `4/4` mutants caught, deterministic (two runs byte-identical); hash-pins P1/P2, the APP slice, owner/stock PEM, L1 map, driver `13f423f0`, run-5 log.

```sh
.venv/bin/python3 scripts/disassembly/t436b_p2_wedge_analysis.py             # 67/67 PASS, exit 0
.venv/bin/python3 scripts/disassembly/t436b_p2_wedge_analysis.py --self-test # 4/4 mutants caught
```

## 8.0 The starting state (corrected to the log's bytes)

- **The hung P2 round is the R40 copy's phase-2** (pre-arm line 432 `pre-arm 0x7cf34000 … PASS`; only one `pre-arm` line before the timeout, so R60 never started). Its PA is **`0x7cf34000`**, its L1 index `0x7cf`, and its L1 slot is **`0x3F005F3C`** (`0x3F004000 + 4·0x7cf`) — **the same slot P1 wrote**, not an R60 slot and not a `0x3F005F60`-class slot. (The prompt's “R60 descriptor's STR” / “`0x3F005F60`-class” is a slip: R60's slot would be `0x3F005FDC`-class for idx `0x7f7`, and R60-P1 never ran.)
- **P1-left state** (from the model, §8.1): L1[0x3f005f3c] = `0x7cf15406` (the stock word `0x7cf1d406` with bit 15 / AP[2] cleared: PL1 RO → PL1 RW); the 451-B owner PEM is at PA `0x7cf34000..0x7cf341c3`; P1's record at `OUT+0x34` = `0x7cf1d406`; P1's slot/MVA outputs `OUT+0x30=0x3f005f3c`, `OUT+0x38=0x7cf00000`; the payload's CPSR saved/restored; hook slot `0x124A` restored to the worker by the P1 round's finally.
- **P2 round before the hung pop:** guard (20 × 0x1008 GetObjectInfo), writes (P2 code at `0x40E4EF10`, REQ 32 B, PLACE 336 B, OUT+0x40 116 B), warm_pop#1, arm `MERGED_GADGET` (0x40002740), warm_pop#2, restore, rewrites, seed `OUT+0x20..0x2F`, `arm(CODE_VA)` (0x124A = 0x40E4EF10), warm_pop#3 → timeout. **The 22 clean 0x1008s of this round (20 guard + 2 warm_pops) ran under the P1-left state.**

## 8.1 The P1/P2 instruction paths re-derived from the frozen bytes

All 472 words of each payload are covered by Capstone; zero `BL/BLX`; every branch target in-image; the two literals pools and the tail `ldr pc` = `0x4005B8C4`. The script executes each payload in its own A32 interpreter (MCR = maintenance no-op + trace; CPSR mask tracked; a section-permission model for 0x7CF) against the run-5 RAM state.

### 8.1.1 P1 (stock → live remap) — the reference path that ran successfully

`counter guard (OUT+0x20 0x5a5a0000 → 0x5a5a0001) → CPSR save (OUT+0x28) + mask I/F (0xC0) → REQ magic/len=451 → low-12 {0x000,0x33E}/idx range/straddle checks → L1[0x3f005f3c] == stock 0x7cf1d406 check → record OUT+0x34 = 0x7cf1d406 → STR L1[0x3f005f3c] = 0x7cf15406 → DCCMVAU(slot), DSB, TLBIMVA(0x7cf00000), DSB, ICIALLUIS → 451-byte write at PA 0x7cf34000 (336 from PLACE + 115 from OUT+0x40) → DCCIMVAC ×8 lines [0x7cf34000, 0x7cf34200), DSB, ICIALLUIS → status=1 → CPSR restore → tail 0x4005b8c4`.

- Model result: **status 1**, slot `0x7cf15406`, record `0x7cf1d406`, span == owner PEM, tail `0x4005b8c4`. Linux-window writes are exactly `[0x7cf34000, 0x7cf341c3)`. `DCCIMVAC` operands exactly `PA + 64k` (k=0..7). `TLBIMVA` MVA = `0x7cf00000` (section base `idx<<20`).
- Live basis: the run-5 log's P1 round completed (T-436 §4.1): status 1, counter advanced, both hook restores PASS.

### 8.1.2 P2 (under the P1-left state) — every memory/system op

| # | Op (pc) | Address / effect | Value / operand | Under the P1-left state |
|---:|---|---|---|---|
| 1 | stores `OUT+0x18,+0x1C` (0x40E4EF14/18) | save hook args r0/r1 | opaque | section 0x40E untouched |
| 2 | counter (0x40E4EF1C/24) | `OUT+0x20` read/increment/write | 0x5a5a0000 → 0x5a5a0001 | fine |
| 3 | `mrs`/`str`/`msr` (0x40E4EF34–44) | save CPSR to OUT+0x28; mask IRQ/FIQ (#0xC0) | — | **masked window starts here** |
| 4 | REQ reads (0x40E4EF4C–6C) | `[0x40E4EAC8+0/4/8/12]` magic, PA, len | 0x53573433, 0x7cf34000, 451 | fine (0x40E section) |
| 5 | slot/MVA compute (0x40E4EF70–90) | slot = `0x3f004000+4·(PA>>20)`; MVA = `PA & ~0xFFF` | **slot 0x3f005f3c**, MVA **0x7cf34000**; stored OUT+0x30/+0x38 | fine |
| 6 | live-remap check (0x40E4EF94–B4) | read L1[0x3f005f3c] | expects `0x7cf15406`; sees P1's word | passes; on mismatch → E1 (no write) |
| 7 | record check (0x40E4EFB8–C4) | read OUT+0x34 vs REQ+8 | `0x7cf1d406 == 0x7cf1d406` | passes; on mismatch → F0 restore-first |
| 8 | **memcmp 451 B** (0x40E4EFC8–0x40E4F010) | **read `[0x7cf34000, 0x7cf341c3)`**, compare vs PLACE 336 B + OUT+0x40 115 B | owner PEM both sides | section 0x7CF descriptor **0x7cf15406 = PL1 RW, AF=1, Normal WB-WA**; P1 wrote these bytes and DCCIMVAC-cleaned them; read allowed |
| 9 | verdict word (0x40E4F014–1C) | `OUT+0x3C` = 1 (success) or 0 (F0) | — | fine |
| 10 | **restore STR** (0x40E4F030–38) | `ldr r1,[OUT+0x30]`; `ldr r2,[REQ+8]`; **STR `[0x3f005f3c]` = `0x7cf1d406`** | constant stock word (not the record) | same slot P1 wrote; L1 table in section 0x3F0 (L2 leaf `0x3F005415`, PL1 RW); permitted |
| 11 | maintenance (0x40E4F03C–54) | DCCMVAU(slot), DSB, **TLBIMVA(0x7cf34000)**, DSB, **ICIALLUIS** | same 5-op selector quintet as P1 | same op classes P1 executed on the same slot/section; P2's TLBIMVA MVA is the page base `0x7cf34000`, P1's the section base `0x7cf00000` — same VA[31:20]=0x7cf |
| 12 | verify (0x40E4F058–80) | read L1[0x3f005f3c] vs REQ+8 | `0x7cf1d406 == 0x7cf1d406` | fine (section 0x3F0) |
| 13 | status (0x40E4F084–88) | `OUT+0x24` = 1 (or 0xE1/0xF0/0xF1) | — | fine |
| 14 | exit (0x40E4F0A4–B4) | CPSR restore; r1/r0 reload; `ldr pc` = 0x4005B8C4 | — | fine |
| 15 | second hook invocation (same 0x1008) | counter 0x5a5a0001 → 0x5a5a0002 → `bne exit_tail_nocpsr` → tail | no-op | as in every prior round |

- **Model result:** status **1**, slot **0x7cf1d406**, span unchanged (owner PEM), tail **0x4005b8c4**, CPSR restored. Linux-window reads are **exactly** `[0x7cf34000, 0x7cf341c3)` (451 bytes); **no Linux-window access occurs after the restore STR**. P2's stores are exactly: OUT+0x18, +0x1C, +0x20 (+0x1C/+0x20 as listed), +0x28, +0x30, +0x38, +0x3C, **slot 0x3f005f3c** (once, `0x7cf1d406`), OUT+0x24 (`1`).
- **Branches in the model:** F0 (one span byte corrupted) → status `0xF0`, slot restored to `0x7cf1d406`, tail; not-live (stock slot) → status `0xE1`, no slot write; tampered record (`OUT+0x34=0xDEADBEEF`) → restores the **constant** `REQ+8`, status `0xF0`, slot write `[0x7cf1d406]`.

### 8.1.3 Byte-level finding: the missing ISB (ICIALLUIS substituted) — validation decode error

Raw selector decode of every CP15 MCR in both payloads (script-asserted):

- **P1:** `DCCMVAU(7,11,1)`, `DSB(7,10,4)`, `TLBIMVA(8,7,1)`, `DSB(7,10,4)`, **`ICIALLUIS(7,1,0)`**, then in the clean loop `DCCIMVAC(7,14,1)`, `DSB(7,10,4)`, **`ICIALLUIS(7,1,0)`**.
- **P2:** `DCCMVAU(7,11,1)`, `DSB(7,10,4)`, `TLBIMVA(8,7,1)`, `DSB(7,10,4)`, **`ICIALLUIS(7,1,0)`**.

`MCR p15,0,Rt,c7,c1,0` (word `0xEE07?F11`) is **ICIALLUIS** (invalidate all instruction caches to PoU, inner-shareable) — the repo's own decoders say so (`scripts/disassembly/t031_fn.py` mapping `(7,1,0):"ICIALLUIS"`; T-031 `0x81D54 ICIALLUIS (0xEE070F11)`; T-238 `bhi 0x40002730 → ICIALLUIS (c7,c1,0)`). It is **not** `ISB`. The real ISB is word `0xF57FF06F` (as clang assembles `isb sy`; the legacy CP15-encoded ISB is `(7,5,4)`). **Neither payload contains any ISB.** The T-417 design's maintenance contract and the live-proven C' precedent (T-289 payload: `dsb sy; isb sy` = `0xF57FF04F`, `0xF57FF06F`) use `STR → DCCMVAU → DSB → TLBIMVA → DSB → ISB`. The T-433b/T-433c validations' line “`DSB(7,10,4)→TLBIMVA(8,7,1)→DSB(7,10,4)→ISB(7,1,0)`” is a **decode error** (the field tuple is right; the name is wrong). Architectural consequence: after a TLB maintenance instruction, the DSB completes it but the new translation is only guaranteed visible to subsequent instructions after a context-synchronization event (ISB); the payload has none between the maintenance and its next memory accesses. This is a concrete, falsifiable defect in the frozen bytes and the validation; its causal role in the wedge is **UNKNOWN** (see §8.2).

### 8.1.4 P2 vs P1 — what is actually new

Every P2 CP15 selector tuple is in P1's set (`{(7,11,1),(7,10,4),(8,7,1),(7,1,0)}`); the same slot `0x3f005f3c`; the same 1 MiB section `0x7cf`; the same DCCMVAU line (`0x3f005f00`); the restore is the same kind of STR P1 made. The only operations **without a P1 precedent** are:

1. the **451-byte read** of the remapped PA (P1 only wrote it);
2. the **restore value** (`0x7cf1d406`, RW→RO) rather than the remap value (`0x7cf15406`, RO→RW);
3. the TLBIMVA MVA is the page base (`0x7cf34000`) rather than the section base (`0x7cf00000`) — same section entry;
4. P1's extra `DCCIMVAC ×8` loop is absent (P2 performs no payload data writes in the section).

## 8.2 Candidate 1 — the second remap under the first

**Verdict: FAIL as a directly demonstrated fault; the instruction-level path under the P1-left state is deterministic and clean. Two residual mechanisms are real but not derivable from the bytes as faults: the missing ISB (ICIALLUIS substitution) and a synchronous abort inside the masked window (the fault-spin delivery).** Grades: model result **CONFIRMED** (own interpreter on the frozen bytes; 67/67 checks); “P2 cannot hang under the P1-left state in the model” **CONFIRMED for the modeled machine**, **not a hardware proof**; missing-ISB defect **CONFIRMED (bytes + decode)**; causal link to the wedge **UNKNOWN**.

- The P2 path performs no access that violates the P1-left permissions: every Linux-window read is in `[0x7cf34000,0x7cf341c3)` under descriptor `0x7cf15406` (PL1 RW, AF=1), and **no access to section 0x7CF occurs after the restore STR**. The slot STR targets the same L1 entry P1 wrote; the L1 table is CPU0's (self-map leaf `0x3F005415`, PL1 RW), and P1 already read/wrote that slot.
- The second remap is not a new slot, not a new operation class, and not a new section. The P2 operations that are new (the 451-B memcmp read; the restore value) cannot fault under the modeled state: the section is RW before restore and the read is a normal cached read of lines P1 wrote and cleaned; the restore STR writes a word to a slot accessible via the RW self-map leaf.
- **The two ways the real machine could still differ from the model:**
  1. **The maintenance/synchronization contract.** Both payloads omit the architectural ISB and substitute `ICIALLUIS`. P1's post-remap stores (the first place a stale RO translation could fault) did **not** fault on the live run; P1 returned status 1. P2's post-restore window has no section access inside the payload, so a stale TLB entry after P2's TLBIMVA has no in-payload consumer either. Whether the missing ISB can cause a fault/stall on this silicon (e.g., via the CPU0-side TLB/cache or the inner-shareable ICIALLUIS interacting with CPU1) is **UNKNOWN**; it is a real deviation from the validated design and must be corrected before relying on the payload.
  2. **A synchronous abort inside the IRQ/FIQ-masked critical section** (CPSR masked at `0x40E4EF44` until the restore at `0x40E4F0A8`). If any access inside that window faults (permission/translation/parity/bus), the abort vectors (`0x40000010` data / `0x4000000C` prefetch) reach T-414's pinned fatal path `0x40001E40` → `[FATAL]dead` → repeated fault → `[FATAL]multiple faults` → **`b .` at `0x4000208C`** (raw word `0xEAFFFFFE`, script-confirmed at 0x4000208C; no automatic reset; power cycle/battery pull recovers). That path produces exactly the observed full-system wedge: no USB reply, USB dead, LED solid red, switch unresponsive. The held bytes do not identify an access in P2 that would fault; the model says none should.

## 8.3 Candidate 2 — the 0x1008's APP processing under the P1-left state

**Verdict: FAIL as an independent cause.** Under the P1-left state the **same 0x1008 op** completed cleanly **22 times** in the P2 round before the armed pop (20 guard GetObjectInfo — log line 438 names 20 enumerated card objects — + warm_pop#1 + warm_pop#2), and 3 more times in the P1 round (lines 376/380/408). The script asserts the 0x1008 handler closure (306 functions, T-436) contains **no DualosIpc entry** and **no Linux-window pointer literal**; the handler's open/read/stat/close is APP-side PIMA + APP VFS (FAT/exFAT, `0x4005A428`/`0x4005ECD0` etc.), and its known read map (T-436 §2) is unchanged by the P1-left state. The only state differences at the timed-out pop are: (i) hook slot `0x124A` = `CODE_VA` (P2 payload) — previously `ZP_WORKER` (guard, warm_pop#1) or `MERGED_GADGET` `0x40002740` (warm_pop#2, which itself is a cache-maintenance gadget that ran clean under the P1-left state); (ii) the driver's seed block at `OUT+0x20..0x2F`; (iii) the P2 code at `0x40E4EF10`. The k1 hook fires inside `FsOpenFile_S` (before the writer touches OBJ0), so the payload runs inside the APP's 0x1008 call chain with IRQ/FIQ masked. The APP logic is the carrier, not the change.

## 8.4 Candidate 3 — the Linux-side coherence interaction

**Verdict: FAIL as a hang path. No path from the changed page or CPU0's remap to the hung 0x1008 was found.**

- **What R40 is** (T-429 V1/V3): the `/etc/.bpub.pem` file **page-cache page** — one clean, non-mlocked SquashFS page, `squashfs_aops` has **no writepage**, LRU-reclaimable; R60 is fragment-cache entry 0 page 21. CPU0's physical write to `0x7cf34000` bypassed Linux's PTE/dirty tracking (the page stays clean in the kernel's view; no writeback event reads it).
- **CPU1's translation tables are its own** (T-417 §4: CPU1 kernel final `0x1140E/0x1141E`; CPU0's TTBR0 `0x3F004000` table is a different table). CPU0's edit to L1[0x7cf] changes only CPU0's view of the section; CPU1's mappings are unchanged (RO still; reads fine). The shareability/PoC question in T-417 was about CPU1 *observing* the new bytes at verify time; it is not a fault path here.
- **The 0x1008 does not touch the key page.** The handler closure has no DualosIpc call and no Linux-window pointer literal (§8.3). The lead's “0x1008's Linux half via the DualosIpc — the kernel reading the JPG's pages”: the held 0x1008 path is entirely the APP's PIMA/VFS (card JPG open/read/stat/close); even if card block I/O passed through Linux, the kernel would read the JPG's own file/block pages, **not** the `/etc/.bpub.pem` page-cache page. Different inode/page; the bpub.pem page is not in the path. (The JPG path's pages could live in the same 1 MiB section 0x7cf or another, but reading them touches only their own physical pages.)
- **If Linux evicts/reallocates the page between P1 and P2** (or re-fills it from NAND): P2's memcmp fails → the **F0 restore-first path** restores L1[slot] to `0x7cf1d406`, writes status `0xF0`, restores CPSR, tail-calls (`model confirmed`, §8.1.2). That is a fail-closed refusal, not a hang. If the page is merely still intact in a freed frame, the memcmp passes and the restore proceeds. No Linux-side event reads or writes the page during the 0x1008.
- Residual UNKNOWN: the design's S6a note (the CPU0-RW exposure of the section mid-gap is UNMEASURED) — e.g., if an APP or DMA master wrote into the section while it was RW, Linux memory in that section could be corrupted. No such access was found in the 0x1008 closure or in the payloads (the payload writes only the 451-B span and the descriptor; the script asserts all P1/P2 stores).

## 8.5 Candidate 4 — wedge-record reconciliation

**The T-371 CodeSentry fence cannot explain tonight.** Live configuration (T-371 R12, runbook S80): regions 0 and 1 enabled (`[0x10015873]=0x03`); region 0 = `[0x40001820, 0x40D5EFD0)` (APP code), region 1 = `[0x40000000, 0x40000950)` (low DRAM); **write mask `0x7FFF` (masters 0–14 monitored), read mask `0x0000` (no read hits)**. Every tonight write is outside both regions: the window writes at `0x40E4E8xx..0x40E4F15C` (window base `0x40E4DF02` is above `0x40D5EFD0`), the L1 slot `0x3F005F3C`, the PA span `0x7cf34000..`; the script asserts this for the payload stores and every driver write span. Reads are unmonitored. So there is **no fence hit**; the T-371 hit→hang delivery (which remains UNKNOWN) is not implicated.

**Phenomenology vs the record's classes:**

| Class / round | Trigger | Onset / signature |
|---|---|---|
| CodeSentry / CodeSentry-fence class (T-354 stage 2, T-357a, T-357aw) | store + DCCMVAU/ICIALLU at an APP-code address (inside region 0); **decoded today as the fence** | delayed (≈1 min, ~5 min, <7 min), often after clean returns; wedge with LED red or off |
| m2s class | — | **REFUTED** statically (T-360) and twice live |
| Timer class | — | **REFUTED** (T-359 baseline clean through the 5-min boundary; T-354 stage 1 watched 10 min clean) |
| **Run 5 (this wedge)** | **no write in either fence region**; P1 payload ran clean; the P2 payload was armed at the hung 0x1008; the wedge occurred **synchronously inside the armed pop** (the 0x1008 reply never came; the fail-closed restore's own USB timed out; LED solid red, switch dead; battery pull) | immediate; no code-address write |

**The reconciled hypothesis space:**

1. **Same delivery (CPU0 fatal-abort spin) via a different trigger**: a synchronous data/prefetch abort inside P2's IRQ/FIQ-masked critical section → `0x40001E40` → `[FATAL]dead` → `[FATAL]multiple faults` → `b .` at `0x4000208C`. The phenomenology matches exactly (no reply, USB dead, LED red/switch dead, power-cycle recover, RAM-only). The trigger could be the missing-ISB/TLB/cache interaction, an abort on the restore STR or memcmp read under the real hardware state, or an unmodeled CP15/bus condition. The record cannot narrow it further from the bytes.
2. **A stall inside the masked window** (e.g., a DSB/TLBIMVA/ICIALLUIS/bus wait, or a cache/TLB maintenance hazard with CPU1 active / the inner-shareable ICIALLUIS) — the payload's IRQ/FIQ are masked, so even a non-fatal stall in the critical section can hang the USB thread; no copy of the wedge signature distinguishes CPU0-spin vs stall.
3. **Not the old delayed-consumer / code-write class**: tonight has no code write and an immediate onset; it should not be merged with the CodeSentry class without saying so.

**Scope correction for the wedge record:** the old “no arm/pop” wording is already superseded by T-436 §4.1; tonight's datum is “**no remembered code-address write, no fence hit; the wedge at the first live P2 payload execution under the P1-left state**”. The wedge class's trigger scope is broader than the CodeSentry fence (unless one of the two unmodeled mechanisms above is shown to be a fence-independent fault).

## 8.6 Reproducibility verdict and mitigation direction

**Stated plainly: the P1/P2 two-phase execution class is NOT PROVEN SAFE; reproducibility is UNKNOWN (one live sample, a hard wedge, and the modeled code path is clean).** It cannot be dismissed as a transient flake: this was the **first** live execution of a P2 pop under a live P1 remap, and it wedged; the only successful live data point is P1 (remap + 451-B write + clean) and the 22 clean 0x1008s under P1's state. Equally, the deterministic bytes+state model does not predict the hang, so the event is not proven reproducible either. Under the owner's gate (“no sixth sitting until resolved”), the conservative reading is **do not re-attempt this P1→P2 class as-is**. The concrete defects/risks to resolve offline first are: (a) the missing ISB (ICIALLUIS substituted) in both payloads and the validators' mis-decode; (b) the S6a inter-phase live-remap state itself (the design's own UNMEASURED state); (c) the unmodeled fault/stall paths inside the IRQ/FIQ-masked critical section.

**Mitigation directions (analysis only — NO design without the owner):**

1. **Fix the maintenance contract**: use a real `ISB` after `DSB` (`STR → DCCMVAU → DSB → TLBIMVA → DSB → ISB`, as T-417 specified and the C' payload used); prefer the real barrier encodings (`0xF57FF04F` DSB / `0xF57FF06F` ISB) as C' did; re-validate the CP15 decode in T-433b/c (the `ISB(7,1,0)` label must be corrected to `ICIALLUIS`).
2. **Remove the S6a state**: place the write and the restore in **one** logical phase per copy (no seconds-wide live-remap inter-round gap): remap → write → DCCIMVAC → memcmp → restore → verify under one masked window, or restore the descriptor between rounds. Note the 472-B writer-safe ceiling forced the P1/P2 split; a single-phase payload needs a re-layout (or an explicit per-round restore/verify step), which is a design change for the owner. **Order:** “P2 before the P1 round” is **not viable** — P2's live-remap check (`L1[slot] == (idx<<20)|0x15406`) refuses E1 unless P1's remap is live, so the order is inherent.
3. **Pop cadence**: already minimal (one armed 0x1008 per phase; two k1 hook invocations per 0x1008 with the second a no-op). No cadence change removes the risk; the phase structure and the maintenance bytes are the axes.
4. Any further camera work is a Tier-3 new-risk-class decision for the owner after a rebuilt, re-validated payload and a fresh plan/critic review.

## 8.7 Single best next check

**Offline (no camera):** re-audit the frozen P1/P2 CP15 sequence against ARMv7-A and the live-proven C' precedent (`0x4004EFE8..0x4004F000` uses real `dsb sy` + `isb sy`): confirm the `MCR p15,0,Rt,c7,c1,0` = **ICIALLUIS** substitution (and the missing ISB) in the bytes, and correct the T-433b/T-433c validation's `ISB(7,1,0)` decode; then re-derive whether the S6a inter-phase state can be removed (single-phase per copy) or the descriptor restored between rounds. This is deterministic, uses only the held artifacts, and produces the corrected payload pair to re-validate before any question of a sixth sitting. (A prospective live discriminating test — e.g., a payload that executes only P2's pre-restore path and refuses without the STR under the P1-left state — would itself be a new Tier-3 risk class and is not proposed here.)

## 8.8 Honest unknowns

1. **Why the P2 pop hung on silicon**: the modeled P2 path under the P1-left state completes cleanly; no byte-level access is predicted to fault. The missing-ISB defect, the unmodeled CP15/TLB/cache/bus behavior (including inner-shareable `ICIALLUIS` with CPU1 active), and an abort/stall inside the masked window are the candidate mechanisms; the record cannot select among them. **UNKNOWN**.
2. **CPU1/SCU/shareability state on the run-5 boot** (T-417's T-420/V7-5 gate): the design's CPU0-only scan could not establish CPU1 `ACTLR.SMP`/SCU; the CPU1-observation question was unmeasured and the live swap was only guarded by the CPU0-side checks. Whether any cross-core maintenance effect contributed to the hang is **UNKNOWN**.
3. **The actual fault-handler behaviour on a fault inside the masked section**: T-414's fatal path (`[FATAL]dead`/`[FATAL]multiple faults`/`b .`) is pinned from the APP slice; whether the live handler reached it (rather than a bus stall) cannot be confirmed from the log (no console capture). **UNKNOWN**; the wedge signature is consistent with it.
4. **The Linux page state at the hung pop** (still resident/clean vs evicted): not observable post-hoc; only matters to whether P2 would have taken the success or F0 path — both are modelled clean and neither hangs.
5. **Whether the P1 payload’s DCCIMVAC-cleaned data and the P1-left descriptor were intact at the P2 pop** (e.g., any intervening CPU1/other writer to `0x7cf34000`): a change would have made P2 take F0 (restore + refuse), not hang. The log's absence of the reply cannot distinguish success/F0/hang inside the payload; the wedge signature says the payload (or the 0x1008 under it) did not return.
6. **The card JPG's pages vs the key page in the same 1 MiB section**: not re-derived (runtime allocation); the T-436 read map shows the 0x1008 does not read the key's page; reading the JPG's own page would not touch `0x7cf34000`. If the Linux side ever accessed `0x7cf34000` during the 0x1008, the section is CPU0-only remapped and CPU1's table is separate, so its mapping is unchanged; no path found.
