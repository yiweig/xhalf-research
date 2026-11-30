# T-233 — The card-event trigger's chain identity, fingerprint and consumer selection

**Task:** T-233 (`disassembly-analyst`, Linear XHF-403). Static, read-only, offline. No device, no firmware writes, no extraction, nothing executed, no Linear/Notion writes. **Status:** investigative, **pending independent validation**; the lead owns canonical grades. This report constructs and emits no payload and gives no procedure.
**Script:** `python3 -I scripts/disassembly/t233_card_event_chain.py` → **316 PASS, 0 FAIL**, exit 0 (exit 1 = a self-check failed; exit 2 = slice/input problem). Two runs are byte-identical; `--check` prints only failures plus the result line. Script SHA-256 `a5d0f75b4e353e7b5e794eb58a4c01f3d24e2171bfa6081bcbceb5e624e95c10`.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (recomputed by `xhalf.load_slice("app")` on every run, re-pinned in the script). `VA = 0x40000000 + file offset` (**PROVISIONAL**). The slice ends at `0x40E38400`; the VFS object, the node pools, gsUI and the card-detect register window are all **above** it — runtime state, never read as image bytes.
**Decoder:** `xhalf` A32 field decoders (branch targets recomputed from the imm24/H fields) + Capstone 5.0.7 for class cross-checks on the three `blx` sites only.
**Inputs:** T-223 @ `7a45849` (the validated 0x1025 chain), T-221 @ `b93a27d` (the consumers and the entry-state table), T-214 @ `2c0285c` (§4.5 the second `Ptp_Init` caller), T-222 @ `de57fb8`/`fe56738` and T-225 @ `b53fd9b` (MountMedia / DisMount precedence), T-232 @ `568ff35` (the 0x1025 arm's side-effect inventory), `research/runbooks/h12-live-session-log.md` §21 (the 2026-11-30 11:50–11:52 probe).
**Not used:** Linux rootfs / AbilityWiFi binaries, `research/calibration/`, the legacy repository, web, device, Linear/Notion writes.

Grades: **DIRECT** = raw words, a whole-slice census, or a mechanically recomputed target. **DATA FLOW** = a value traced through registers/memory/fields. **INDIRECT TARGET RESOLVED** = a `blx`/`ldr pc` whose target set is pinned through a table or a registered struct. **RUNTIME** = decided by device state, not gradable PASS. Claim grades: PASS / FAIL / INCONCLUSIVE.

---

## 1. Answers in brief

| Item | Answer | Grade |
|---|---|---|
| (a) Chain identity from MountMedia(2) down | **Link-equivalent to T-223's 0x1025 chain**, word for word: `MountMedia(2) → 0x400BD1F8 → 0x400C671C → 0x4004B9DC → vfsUnmount/vfsMount → posix_umount/posix_mount → FS descriptor → AllocResource → AllocNode(rec,0) → C4`, same probe order (FAT → exFAT → RAM), same single node allocation | **PASS**, DIRECT (three links INDIRECT TARGET RESOLVED) |
| (a) Chain identity upstream of MountMedia | **Divergent**: different entry (message handler, not the PTP op), different gates, two handler invocations instead of one command, no drive-1 mount, an extra flag-refresh call, and `Ptp_Init` instead of the save/reset/RTC block | **PASS**, DIRECT (gates RUNTIME) |
| (a) Reconcile the live −1/+1 | The measured shape (free +1, in-use −1, head = the freshly pushed node, no return to the pre-event head) is **one unmount-side FreeNode and no mount-side pop**. The event demonstrated the unmount half; it did **not** demonstrate a C4 execution. Two runtime causes fit; one is named and discriminated below | **PASS** for the decomposition; the cause is **RUNTIME / INCONCLUSIVE** |
| (b) The fingerprint | Pre-declared below: a successful event is **net zero and returns the free head to the pre-event value H0**; the freed root reappears at the in-use **tail**. Failure signatures F1/F3/F4 are distinct | **PASS** (derived from the bytes) |
| (c) Consumer selection at this pool state | The head is non-null (nodes 63 → 45), so `AllocNode` takes the pop path and fires **C4 (`+0x88C`, `0x40E4F12C`)**; the drained-pool hook `+0x894` (`0x40E4F134`) is **not an alternative to C4** (it fires only at head == 0, and the pop and C4 still follow). A single mount allocates exactly one node. **New:** the third hook `+0x890` (`0x40E4F130`, offset **0x122E**) runs on every `FreeNode`, so the unmount half of the measured event already exercised it | **PASS**, DIRECT |

---

## 2. The card-event chain, link by link

Words are `addr word`. Every word in this table is pinned in the script; branch targets are recomputed, not copied.

### 2.1 The entry (new evidence)

`0x404D665C` is a **UI message handler**: `push {r0-r3,r4-r6,lr}`, `r0` = message id, `r1` = argument, and a compare chain on `r0`. Its identity is carried by its own log strings, loaded straight-line in the arms: `"Dps Card re-In"` (`0x40BB9AC7`, load `0x404D69E8`), `"Process need Clear OSD"` (`0x40BB9AD7`, `0x404D69F0`), `"   --> DPS CARD IN "` (`0x40BB9AEF`, `0x404D69F8`), `"gsUI.uwMode= 0x%04x"` (`0x40BB9B04`, `0x404D6A0C`). The **same function** also holds the card-OUT arm (§2.3), which is what makes the two-event structure provable from one body.

| # | Link | Key raw words | Grade | vs T-223 |
|---|---|---|---|---|
| K0 | Handler entry `0x404D665C`; `r4` = msg, `r6 = 0x40E65950` (gsUI) | `404D665C E92D407F`, `404D6660 E1A04000`, `404D66E4 E59F68C0` (pool `0x404D6FAC = 0x40E65950`) | DIRECT (body); **dispatch = UNKNOWN** (see N1) | new |
| K1 | Message `0xF0000046` → card-IN arm `0x404D69C4` | `404D66E0 E59F38C0` (pool `0x404D6FA8 = 0xF0000046`), `404D66E8 E1540003`, `404D66EC 0A0000B4` → `0x404D69C4` | DIRECT | = T-223 K1 (extended) |
| K2 | First gate: the `+0x101F` present latch must be **0**; then `0x404E8A00` refreshes the latch | `404D69C4 E301301F`, `404D69C8 E7D63003`, `404D69D0 1A00016C` → `0x404D6F88`, `404D69D4 EB004809` → `0x404E8A00` | DIRECT (words); **RUNTIME** (value) | new |
| K2b | Second gate: `[0x413CA9F8+0xA05]` must be non-zero, else log-and-return `0x404D6A50` | `404D69D8 E59F35F8` (pool = `0x413CA9F8`), `404D69DC E5D33A05`, `404D69E4 0A000019` → `0x404D6A50` | DIRECT (words); **RUNTIME** | new |
| K3 | `gsUI.uwMode − 0x8000`, `cmp #8`, `ldrls pc`; table `0x404D6A2C` = {0x8000→`0x404D6A58`, 0x8001→`0x404D6AB0`, 0x8002→`0x404D6F88`, 0x8003/4/5→`0x404D6AB0`, 0x8006/7→`0x404D6F88`, **0x8008→`0x404D6A64`**} | `404D6A00 E3014008`, `404D6A18 E19630B4`, `404D6A1C E2433902`, `404D6A20 E3530008`, `404D6A24 979FF103` | DIRECT (table); **RUNTIME** (which mode) | extends T-223 K1 |
| K4 | Mount arm: `mov r0,#1; bl MountStoreMemory` | `404D6A64 E3A00001`, `404D6A68 EB017EE3` → `0x405365FC`; second arm `404D6ACC EB017ECA` → same | DIRECT | = T-223 K1/K2 |
| K5 | After the mount (0x8000/0x8008 only): PTP callback `0x405E6868(0x206, bit5 ? 1 : 2)`, `0x4038D764(0)`, **`Ptp_Init`**, tail `0x4038D764(1)` | `404D6A78 E3000206`, `404D6A88 13A01001`, `404D6A8C 03A01002`, `404D6A90 EB043F74` → `0x405E6868`, `404D6A9C EB03CE61` → `0x405CA428` | DIRECT | **new** (T-223 K1 stopped at the mount) |

**The latch polarity is symmetric and it is the event's edge detector.** `0x404E8A00` computes `present = !bit5([0x10009000+0x4C])` and stores it at gsUI`+0x101F` (and `!present` at `+0x1021`): `404E8A08 E5D1304C`, `404E8A10 E2233020`, `404E8A14 E7E032D3`, `404E8A18 E7C23000`, `404E8A1C E223C001`. The **card-IN** arm runs when the stored latch says *absent* (this is the insert edge); the **card-OUT** arm runs when it says *present*. Both call `0x404E8A00` first, so the latch is the debounce state. The live probe's mount therefore only ran because the latch was 0 at handling time — a **RUNTIME** value.

### 2.2 The mount side (shared tail)

| # | Link | Key raw words | Grade | vs T-223 |
|---|---|---|---|---|
| S0 | `MountStoreMemory(1)`: card-present test is the **register** `[0x10009000+0x4C]` bit5 == 0, not a cached flag; then `MountMedia(2)` | `4053665C E59F311C` (pool = `0x10009000`), `40536664 E5D3204C`, `40536668 E2022020`, `40536674 1A000003` → `0x40536688`, `40536680 E3A00002`, `40536684 EBFFFE4C` → `0x40535FBC`, `40536688 E5850008` | DIRECT | = T-223 K2 |
| M1 | `MountMedia(drive)`: clear the error latch (`strb 0,[0x40F129A0+2]`), SD misc(9,2,`0x40535BC0`), **misc(3,2,`0x40535C4C`)** re-arms the SD slot, then `mov r0,r4; bl 0x400BD1F8` | `4053602C E5C67002`, `40536030 EBEE1996`, `40536038 E59F21B8` (pool = `0x40535C4C`), `4053603C E3A00003`, `40536040 EBEE1992`, `40536054 E1A00004`, `40536058 EBEE1C66` | DIRECT | = T-223 M1 |
| M2 | `0x400BD1F8 = b 0x400C671C`; device lookup, state test, activation, `ldr r3,[r5,#0x3C]; blx r3` | `400BD1F8 EA002547`, `400C6728 EBFD6D47`, `400C67A0 EBFD6D85`, `400C67A8 1A000007`, `400C67B0 EBFD6D3B`, `400C67CC E595303C`, `400C67F4 E12FFF33` | DIRECT (the `blx` target is M3) | = T-223 M1/M2 |
| M3 | Drive 2 → SD driver; `+0x3C = 0x4004B9DC` | `400BC684 = 4004B9DC` (pool word) | INDIRECT TARGET RESOLVED + DATA FLOW (BSS map) | = T-223 M3 |
| S1 | `0x4004B9DC`: `[0x40E4E3E0+0x58]` (device id) → `0x4002DE04` check → `vfsUnmount(v)` → `vfsMount(v,0)` | `4004B9DC E59F306C`, `4004B9E4 E5934058`, `4004B9F4 EBFF8902`, `4004BA18 EBFF1161`, `4004BA20 E3A01000`, `4004BA24 EBFF10FE` | DIRECT | = T-223 S1 |
| V1 | vfs mount table `0x40D6418C` (13 × 8): entry 3 = `"D:"`, id 2 | `40D641A4 = 40D6421D` ("D:"), `40D641A8 = 2` | DIRECT | = T-223 V1 |
| V2 | `vfsUnmount 0x4000FFA4`: table scan, then `bl posix_umount`; **`cmn r0,#2` → benign return** (no mount record) | `4000FFC0 E5933004`, `40010058 EB008122`, `4000FFD0 E3700002`, `4000FFD4 0A000023` | DIRECT | = T-223 V2 (+ the −2 path) |
| V3 | `vfsMount 0x4000FE24`: table scan, `r2 = 0` (fsname NULL), `bl posix_mount` | `4000FE70 E3A0400C`, `4000FF18 E3A02000`, `4000FF24 EB007F4F` | DIRECT | = T-223 V3 |
| U1 | `posix_umount`: record lookup; **no record → `mvn r0,#1` = −2**; else `[mrec+0x264]` descriptor → `[+0x68]` → `blx` | `4003051C EBFFF49F`, `40030520 E2504000`, `40030538 E3E00001`, `4003059C E5943264`, `400305A8 E5933068`, `400305CC E12FFF33` | DIRECT | = T-223 U1 (adds the −2 return site) |
| U2 | FS descriptors: FAT `0x40D64F9C` (`+0x5C 0x4005A6BC`, `+0x68 0x4005AEDC`), exFAT `0x40D65040` (`+0x5C 0x4005EF64`, `+0x68 0x4005F740`), both priority `0x600000` | descriptor words at `0x40D64F9C`/`0x40D65040` | INDIRECT TARGET RESOLVED | = T-223 U2 |
| U3 | FAT `+0x68` → `FsUnMountFileSystem_S 0x40032E68` → `FreeResource 0x4005D1C0`; the FAT mount `0x4005A6BC → 0x40032B30` (`4005A87C EBFF60AB`), exFAT mount `0x4005EF64 → 0x4007C904` (`4005F0F8 EB007601`) | as listed | DIRECT | = T-223 U3/P3 |
| U4 | `FreeResource`: record lookup, `0x4005CD9C(rec,1)`, then **two in-use-list walks** that `FreeNode` every node whose back-pointer matches, then free the record and `str 0` in the table slot | `4005D1C8 EBFFFB40`, `4005D244 EBFFFED4`, `4005D250 E59328A0`, `4005D27C EBFFFC83`, `4005D290 E5932880`, `4005D2B0 EBFFFC76`, `4005D38C E5853004` | DIRECT | = T-223 U4 (**extended**: it also frees nodes) |
| P1 | `posix_mount`: `posix_initialization` first, then `0x4002D7A0`, then `FindFsByName(0)` stored at `[mrec+0x264]` | `4002FC78 EB000082`, `4002FD1C EBFFF69F`, `4002FD48 E5840264` | DIRECT | = T-223 P1 |
| P2 | Probe loop: skip a descriptor with `+0x5C == 0`; `blx [desc+0x5C]`; a positive result succeeds, ≤0 advances via `[desc+0xA0]`. Registration order FAT, exFAT, RAM | `4002FD6C E593205C`, `4002FDB8 E12FFF33`, `4002FDC0 BA000007`, `4002FDDC 1A000002`, `4002FDF0 E59330A0`, `4002FDF4 E5843264`; registration `4002FECC/4002FEE8/4002FF00` | INDIRECT TARGET RESOLVED | = T-223 P2 |
| P4 | FS mount: `AllocResource`, then **iff `[fsrec+0x2A0]==0`** `AllocNode(fsrec, 0)` and store the root at `+0x2A0`. FAT `40032BC8/40032BE0/40032BE8/40032C04/40032C10/40032C1C`; exFAT `4007C99C/4007C9B4/4007C9BC/4007C9D8/4007C9E4/4007C9F0` | as listed; `mov r1,#0` at `40032C04 E3A01000` and `4007C9D8 E3A01000` | DIRECT | = T-223 P4 |
| C4 | `AllocNode 0x4005C5F4(fsrec,k)`: free head at `+0x87C`; pop `[head] → head`; `blx [rec+0x88C]` (C4); append at the **in-use tail**; `[node+0x6C] = rec` when k == 0 | `4005C638 E594387C`, `4005C6D0 E5941000`, `4005C6D4 E5831004`, `4005C6D8 E592388C`, `4005C6EC E12FFF33`, `4005C744 E5834000`, `4005C74C 0584506C` | DIRECT | = T-223 C4 |

`AllocNode` uses **`k` = the record index** (0 here, because every mount passes `r1 = 0`). Record 0 is the VFS object at `0x40E4E8A0+0`; record 1 is at `+0x20` and its consumer is `+0x8AC` = `0x40E4F14C`.

### 2.3 The card-OUT side (new evidence)

| # | Link | Key raw words | Grade |
|---|---|---|---|
| K6 | Message `0xF0000047` → card-OUT arm `0x404D6B80`; first gate: the latch must be **non-zero** (present), else return | `404D6B80 E301301F`, `404D6B84 E7D63003`, `404D6B8C 0A0000FD` → `0x404D6F88` | DIRECT (words); RUNTIME |
| K7 | Compare the latch with the live presence bit; `0x404E8A00` refresh; `[0x413CA9F8+0xA05]` gate | `404D6B90 E59F2464`, `404D6B98 E2222020`, `404D6B9C E7E022D2`, `404D6BB0 EB004792`, `404D6BB8 E5D33A05`, `404D6BC0 0A000020` | DIRECT |
| K8 | Switch `gsUI.uwMode − 0x8000`; arms `0x404D6C58`/`0x404D6C90`/`0x404D6CA4` call **`DisMountStoreMemory(1)`** | table `0x404D6C24`; `404D6C58 E3A00001` + `404D6C5C EB017C60` → `0x40535DE4`; `404D6CA4 E3A00001` + `404D6CA8 EB017C4D` | DIRECT (table); RUNTIME (mode) |
| K9 | `DisMountStoreMemory(1)`: status `[0x40F129A8]==0` → `0x10002` (unconditional, T-225 T1); else card/query/flag precedence (T-225) | `40535E30 E5943008`, `40535E38 0A000018` → `0x40535EA0`, `40535E70 E5D6304C`, `40535E80 1A000006`, `40535E98 E3A00002`, `40535EA0 E59F006C` (pool `0x40535F14 = 0x10002`) | DIRECT |
| K10 | `0x10002` → `0x400BD1FC`: `uxth r4` = 2 → `vfsUnmount(2)`; `tst r5,#0x10000` → `0x400BD3A0(2)` → deactivate (`[0x40E4AF18+2·4+0x20] = 0`) | `400BD200 E6FF4070`, `400BD20C EBFD4B64`, `400BD210 E3150801`, `400BD214 0A000001`, `400BD21C EB00005F`, `400BD418 EBFD926F`, `40021DE8 E5802020` | DIRECT |

So the physical event is **two handler invocations of the same function** with a physical gap between them, and the unmount of `D:` happens in the *card-OUT* invocation, not in the card-IN one.

### 2.4 Divergences from T-223's chain (summary)

| # | Difference | Consequence |
|---|---|---|
| D1 | Entry: PTP op handler `0x405CA67C` vs UI message handler `0x404D665C` | different transports; both are static, neither depends on the other |
| D2 | Gates: `0x1025 P1==1` + card bit vs present-latch edge + `[0x413CA9F8+0xA05]` + `uwMode ∈ {0x8000,0x8001,0x8003,0x8004,0x8005,0x8008}` | the card path has **more** runtime gates (G8, G9 below) |
| D3 | One command (`DisMount(1) → MountMedia(1) → MountMedia(2)`) vs two separate events (card-OUT unmount; card-IN mount only) | the card path never mounts `C:` in the same event; the pool delta is not comparable 1:1 |
| D4 | Extra call `0x404E8A00` (flag refresh) on both directions | writes gsUI flags only; no VFS, no node |
| D5 | The 0x1025 arm runs `ResetUIDefaultSetting(1)` + RTC default + COLDDATA save; the card-IN arm runs `0x405E6868(0x206)`, `0x4038D764`, **`Ptp_Init`**, `0x4038D764` | **the card trigger has none of T-232's destructive side effects**; it instead re-registers the vendor ops |
| D6 | `Ptp_Init` is re-run on the 0x8000/0x8008 card-IN arm | consistent with the live observation that the ops kept working across the event (re-registration or survival; not discriminated) |

Consequence for the trigger decision: the card event is **not** the 0x1025 chain with a different button — it is the *same mount machinery* reached through a different, additional-gated entry, and it executes only the half of the pair that its event delivers.

---

## 3. (a) Reconcile the live probe's −1/+1

The probe's measured facts (runbook §21): free 3 → 4, in-use 14 → 13, both walks truncated at the same out-of-window node, free head `0x40E596B8` → `0x40E56778`, the VFS slot byte-identical, the ops persisted, LED flash ≈2 s.

**The two heads are exact record-0 pool nodes.** `(0x40E596B8 − 0x40E4F158) / 0x2A0 = 63`, `(0x40E56778 − 0x40E4F158) / 0x2A0 = 45` (checked in the script). Both non-null ⇒ the pool was **not** drained, and `AllocNode` would take the pop path, never the `+0x894` hook.

**The direction of the delta is the whole story.** `AllocNode` pops from the free **head** and appends to the in-use **tail** (`0x4005C744`); `FreeNode` pushes onto the free **head** (`0x4005C5B0`). Therefore:

* a **free** is visible twice: free count +1 and in-use count −1 (the freed root is normally the in-use head);
* an **allocation** is visible once: free count −1; its in-use addition lands at the tail, which for a busy list is beyond the readable window, so it may not appear in the in-use count.

Measured: free **+1**, in-use **−1**, head = the *pushed* node (45). A push followed by a pop would have returned the head to 45's `next` = the old head (63) — LIFO cancels exactly. The head is still 45 ⇒ **no pop followed the push**. So the event's visible accounting is:

> **one unmount-side `FreeNode`, and no mount-side `AllocNode` in the readable prefix.**

That is precisely the one-node shape: the unmount freed the `D:` root (1), and the card-IN mount did not allocate.

**Why the mount might not allocate, and which alternative is better.** `AllocNode` is skipped in exactly two ways: (i) the FS probe returns ≤0 for FAT, exFAT and RAM, so `posix_mount` never reaches `AllocResource`/`AllocNode` (`0x4002FDEC`→`0x4002FDF0` advance, then `[mrec+0x264] == 0` → `0x4002FD78` error); or (ii) `AllocResource` returns an existing record with `[fsrec+0x2A0] != 0` (the `bne` at `0x40032BE8`/`0x4007C9BC`). (ii) requires a record that survived the unmount — but the same `FreeResource` that freed the root also frees the record and clears the table slot (`0x4005D38C`), so (ii) needs the freed node to have come from a *different* path. **(i) is the simple reading**: the card-IN mount's probe failed.

This matters: **the live probe does not show that the card event reaches C4.** It shows the unmount half of the chain and a mount attempt. The C4 link is statically reachable (PASS) but was not exercised on 2026-11-30. Alternatives that this does not exclude: the walk's window truncation (nodes with `off > 0xFFF0` are invisible; the free chain can leave the window in fewer steps than its length), a free/in-use pair that cancels outside the window, and the `0x4005CD9C` pre-free helper (it makes indirect driver calls; a node free inside it would not be attributed by these words). Grade: decomposition **PASS**; the on-device cause **INCONCLUSIVE / RUNTIME**.

---

## 4. (b) The pre-declared fingerprint

Declare these before any future run. Baseline = one 16-byte read at `+0x121A` (free head `+0x87C`, in-use head `+0x880`) plus the two bounded walks (`off ∈ [0x1256, 0xFFF0]`, cap 200 — the existing `tools/h12/sidc-write.py` `_walk`). Let `H0` = the baseline free head.

**A. Per-event expectation, from the bytes**

| Phase | Free count | In-use prefix | Free head | C4 |
|---|---|---|---|---|
| card-OUT processed (`DisMount(1)` → `0x10002` → `vfsUnmount(2)` → `FreeResource`) | **+1** (one push; +n if the volume held n back-pointer nodes) | **−1** (the root leaves the head) | becomes the freed root `R` | not reached |
| card-IN processed, mount succeeds (1 pop) | **−1** (back to baseline) | unchanged in-window (new node appended at the tail) | `R->next` = **`H0` exactly** | **once**, with node `R` |
| **Net over a successful pop+reseat** | **baseline** | **baseline** | **`H0` exactly** | once |

Hooks outside the C4 column: **G (`+0x890`)** fires once per freed node in the card-OUT phase (the ordinary case is one); **F (`+0x894`)** fires only if the baseline free head is 0 when the mount's `AllocNode` runs.

**B. Discriminators**

| Observation after the event | Reading |
|---|---|
| head == `H0`, free == baseline, in-use == baseline | **both halves ran and the mount allocated**; C4 fired on `R` |
| head == `R` (≠ `H0`), free +1, in-use −1 | **unmount ran, mount did not allocate** — F1 (probe failed) or F4 (AllocResource reused a record). *This is the 2026-11-30 shape.* |
| head == `H0`, free == baseline, in-use −1 | ambiguous: the counts depend on where each walk leaves the window. The head says a push+pop cancelled; re-read the in-use tail explicitly before concluding |
| free head == 0 at baseline | the drained-pool path: `+0x894` hook, `FreeNode` (`+0x890` hook), pop, C4 — **three** callbacks (§5) |
| no change at all | the event did not reach `MountStoreMemory` (latch/gate/uwMode) |

**C. What the walks cannot show (state it with the result):** nodes appended at the in-use tail (normal for an allocation) are often out of window; the free chain is a LIFO mix, so its in-window length is not its true length; `WALK_CAP = 200` bounds the walk; a node whose address is `> REC+0xFFF0` stops the walk silently. The **head identity** is the reliable observable, not the counts.

**D. Which nodes move, in words:** the mount's only allocation is the FS root (`AllocNode(fsrec, 0)` → `[fsrec+0x2A0]`, one per FAT *or* exFAT mount — the probe stops at the first success, so **one**, not two). The unmount frees exactly the nodes whose `[node+0x6C]` equals the freed record (FAT `0x40032E68` → `FreeResource`; the k=0 walk at `0x4005D290`–`0x4005D2B0`), which for a session that only did `0x1027` reads is the root alone.

---

## 5. (c) Consumer selection at this pool state

### 5.1 What is actually in the slot block

`FUN_4005BC7C` (sole caller `0x4002FEE4`, inside the once-guarded `posix_initialization`) initialises record 0 of `0x40E4E8A0`:

| Field | Value | F79 offset | Raw word |
|---|---|---|---|
| `+0x878` pool base | `0x40E4F158` | 0x1256 | `4005BE18/20` |
| `+0x87C` free head | 0 (builder then sets it to the base) | 0x125A | `4005BE38 E584587C`, `4005B6E8` |
| `+0x880` in-use head | 0 | 0x125E | `4005BE44 E5845880` |
| `+0x884` stride / `+0x888` count | `0x2A0` / `0x78` (120) | — | `4005BE24/BE2C` |
| `+0x88C` **consumer (C4)** | `0x4005B8E4` | **0x122A** | `4005BE34/BE3C` |
| `+0x890` **FreeNode hook** | `0x4005B90C` | **0x122E** | `4005BE40/BE48` |
| `+0x894` **drained-pool hook** | `0x4005B72C` | **0x1232** | `4005BE4C/BE54` |
| `+0x898` | record-1 pool base `0x40E62C58` | 0x1236 | `4005BE5C/BE64` |

So the lead's "k=1 slot `0x40E4F134`" is record-0's **`+0x894` hook** (offset 0x1232), not a record-1 slot. Record 1's consumer is `+0x8AC` = `0x40E4F14C` (offset 0x124A). The three record-0 slots and record-1's pool base sit in one 16-byte word group: a `0x1027` write at `0x122A` co-writes `+0x88C`, `+0x890`, `+0x894`, `+0x898` — the existing tool's family-preserving write is what keeps it valid.

### 5.2 When each hook fires

`AllocNode` (`0x4005C5F4`), in order:

1. lock; `head = [rec+0x87C]`;
2. **if `head != 0` → jump straight to the pop** (`0x4005C644`);
3. **if `head == 0`**: `r3 = [rec+0x894]`; if null → assert/return 0; else `blx r3(rec)` (**hook F**, `0x4005C664`). Its return `r7` must be a node pointer; `0x4005C490(rec, k, r7)` inserts it into the free list — which is itself `FreeNode`, and therefore calls **`blx [rec+0x890](rec, node)`** (**hook G**, `0x4005C528`) — then falls into the pop;
4. pop `r4 = head; head = [r4]`;
5. **`blx [rec+0x88C](rec, r4)`** (**C4**, `0x4005C6EC`); a zero return is an error;
6. `[r4] = 0`; append `r4` at the in-use tail; if k == 0, `[r4+0x6C] = rec`.

`FreeNode` (`0x4005C490`) calls hook **G** (`+0x890`) at the *start* of every free, with `(rec, node)`, and requires its return to be `>= 0` (`0x4005C52C E2505000`, `0x4005C530 AA000004`); only then does it unlink and push. `FreeResource` calls `FreeNode` once per node carrying the record's back-pointer, so **G fires on the unmount side of every card event**.

| Hook | F79 offset | When it fires (relative to a pop + reseat) |
|---|---|---|
| `+0x890` `0x4005B90C` (G) | **0x122E** | on **every** `FreeNode` — i.e. in the card-OUT unmount, for each freed node, **independent of the pool state**. The live probe's single free means it fired once, with `(rec, root)` |
| `+0x88C` `0x4005B8E4` (C4) | **0x122A** | on **every successful** `AllocNode` pop — i.e. in the card-IN mount, only if the mount allocated |
| `+0x894` `0x4005B72C` (F) | **0x1232** | **only** when the free head is exactly 0 at `AllocNode` entry; then G (via the insert) and C4 still follow |

**Consequences.**

* The drained-pool hook is **additive, never alternative**. Even at `head == 0`, F fires, then G (via the insert), then **C4 still fires** on the returned node.
* At any `head != 0` — the live state (nodes 63/45, non-null) — F does **not** fire; G fires only through the unmount's `FreeNode`, and C4 only through the mount's pop.
* A mount allocates **one** node, so **a single card-IN mount cannot drain a non-empty head**: the one `AllocNode` pops and C4 fires. To reach F, the free head must already be exactly 0 *when the mount's `AllocNode` runs*.
* If a host payload occupies `0x1232`, the firmware uses **its return value as a node pointer**: `FreeNode` inserts it, `C4` then `memset(node, 0, 0x9D)` (`0x4005B8F0`/`0x4005B8F8`) and sets `[node+0x70] = 1`, and the node is appended to the in-use list. That is a host-chosen arbitrary-address write performed by firmware, not a benign alternate entry. It also means a payload that returns 0 at `0x1232` **suppresses C4** (the error path at `0x4005C67C` returns through `0x4005C768`).

### 5.3 Answer for the composition round at *this* pool state

At the observed pool (head non-null, 3–4 in-window free nodes), the reached set for a full pop + reseat is:

1. **`0x122E` (G)** on the card-OUT unmount — the half the 2026-11-30 probe **proved** ran (one free, node 45). A host value at this slot would have been executed by that event, with `(rec, node)` and a required `>= 0` return.
2. **`0x122A` (C4)** on the card-IN mount — only if the mount allocates. The 2026-11-30 event did not allocate, so a round at this pool state needs a successful mount (or the `0x1025` command, whose `MountMedia(2)` reaches the same `AllocNode`) before C4 executes.
3. **`0x1232` (F)** — not reached while the head is non-null. It becomes live only after the head is drained to exactly 0, and then it runs *in addition to* C4, with the return-value hazard above.

So the "either C4 or the `0x1232` slot" framing misses the slot that the measured event actually exercised: **`0x122E` is reached on the unmount half regardless of pool state**, and it is the only one of the three whose live execution is already demonstrated (as a firmware call; the slot held firmware code at the time).

---

## 6. Gates added by this report (all RUNTIME, none graded PASS)

| Gate | Where | What decides it |
|---|---|---|
| G8 | `0x404D69DC` / `0x404D6BB8` | `[0x413CA9F8+0xA05] != 0` — a UI/DPS block above the slice; without it both arms log and return without mounting |
| G9 | `0x404D69C8` / `0x404D6B84` | the `gsUI+0x101F` present latch: card-IN runs only when it says absent, card-OUT only when present (the edge detector; `0x404E8A00` writes it) |
| G10 | `0x404D6A18` | `gsUI.uwMode ∈ {0x8000,0x8001,0x8003,0x8004,0x8005,0x8008}`; 0x8002/6/7 do not mount |
| G11 | `0x40536664` | `[0x10009000+0x4C]` bit5 == 0 (register-level card present) |
| G12 | `0x40032BE8` / `0x4007C9BC` | `[fsrec+0x2A0] == 0` — a reused record skips `AllocNode` entirely |

---

## 7. Scoped negatives and blind spots

| ID | Statement | Scope / blind spot |
|---|---|---|
| N1 | The card-IN handler's **dispatcher** is not resolved | no raw slice word equals `0x404D665C`, no `LDR` pool word, no `MOVW/MOVT` pair and no `ADD/SUB pc` immediate builds it. The dispatch is computed (a table of offsets or a runtime registration). The **body** and its message comparisons are DIRECT; the caller edge is UNKNOWN. The live probe supplies the behavioural caller evidence. |
| N2 | The live pool numbers are the lead's, not re-derived here | the two heads are checked to be whole record-0 node indices; the counts 3/4 and 14/13 are taken from runbook §21. The walk (`off ∈ [0x1256,0xFFF0]`, cap 200) is window-truncated by construction. |
| N3 | The unmount cause "probe failed" is a reading, not a measurement | F1 and F4 both fit the accounting. Discriminator in §8. |
| N4 | `FreeResource`'s pre-free helper `0x4005CD9C` was read only at its head | it makes indirect driver calls (`blx` through `[base+0x14988]`); a node free inside it would not be attributed. The observed +1 suggests it frees none here. |
| N5 | "One node per mount" rests on the AllocNode BL census | 6 sites slice-wide, exactly one inside each FS mount function (checked). Blind spot: an allocation through a computed `blx` target would be missed; the mount path's only indirect hop is the FS descriptor `+0x5C`, whose two targets are pinned. |
| N6 | The VFS object is BSS | "record-1 `+0x894` is 0" and "the pools start as the builder left them" assume zero-filled BSS and one `posix_initialization` run; the slice ends at `0x40E38400` and says nothing about the runtime image. |
| N7 | `Ptp_Init` re-registration on card-IN is recorded, not analysed | whether the table gains duplicate entries, and whether that matters, is out of scope. |
| N8 | The 0x1025 chain's own words are cited from T-223 and re-pinned here | this report does not re-derive T-214's attach/op-table path. |

---

## 8. Single best next experiment

**Read one 16-byte block at `+0x121A` and walk both lists immediately before a pop+reseat, then again immediately after, with no other command in between** — the existing `tools/h12/sidc-write.py` baseline/post reads already do exactly this. Pre-declare the outcome with §4B: **head returns to `H0` ⇔ the mount allocated and C4 fired**; **head stays at the freed root ⇔ the mount did not allocate (F1/F4)**. A single extra observation separates F1 from F4: after the event, read `[fsrec]`-independent — repeat the reseat once. If the second event *also* fails to allocate, the FS record is being reused (F4) or the probe is failing deterministically (F1); if the second event allocates, the first was transient. This is read-only, needs no new firmware work, and settles whether the card trigger can carry a composition round at all. It also yields the exact `R` node the round would need to know for any later slot targeting. No device work is authorised by this report; the owner approval gates stand.

---

## 9. Claims

| ID | Claim | Grade |
|---|---|---|
| T233-1 | `0x404D665C` is one handler for both `0xF0000046` (card-IN) and `0xF0000047` (card-OUT); its identity is its own log strings and its message compare chain | **PASS**, DIRECT |
| T233-2 | Card-IN (`0x8000`/`0x8008`, and `0x8001/3/4/5` via `0x404D6AB0`) calls `MountStoreMemory(1)`; card-OUT calls `DisMountStoreMemory(1)` | **PASS**, DIRECT |
| T233-3 | The two arms are edge-symmetric on the `gsUI+0x101F` present latch written by `0x404E8A00`; both also require `[0x413CA9F8+0xA05] != 0` | **PASS**, DIRECT (words); RUNTIME (values) |
| T233-4 | From `MountMedia(2)` down, the card path is word-identical to T-223's chain: same mount machinery, same FAT→exFAT→RAM probe order, same `AllocResource`+`AllocNode(rec,0)` root allocation, same C4 | **PASS**, DIRECT (three links INDIRECT TARGET RESOLVED) |
| T233-5 | A mount allocates exactly one node (the FS root); a full unmount frees the nodes carrying that record's back-pointer (normally one) | **PASS**, DIRECT (census) |
| T233-6 | The 2026-11-30 measurement decomposes into one unmount `FreeNode` and **no** mount `AllocNode`; the event did not demonstrate a C4 execution | **PASS** (decomposition); cause **INCONCLUSIVE / RUNTIME** |
| T233-7 | The successful-event fingerprint is net-zero with the free head returning to `H0` and the freed root moving to the in-use tail | **PASS**, DIRECT (allocator words) |
| T233-8 | `0x40E4F134` is record-0's `+0x894` hook, called only when the free head is exactly 0; it is additive to C4, not an alternative; its return is used as a node pointer that firmware then memsets (0x9D B) | **PASS**, DIRECT |
| T233-9 | At the live pool state (head non-null) a successful mount's `AllocNode` fires C4 `0x40E4F12C` and not `+0x894`; retargeting `0x1232` cannot fire at that state | **PASS**, DIRECT |
| T233-12 | `+0x890` (`0x40E4F130`, offset 0x122E) is called by `FreeNode` for **every** freed node, before the push, with `(rec,node)` and a required `>= 0` return; the 2026-11-30 unmount therefore exercised it once | **PASS**, DIRECT |
| T233-10 | `Ptp_Init` (`0x405CA428`) is the card-IN arm's callee on 0x8000/0x8008 (the second caller of T-214), and the arm has none of T-232's destructive effects | **PASS**, DIRECT |
| T233-11 | The handler's own dispatcher (who posts `0xF0000046/47`) | **UNKNOWN** (computed dispatch; N1) |

---

## 10. Reproduction

```
python3 -I scripts/disassembly/t233_card_event_chain.py           # full report, 316 checks
python3 -I scripts/disassembly/t233_card_event_chain.py --check   # failures + result only
```

Self-check classes: slice hash/size re-pin; every word of the card-IN handler, its switch table (9 entries) and the `0x8000`/`0x8008` tail; the card-OUT arm, its switch table and both `DisMountStoreMemory` call sites; the `0x404E8A00` latch arithmetic; `MountStoreMemory` (card test, `MountMedia(2)`, status store, both DisMount re-entry sites); `MountMedia` (misc 9/3, slot re-arm, mount direct); every shared mount word from `0x400BD1F8` to C4; `DisMountStoreMemory` → `0x10002` → `0x400BD1FC` → `vfsUnmount` + remove/deactivate; the FS descriptor fields; `AllocResource`/`AllocNode` and the two FS mount bodies; the full `AllocNode`, `FreeNode` and `FreeResource` bodies including the three hook sites and the in-use walk; the VFS object installer and the builder; the C4 hook body (`memset 0x9D`, `+0x70 = 1`) and the `+0x894` hook's name string and return; the whole-slice `AllocNode` (6) and `FreeNode` (16) BL censuses; the "no raw word equals the handler VA" negative; the slot-offset / 16-byte-footprint / node-index arithmetic; and 3 Capstone BLX class checks.

**Pre-handoff check:** (1) every word and range was re-decoded by the script, and the errors found while drafting (the pool-vs-data words `0x400BC684`, `0x4005BE24/BE2C`, the 21-byte string length, and `120 × 0x2A0 = 0x13B00`) were fixed before handoff; (2) the CFG path msg → arm → gate → switch → `MountStoreMemory` → `MountMedia` → mount machinery is followed through the actual branch words, and each `beq`/`bne` target is recomputed; (3) the source→destination flow is explicit for the two accounting operators (pop: `head = [head]`; push: `node->next = head; head = node`), and the runtime pointer slots (`0x40F129A0`, `0x40E4E8A0`, the pools) are distinguished from their image initialisers; (4) the strongest alternative reading of the live delta (F4, a reused FS record, or a window-truncation artifact) is stated with a discriminator; (5) the PASS/INCONCLUSIVE labels match the demonstrated evidence, and no device work is proposed without owner approval.
