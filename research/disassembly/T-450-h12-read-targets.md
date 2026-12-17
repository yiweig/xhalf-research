# T-450 — the H12 resolver round's read-target spec: pinned targets, persistence, pre-declared readout table, refusal set

**Task:** XHF-696 (`T-450`). **Date:** 2026-12-16.
**Owner:** disassembly-analyst. **Mode:** static, offline, read-only. No camera, no USB,
no payload, no live work, no Linear writes. No firmware byte was modified or committed.

**Question (falsifiable):** make T-344 route (i) precise before it is designed as a
session plan: (1) pin the dump targets — active OSD layer at
`[0x40D7BCE0+0x14]`, the current view descriptor, and the draw callback — with exact
pointer chains, read lengths, stock expectations and review-moment meanings; (2) answer
whether the review-mode registration survives the owner-presses-lever-unplugged →
cable-in → tethered-read sequence; (3) deliver the pre-declared readout table (which
captured values mean the L2 arm's direct draw, which mean SNAP2/ViewSnapOneHold, which
INCONCLUSIVE, each with a falsifier); (4) state the fail-closed refusal set per target
chain.

**Inputs (hash-verified in-script):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (via `xhalf.load_slice("app")`, fail-closed) |
| Held L1 map | `research/captures/l1-map-complete.json`, SHA-256 `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae` |
| Validated read payload (record; workspace artifact) | `build/payloads/t367_read_code.bin`, 344 B, SHA-256 `f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849` — lr-clean per T-446 V1, read-class record per T-446 V3 |
| Driver layer | `scripts/disassembly/t367_read_driver.py` (T-380/T-446 V2–V4), `TableConstructionRefused` rules |
| Prior record | T-340/T-342/T-343/T-344; T-363/T-370/T-376/T-378/T-397; T-385/T-387/T-447; T-380 validation T-446; T-429/T-435 (and T-421/T-424/T-427 sitting record as cited there) |
| Tools | `xhalf.py` (hash-pinned slice, `branch_target`), capstone 5.0.7 (orientation), Python 3.14 |

**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t450_h12_read_targets.py --check`
→ **125 PASS, 0 FAIL** (exit 0); a slice/map hash mismatch prints `BLOCKED` and exits 2.
All ranges are `[start, end)`, end-exclusive; VAs are the repository's **PROVISIONAL**
image-local mapping `VA = 0x40000000 + APP offset`; BSS addresses (`>= 0x40E38400`) are
runtime addresses outside the image.

---

## 0. Verdict summary

| Item | Result | Grade |
|---|---|---|
| **Pinned targets** | T1 OSD layer `0x40D7BCF4` (word at `0x40D7BCE0+0x14`); T2 current-view slot `0x413B5B94` → node block at `P=*slot` (0x2C B); T3 draw callback `[P+0x20]`; plus the L2-arm value/state auxiliary chains T4 PB-info `0x40E0F514`/`0x40E0F51C` → block 0x60 B and T5 P24 object `0x40D65424` → block 0xA0 B. Exact fields, read lengths, expected stock values and meanings in §1, §5. | **CONFIRMED (bytes)** |
| **Persistence across the planned sequence** | **NOT established; first-gate risk.** The only live value of `[0x413B5B94]` on record is `0x00000000` in the tethered idle/USB state (T-367 R1, 2026-12-09). The slot is per-view/per-mode state (T-370) and the USB attach performs an UI group transition (T-435 §3: mode-leave → `EnterUIDpsGroup`, `gsUI+0x1008=0x8000`). No held code proves review registration survives the cable-in. RAM contents (OSD/PB/P24) are not rebooted/cleared by the attach, but the active view registration is not proven to persist and the record leans against it (§2). | **UNKNOWN / first-gate risk** |
| **Pre-declared readout table** | Complete table in §3, including every pointer/refusal/field outcome, with falsifiers and named follow-ups. **Plainly: the T-344 trio alone cannot always discriminate** — the layer byte is 0x14 statically and after any FSIM draw, and the L2 arm does not touch the view slot. The decisive state markers are the P24 fields `+0x9D` (L2 arm) vs `+0x9B/+0x9A` (SnapOneHold_Create), corroborated by PB parse state; node callback/layer are auxiliary. | **CONFIRMED (bytes) / L2-vs-SNAP2 readout rules** |
| **Refusal set** | The T-380/T-446 validated read-instrument refusals apply unchanged: static descriptors pass for all static targets; dependent chains refuse NULL/misaligned/section-absent/1-MB-crossing/total>352/>3-entries/payload status `0xE0`; the observed live NULL slot is a named first-gate refusal. Per-target table in §4. | **CONFIRMED (driver model re-exercised)** |

---

## 1. The pinned target set (chains, lengths, meanings, stock expectations)

### T1 — Active OSD layer (`[0x40D7BCE0+0x14]`)

| Item | Value |
|---|---|
| Object / field | OSD context at `0x40D7BCE0` (static image data); active-layer **byte at `0x40D7BCE0+0x14 = 0x40D7BCF4`** |
| Chain | **Absolute static address, no dereference** |
| Minimal read | **`0x40D7BCF4`, 4 B** (word contains the byte at bits 7:0; bytes +0x15..+0x17 are static 0). For context, `0x40D7BCE0` **0x18 B** (or T-363's 0x40 B block) covers the block; 4 B is the minimal layer read. |
| Static/stock value | word `0x00000014` → **layer byte `0x14`**; adjacent word `0x40D7BCF8 = 0x00000013`. The OSD block words at `0x40D7BCE0..0x40D7BCF3` match T-363 (0xFF, 0x00180003, 0xFFFF0018, 0x3F800000, 0x3F800000). |
| Setter | `FUN_401FF9D4` @`0x401FF9D4`: `ldr r3,[pc,#4]` (pool `0x401FF9E0 = 0x40D7BCE0`), **`strb r0,[r3,#0x14]` @`0x401FF9D8`**, `bx lr` @`0x401FF9DC`. Getter `FUN_401FF9E4`: `ldrb r0,[r3,#0x14]` @`0x401FF9E8` (pool `0x401FF9F0 = 0x40D7BCE0`). |
| Layer 0x14 meaning | sub-LCD layer (T-343). The FSIM drawer `0x402294D4` calls `FUN_401FF9D4(0x14)` at `0x40229508/0x4022950C` and leaves it 0x14; the FT1 drawer `0x402298E0` sets 0x14 then **0x13** (`0x40229914/18`, `0x40229958/5C`); `ViewOsdSubDrawFilmSimulatio 0x4043B580` sets 0x14 then **0x13** (`0x4043B5DC/E0`, `0x4043B620/24`). |
| Review-moment meaning | `0x14`: consistent with **any** FSIM sub-LCD draw (L2 direct PB draw or menu/live-config FSIM) **and with the untouched static default**. `0x13`: the last setter was an FT1/ViewOsdSubDrawFilmSimulatio pattern (not an L2 FSIM draw positive; could be a later drawing). Any other value: the last layer setter was some other OSD draw. **Non-discriminating alone** (§3). |

### T2 — Current view descriptor (`[0x413B5B94]` → node block)

| Item | Value |
|---|---|
| Level-1 slot | **`0x413B5B94`, 4 B** = current-view node pointer (BSS; outside image; initial/semantic default 0; T-367 live capture in tethered idle/USB state = **`0x00000000`**). The slot is `[0x413B5B8C + 8]`: pusher `FUN_40451438` loads `r3 = 0x413B5B8C` (pool `0x404514FC`) and executes **`str r0,[r3,#8]` @`0x40451440`**. |
| Slot writer class | T-370/T-373: 68 store sites — 52 **advance** `*slot = (*slot)->+0x14` (e.g. `0x402088D0/D4/D8`), 12 ARG/push, 2 default node `0x413CB274` (`0x405BCE48`, `0x405BD4C4`), 1 clear `FUN_40469B18` @`0x40469B70` (`str r4=0`, `PBMainMenuReturnToMain`), plus the semantic zero store at `0x4020F354` (`r5=0`). No boot writer found in the searched classes. |
| Level-2 chain | `P = le32(R1[0:4])`; **dependent block at `P`, length `0x2C` B** (offsets `+0x00..+0x2B`; 4-aligned base; the refusal rules in §4 apply before any camera traffic). |
| Dispatch chain (meaning of fields) | `FUN_404E3BAC` `0x404E3BF4`: `ldr r3,[pc,#0x78]` (pool `0x404E3C74 = 0x413B5B94`); `ldr r2,[r3]` @`0x404E3BF8`; **`ldr r3,[r2,#0x20]` @`0x404E3BFC` = draw callback**; `ldrh r0,[r2,#8]` @`0x404E3C00` = id/arg; `ldr r2,[r2,#0x28]` @`0x404E3C04` = callback argument; **`blx r3` @`0x404E3C08`**. |

**Field map of the 0x2C-byte node block:**

| Offset | Meaning | Evidence / known stock values |
|---:|---|---|
| `+0x00` | Node id/type word (u16/u32) | node `0x412C3708` id `0x200E`; node `0x412C3D8C` id `0x20AA` (T-376 §6.2.2) |
| `+0x04` | word (node type/state; layout PROVISIONAL) | node1 +4 = 3 (T-376) |
| `+0x08` | per-view id / curItem / callback argument word (`ldrh` to r0) | SetupMenu item `[S+8]` = curItem (T-431 §2.1); node1 +8 = `psViewEffect[+9]` |
| `+0x0C` | raw (not mapped in record) | capture raw; follow-up offline mapping |
| `+0x10` | raw (not mapped in record) | capture raw; follow-up offline mapping |
| `+0x14` | link/parent node pointer (advance/pop) | 52 advance sites read `[node+0x14]` (T-370) |
| `+0x18` | self pointer (node base) | node1 +0x18 = `0x412C3708` (T-376 §6.2.2 / T-378 §2.2) |
| `+0x1C` | creator/init callback code pointer | node1 +0x1C = `0x402121E4` (`str r2,[r4,#0x5D8]` @`0x4020E7CC`); SetupMenu descriptor +0x1C = Creator `0x4048680C` (`str r2,[r4,#0xF40]` @`0x4048AD2C`, pool `0x4048B098`) |
| **`+0x20`** | **draw callback code pointer** (`blx` target) | node1 `+0x20 = 0x4022AAFC` (`str r2,[r4,#0x5DC]` @`0x4020E7D8`, pool `0x4020F168`); node2 `0x412C3D8C+0x20 = 0x40208CB0` (`@0x40211FAC`, pool `0x40212160`); SetupMenu `+0x20 = 0x4047B580` (`@0x4048AD38`, pool `0x4048B09C`); five generic callbacks (`0x4059F110`, `0x405A5454`, `0x405A5878`, `0x405A7E98`, `0x4059F178`) from `FUN_405BE2DC` pools (`0x405BE3AC..C4`) |
| `+0x24` | event/key handler code pointer | node1 +0x24 = `0x4021C8F0` (`@0x4020E7E4`); node2 +0x24 = `0x4021A654` (`@0x40211FB8`); SetupMenu +0x24 = Handler `0x40498A3C` (`@0x4048AD44`, pool `0x4048B0A0`) |
| `+0x28` | callback argument pointer (`r2` passed to `[+0x20]`) | SetupMenu `[S+0x28]` param descriptor; dispatcher `ldr r2,[r2,#0x28]` @`0x404E3C04` (T-363/T-431) |

**Stock/review expectations:** slot static/BSS initial 0; live tethered value T-367 = 0;
known node addresses include `0x412C3708`, `0x412C3D8C`, `0x413B874C`, `0x413CB274`,
`0x413B5C28`, `0x413B7828`, `0x413CA9F8`, `0x413D1C28`, `0x413C1108` (T-397 §3.2).
At review moment (if a review view node is active) `P` is that node's live address and
the fixed offsets identify its family. **The L2 arm does not write `0x413B5B94`** (raw
scan of `[0x4041C8CC,0x4041D08C)` has no literal `0x413B5B94`/`0x413B5B8C`; no call to
`SnapOneHold_Create 0x404A04F8` or `FUN_404E3BAC 0x404E3BAC`; re-derived in script), so
the L2 direct path leaves the view slot at its pre-existing value (or NULL after a
state change); the slot cannot by itself prove L2. SNAP2 arm is a notification/OSD
handler with no direct film drawer and no `SnapOneHold_Create` call (T-397); whether a
review view node is pushed for the SNAP2 path is not named by any held installer.

### T3 — Draw callback (`[P+0x20]`)

- Chain: `0x413B5B94` (4 B) → `P` → **word at `P+0x20`** (included in the 0x2C B T2
  block at block offset 0x20).
- Meaning: code VA `r3` loaded at `0x404E3BFC` and `blx r3` at `0x404E3C08`; called with
  `r0 = ldrh [P+8]`, `r2 = [P+0x28]`. It is the current view's **draw callback**, not
  the L2 arm's direct call. Known stock values and classification rows are in §3.
- No held node constructor installs `0x405621D4` (`PB_DrawFilmSimuFilter`) or
  `0x402294D4` (FSIM drawer) at `[node+0x20]` in the T-397 installer census; the two
  film-drawer nodes are only `0x4022AAFC` (node1) and `0x40208CB0` (node2).

### T4 — PB-info functional slot + block (L2-arm value source; auxiliary)

| Item | Value |
|---|---|
| Level-1 block | **`0x40E0F514`, 0x10 B** (minimal 4 B at `0x40E0F51C`): `[0x40E0F514]=0x40E65F1C`, `[0x40E0F518]=1`, **`[0x40E0F51C]=0x413DA2D4`** (functional PB-info pointer, T-343/T-379 §1), `[0x40E0F520]=0x40E65F1C` (dump's separate slot; do not confuse — T-342 §4 split is superseded by T-379 §1). |
| Level-2 chain | `P_pb = le32(R1 slot bytes)`; **dependent block at `P_pb`, length `0x60` B** (covers offsets `+0x00..+0x5F`, including `+0x5E`; 4-aligned; refusal rules §4). |
| Field map | `+0x06` `uint16` family word (tag 0x1003; converter early arms / 0x8000 family); `+0x48` byte advanced flag; `+0x4C` word advanced code; `+0x5C` byte tag-existence flag (zeroed default per T-343; "dead gate" per T-379); **`+0x5E` `uint16` `usFilmSimulationMode` (tag 0x1401 bitfield)** — mapped by `FUN_40561F64`: 0x120→2, 0x200→1, 0x310→0xC, 0x500/501/502/503→8/A/9/B, 0x600→3, 0x700→7, 0x800→5, 0xA00→6, 0xB00→4; unmatched → 0 (T-343 §2.4). |
| Reader | Converter `FUN_40561F64`: gate `ldrb r3,[r0,#0x1A0]; cmp #0x29; bxne lr` @`0x40561F64..6C`; `ldr r3,=0x40E0F514` @`0x40561F70` (pool `0x405621C8`), `ldr r2,[r3,#8]` @`0x40561F74` = `*(0x40E0F51C)`; reads `[pb+0x48]` @`0x40561F78`, `[pb+6]` @`0x40561F8C`, `[pb+0x5E]` @`0x40561FF0`. PB draw reads `[r6+0x1A0]` @`0x4056221C`, tails FSIM drawer `0x402294D4` @`0x4056226C`. |
| Still parser path | L2 arm calls `FUN_404470BC` @`0x4041C984`; still branch calls `PB_DirectRead_Fuji_MakerNote` @`0x404471E8` → `FUN_4055D75C` writes tag `0x1401` into `*(0x40E0F51C)+0x5E` (T-343 §2.2; T-379 §1.2). `FUN_404470BC` returns 1 on its success path (`mov r0,#1` @`0x40447338`; `pop {r4,r5,pc}` @`0x40447340`). |
| Stock/review meaning | Slot pointers are image initialisers; PB struct (`0x413DA2D4`) is BSS, initial contents not in image. L2 arm populates the PB fields via `FUN_404470BC` before its draw; normal playback also populates them, so PB state is **consistent with L2, not exclusive**. |

### T5 — P24 state object (`[0x40D65424]` → object; L2 result vs SnapOneHold fields; auxiliary)

| Item | Value |
|---|---|
| Level-1 slot | **`0x40D65424`, 4 B**; static pointer in image = **`0x40E65D88`** (`P24` object, BSS > image end). |
| Level-2 chain | `P24 = le32(R1 slot bytes)`; **dependent block at `P24`, length `0xA0` B** (covers `+0x00..+0x9F`, including `+0x9D`). |
| L2-arm marker | **`+0x9D` byte**: L2 arm `strb r0,[r5,#0x9D]` @`0x4041C98C` (r5 = `*(0x40D65424)`, loaded @`0x4041C980`), storing the return of `FUN_404470BC`; the arm tests `[+0x9D]` (`cmp r3,#0` @`0x4041C9A4`, `beq 0x4041F86C` @`0x4041C9A8`): **nonzero (1 on success) is required to reach the direct PB draw; 0 exits the arm**. Clear writer `FUN_40447BC4` @`0x40447BD8` (`strb r4=0,[r3,#0x9D]`); among functions containing a literal load of `0x40D65424` the only two `+0x9D` stores are these two (scoped census). |
| SnapOneHold markers | **`+0x9B=1`** (`strb r4,[r3,#0x9B]` @`0x404A0594`) and **`+0x9A=0`** (`@0x404A0590`) are written by `SnapOneHold_Create` `0x404A04F8`; it also writes `+0x62=1` (`@0x404A0570`), `+0x59=1` (`@0x404A0574`), `+0x63=0` (`@0x404A0578`), `+0x65=0` (`@0x404A057C`), `+0x5D=0` (`@0x404A0580`), `+0x61=0` (`@0x404A0584`). The `+0x9A`/`+0x9B` pair is unique to `SnapOneHold_Create` in the same P24-slot-literal writer census (scoped). |
| Stock/review meaning | Object is BSS; initial bytes not in image (0 unless set). `+0x9D=1` supports the L2 arm having run; `+0x9B=1/+0x9A=0` supports `SnapOneHold_Create`/ViewSnapOneHold having run. A pre-lever baseline capture is needed to rule out stale values; without it these are **PROVISIONAL** support (see §3). |

**Minimal capture set (see §5 for round layout):** T1 + T2 (slot + 0x2C B node block
incl. T3) are T-344's named trio; T4 and T5 are the **discriminator extension** that
the held bytes show is necessary, because the L2 draw is direct and not a node
callback. The minimal *decisive* read is slot `0x413B5B94` + P24 `+0x9D/+0x9B/+0x9A`
plus PB block; layer and node callback are corroborative.

---

## 2. The persistence question: does review-mode registration survive the planned sequence?

**Sequence:** owner presses lever UNPLUGGED (battery) → camera enters review state →
cable goes in → tethered read dumps.

**Answer from the record: NOT established — the record leans against the view
registration surviving; this is the round's first-gate risk.**

1. **The one live value of `[0x413B5B94]` in a tethered state is NULL.** T-367 snapshot
   R1 (2026-12-09, log `research/captures/t367-snapshot-2026-12-09.log`, runbook S79)
   captured `0x00000000` in the camera's idle/USB state; the driver's R2 refused
   host-side (`KeyError '0x0'`, no R2 traffic). T-370 §1.3/§4 interprets this as
   "no shooting/playback/review view node is pushed in USB mode"; "the draw slots are
   per-view state; a review-time read would need `[0x413B5B94]` plus
   `[[0x413B5B94]+0x20]` captured *while the review screen is active*."
2. **The USB attach is an active UI group transition, not a passive read.** T-435 §3
   (the refusal-attach path, live-proven by T-427 as cited there): P-poller attach posts
   key `0x70`/`0x44`; the router dispatches by `gsUI+0x1008`; the USB-in arm runs the
   mode-leave `0x404D5B9C` (clears `gsUI+0x1008` at `0x404D5D5C`; calls
   `LeaveUISetupGroup 0x4049A8E4` on the SetupMenu path) then `0x405C9C18` saves the
   mode and sets `gsUI+0x1008 = 0x8000` and tail-calls `EnterUIDpsGroup 0x405C8F64`.
   Detach lands in UIView mode `0x2000` or Playback `0x1006` (T-435 §0/§5). The
   refusal-screen SetupMenu state is left at attach; the record has no live attach
   from a review state. The slot's writer census is UI/per-view (pushes/advances/
   clears; T-370), and no direct writer to `0x413B5B94` appears in the mapped DPS/USB
   group functions, but a group-leave/pop or a redraw is exactly the class that changes
   per-view state; this is not proven to leave a review node in `[0x413B5B94]`.
3. **What may persist:** the attach path does not reboot the camera and (T-435/T-429)
   does not evict Linux caches or remount `/etc`; the OSD context layer byte
   (`0x40D7BCF4`), the PB slot pointers (`0x40E0F514` image initialisers), and the P24
   object RAM contents (BSS) are not wiped by a reboot. **But**:
   - the OSD layer byte can be overwritten by any subsequent OSD draw (the USB screen
     may draw another layer; even the review draw itself can change it after the FSIM
     draw);
   - the view slot is per-view state and must be read while review is active (T-370);
     the tethered USB state's live value is 0 (T-367);
   - the review state itself (Holding the lever vs a persistent state) and whether the
     owner can keep it active while plugging the cable is a device/owner-observation
     question, not answered by held bytes.
4. **T-421/T-424/T-427/T-429 scope:** T-421 (deltas), T-424 (sweep build), T-427
   (driver fix) validate the instrument/driver package and the refusal-attach *sitting*
   record; T-429's mappings are the Linux page-cache/fragment-cache state (R40/R60)
   and its eviction/re-read rules — they do **not** map the ThreadX UI view
   registration. T-435 §0/§5 is the UI-path map and it shows attach changes the UI
   group/mode.

**Named first-gate:** the plan must treat the static read of `[0x413B5B94]` as **gate
0**, before building any dependent node round, and must pre-declare the NULL outcome
as **INCONCLUSIVE/STOP** (not a retry, not a wild-deref). If `[0x413B5B94] == 0` (the
observed USB value) the node/draw-callback half is unavailable and the round's shape
changes; the plan must say how it handles that (report, no dependent R2; the remaining
P24/PB markers may still be readable because they are static slots → BSS objects, but
their interpretation is stale-sensitive without the active view context). No trigger
or workaround is designed here.

---

## 3. Pre-declared readout table

Apply only after a clean capture (driver acceptance: status=1, counter advanced,
count==declared total, hook restored+verified). All raw values are recorded and
printed; interpretation is offline. **Any capture value not covered by a row falls
to the default row D-0 with a named follow-up — no value is left undecodable.**

### 3.0 Gate / pointer rows

| Row | Captured value | Reading | Falsifier / named follow-up |
|---|---|---|---|
| G-0 | Any refusal (host `TableConstructionRefused` or payload status `0xE0` / count mismatch) | **INCONCLUSIVE (fail-closed)**; nothing sent for the refused dependent round; restore+verify, close | Driver log says which refusal; follow-up: report refusal, no patch-and-rerun under the same go (new go if retrying) |
| G-1 | `[0x413B5B94] == 0x00000000` | **INCONCLUSIVE — view registration absent at read moment** (the T-367 live USB value; first-gate failure) | Dependent node read refused (NULL); follow-up: report the NULL static capture and the sequence/attach timing; do not claim L2/SNAP2; plan must carry this outcome |
| G-2 | `[0x413B5B94]` nonzero but not 4-aligned, or section absent from held L1 map, or dependent block would cross a 1-MB section / exceed 32-bit | Driver refuses R2 fail-closed; **INCONCLUSIVE** | Named follow-up: report raw pointer and refusal; no wild deref; state alias/corruption question offline |
| G-3 | `0x40D7BCF4` layer word captured; `0x40E0F514`/`0x40E0F51C` slot values captured; P24 slot `0x40D65424` captured | raw values enter rows below | If `[0x40E0F51C]` or `[0x40D65424]` is not the expected static pointer (0x413DA2D4 / 0x40E65D88), still read if valid mapped/4-aligned; classify as runtime-repointed row D-0 with follow-up |

### 3.1 The call-site readout (P24 + PB + node/layer)

| Row | Captured values | Reading | Falsifier / named follow-up |
|---|---|---|---|
| **L-1** | **`[P24+0x9D] == 1`** (nonzero), **PB block valid** (PB pointer expected 0x413DA2D4; `[+0x5E]`/`[+0x6]`/`[+0x48]` consistent with a still-photo MakerNote parse), and **`[P24+0x9B] == 0`** | **L2 arm's direct draw context (candidate A) — supporting-to-strong** depending on baseline | Falsifiers: (i) `+0x9D=1` may be stale from an earlier playback/open (needs pre-lever baseline to make CONFIRMED; without baseline PROVISIONAL); (ii) PB parse also occurs on normal playback (not exclusive); (iii) if `+0x9B=1` too → L-0 conflict below. Follow-up: compare to baseline if available; otherwise report as PROVISIONAL L2-compatible |
| **L-2** | `[P24+0x9D] == 1`, PB block refused or PB fields show no parse, node callback generic/absent | **L2-compatible (PROVISIONAL)**; the L2 arm's open-result store fired but the value-source evidence is incomplete | Falsifier: stale `+0x9D`; follow-up baseline / inspect PB fields raw; do not upgrade to CONFIRMED |
| **S-1** | **`[P24+0x9B] == 1` and `[P24+0x9A] == 0`** and `[P24+0x9D] == 0` (and optionally node callback is a generic/non-film view callback) | **SnapOneHold_Create ran → SNAP2/ViewSnapOneHold path supported**; not the L2 direct draw | Falsifiers: (i) `+0x9B/+0x9A` stores are unique to `SnapOneHold_Create` only in the P24-slot-literal writer classes searched; another uncensused writer could set them; (ii) SnapOneHold_Create may be called on other review flows; (iii) it supports the SnapOneHold *state*, not a direct capture of the `0xF0000001` message word. Follow-up: report as SNAP2/ViewSnapOneHold-supported (PROVISIONAL on message identity) |
| **S-2** | `[P24+0x9B] == 1`, `[P24+0x9A]` ≠ 0 | **INCONCLUSIVE — unexpected `+0x9A` value** (the sole searched writer stores 0) | Follow-up: record raw block; offline writer search for `+0x9A`/other base; if corruption/alias suspected, treat capture as anomaly |
| **X-1** | **`[P24+0x9D] == 1` AND `[P24+0x9B] == 1`** | **INCONCLUSIVE — both path markers present** (both paths ran, or stale/overlap; the table cannot order them) | Follow-up: record raw; check baseline and `+0x9A`; report conflict to lead; no identity claim; consider re-scoped round |
| **N-0** | `[P24+0x9D] == 0` AND `[P24+0x9B] == 0` (and no other marker) | **INCONCLUSIVE — neither path marker present** (state stale/unset, post-attach disturbance, or neither arm ran) | Falsifier: a successful L2 arm sets `+0x9D=1` or exits early without draw; a SnapOneHold constructor sets `+0x9B=1`. Follow-up: report raw; check baseline; plan must re-scope state/trigger |
| **D-0** | Any other combination / unrecognised values | **INCONCLUSIVE by default** | **Named follow-up:** dump raw block(s), map any code pointer offline against the hash-pinned slice/index (and one-hop closure for PB_Draw/FSIM/SNAP2); map unexpected offsets against the writer census; report to lead with a proposed re-scope; never retry under the same go without validator re-confirmation |

### 3.2 Node draw-callback (`[P+0x20]`) rows

| Row | Captured `[P+0x20]` | Reading | Falsifier / named follow-up |
|---|---|---|---|
| C-1 | **`0x4022AAFC`** (FilmFilterSubLcdDrawer) or **`0x40208CB0`** (ViewMenuFilmSimuFilterDrawer) | **Known menu/live-config film-drawer node (candidate B/C)**; reads live `psViewEffect`; **not the L2 arm's direct call and not a SNAP2-specific drawer** | Falsifier: these two are the only held film-drawer node installs (T-397 installer census); they are menu constructors (T-376 §6.2). Under the owner's Classic-Negative observation + psViewEffect stability (conditional, T-378 §5) live-config is excluded for the review symptom; follow-up: report node identity and active screen/mode; check sequence |
| C-2 | **`0x405621D4`** (PB_DrawFilmSimuFilter) | **PB-draw function in callback position — L2 draw-function family, but NOT the L2 arm's direct `BL`** (no held node installer installs this value in the T-397 census) | Named follow-up: verify installer/runtime store; if a runtime-installed node exists, it is a **new** registration fact; report; cannot upgrade to the L2 arm's direct call from this row alone |
| C-3 | One of the five generic view callbacks `{0x4059F110, 0x405A5454, 0x405A5878, 0x405A7E98, 0x4059F178}` | **Generic view OSD callback** (installed by `FUN_405BE2DC`); one-hop closure reaches no PB_Draw/FSIM drawer (T-376 §3.C) | Falsifier: deeper/indirect closure untraced; follow-up: offline deeper closure; classify as INCONCLUSIVE for call-site |
| C-4 | **`0x4047B580`** (SetupMenuVersionUpDrawer) or any known SetupMenu drawer | **SetupMenu screen active, not review** (state did not remain review) | Follow-up: report; check capture sequence; INCONCLUSIVE for call-site |
| C-5 | Any other code VA inside the APP slice `[0x40000000,0x40E38400)` | **Unrecognised view callback** | **Named follow-up:** resolve the function in the hash-pinned slice/index and its direct closure for `0x405621D4`/`0x40561F64`/`0x402294D4`/`0x4022A5A4` and the SNAP2 arm callees; if it resolves to a film drawer → candidate; if SNAP2-specific → SNAP2-associated; else INCONCLUSIVE; report with closure evidence |
| C-6 | `0` / outside APP / misaligned / non-code | **Not a live draw callback**; INCONCLUSIVE/anomaly | Follow-up: report raw node block; verify node `+0x18` self and pointer; no identity claim |

### 3.3 Active OSD layer (`L = byte [0x40D7BCF4]`) rows

| Row | Captured `L` | Reading | Falsifier / named follow-up |
|---|---|---|---|
| O-1 | **`0x14`** | **Non-discriminating**: static default 0x14, set by FSIM drawer (both L2 PB path and live-config FSIM), and left by any prior sub-LCD draw | Cannot be used alone; supporting only when L-1/S-1 rows already classify; falsifier: no per-caller record of the last setter; follow-up: none needed beyond raw record |
| O-2 | **`0x13`** | Last layer setter was an FT1/ViewOsdSubDrawFilmSimulatio pattern (they set 0x14 then 0x13) — **not an L2 FSIM draw positive** | If L-1 says L2 markers=1 and no later draw expected, this is a conflict → INCONCLUSIVE; follow-up: offline check of layer setters/callers; report |
| O-3 | Any other byte | Some other layer last set; **non-discriminating** | Named follow-up: offline resolve the value among `FUN_401FF9D4` callers (`mov r0,#k; bl 0x401FF9D4`) and report; if L-1 markers=1, note a subsequent draw may have changed it |

### 3.4 PB-info block (`P_pb = [0x40E0F51C]`) rows

| Row | Captured block | Reading | Falsifier / named follow-up |
|---|---|---|---|
| P-1 | Valid pointer `P_pb` (expected static `0x413DA2D4`), block read `0x60` B; `+0x5E`/`+0x6`/`+0x48`/`+0x4C` show a photo-derived MakerNote parse consistent with the owner's photo/config (declared expected value if a reference photo is used) | **Still parser ran; consistent with L2 arm's `FUN_404470BC` call (and with normal playback)** — supporting, not exclusive | Falsifier: normal playback can populate the same PB struct; the photo's expected tag 0x1401 must be known; if unknown → PROVISIONAL. Follow-up: compare against photo/reference expectation; no L2 claim alone |
| P-2 | `+0x5E == 0` / family unmatched / fields zero | Parser not evidenced or photo lacks tag; **cannot exclude L2** (a photo without tag 0x1401 or early arm yields default/unmatched) | Falsifier check: the owner's photo's expected tag; follow-up: report raw fields; use L-1/S-1 rows instead |
| P-3 | Pointer NULL/misaligned/section absent or block refusal | Driver refuses PB dependent round fail-closed; **INCONCLUSIVE** | Follow-up: report refusal; check whether slot was repointed; no dependent read sent |
| P-4 | Any other value/pointer | **INCONCLUSIVE by default** — row D-0 follow-up | Same as D-0 |

### 3.5 What cannot discriminate (stated plainly)

- The **OSD layer byte alone cannot discriminate**: its static value is already 0x14
  (sub-LCD) and both candidate FSIM paths set it to 0x14; later OSD draws can change
  it. It is corroboration only.
- The **view slot / draw callback alone cannot always discriminate**: the L2 arm is a
  direct `BL` and writes no view slot/callback; the slot may be NULL after USB attach
  (T-367 live) or hold a pre-existing/generic node; unknown callbacks need the named
  offline closure follow-up (C-5/D-0).
- The **PB-info block alone cannot discriminate**: normal playback uses the same
  photo-derived slot; it is supporting evidence for the L2 value source.
- **Decisive support in this held-byte read set** comes from the P24 object markers
  (`+0x9D` L2-arm open/draw-result store vs `+0x9B=1/+0x9A=0` SnapOneHold_Create
  stores), **subject to the baseline/staleness falsifier**. If the plan cannot add a
  pre-lever baseline read, the L-1 / S-1 rows report **PROVISIONAL**, not CONFIRMED.

---

## 4. Fail-closed refusal set per target chain

The retired instrument's validated layer is reusable (T-446: payload
`f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849`, 344 B, lr-clean
V1 PASS; read-class live record V3 PASS; driver delta V2/V4 PASS with the documented
arm-failure restore gap at driver lines 389/401 — a plan reusing the driver must
carry or fix that gap). Its refusal rules are:

- **Host table construction (`TableConstructionRefused`, before any camera traffic):**
  VA not a 32-bit non-negative int; **NULL (`0x0`) has no L1 section**; L1 section
  `(va>>20)&0xFFF` absent from the held map; entry length not a positive int; expected
  descriptor mismatch; **more than 3 entries per round**; total > **352 B**; image
  > **432 B**; table VA overlapping code.
- **Dependent round (after R1 capture, before any R2 camera traffic):** missing/short
  R1 capture (<4 B); pointer not a 32-bit int; **NULL pointer**; **not 4-aligned**;
  pointer's own L1 section absent; block end past 2^32; **block crosses a 1-MB L1
  section boundary**; target section absent from the held map.
- **Payload-side (status `0xE0` on mismatch; partial copies discarded):** table magic
  `TGR1`/count/total check; per-entry full-word L1 descriptor check
  `L1[(base>>20)&0xFFF] == expected` (base bits included, so cross-section base mutants
  break); per-entry length ≤ 352; output count/status acceptance requires status 1 +
  counter advanced + count == declared total.

**Per target chain:**

| Target chain | Static/base descriptor | Length | Dependent pointer rules | Notes |
|---|---|---:|---|---|
| **T1** `0x40D7BCE0`/layer `0x40D7BCF4` | section 0x40D → `0x40D15406` (verified) | 4 B (or 0x18/0x40 B) | none (absolute) | passes all static rules |
| **T2a** `[0x413B5B94]` slot | section 0x413 → `0x41315406` (verified) | 4 B | none (absolute) | passes |
| **T2b/T3** node block at `P = *slot` | `desc_for(P)` (e.g. `0x412C3D8C` section 0x412 → `0x41215406`) | 0x2C B | **P==0 → REFUSED** (T-367 live value hits this); misaligned → REFUSED; section absent → REFUSED; block crossing 1 MB → REFUSED; end >2^32 → REFUSED | **gate 0**: if slot=0, do not build/send R2; report INCONCLUSIVE |
| **T3** `[P+0x20]` callback | offset within T2 block | inherited | inherited | if block valid, word captured; classify by §3.2 |
| **T4a** `0x40E0F514`/`0x40E0F51C` slot | section 0x40E → `0x40E15406` (verified) | 0x10 B (or 4 B) | none (absolute) | passes |
| **T4b** PB block at `P_pb = [0x40E0F51C]` | `P_pb` expected static `0x413DA2D4`, section 0x413 → `0x41315406` (verified) | 0x60 B | NULL/misaligned/section-absent/crossing → REFUSED per driver rules | passes at static initialiser; runtime-repointed pointer still must pass L1 checks |
| **T5a** `0x40D65424` slot | section 0x40D → `0x40D15406` (verified) | 4 B | none (absolute) | passes |
| **T5b** P24 block at `P24 = [0x40D65424]` | `P24` expected static `0x40E65D88`, section 0x40E → `0x40E15406` (verified) | 0xA0 B | NULL/misaligned/section-absent/crossing → REFUSED per driver rules | passes at static initialiser; block offset math: `0x40E65D88 + 0xA0 = 0x40E65E28`, same 1-MB section 0x40E |

All static entries are 4-aligned, mapped in the held L1 map, and small; script
`t450_h12_read_targets.py` re-exercises `desc_for`, the three dependent-cycle rules and
the table/entry limits (NULL, unmapped, misaligned, crossing, >3 entries, >352 B) with
the real `t367_read_driver` helpers. The live NULL slot is the named first-gate
refusal; no capture can crash the driver into a wild deref (T-380's NULL-hardening fix).

---

## 5. Minimal capture set and round layout (for the plan)

The entries can be packed up to 3 per round (≤352 B total per round); the driver
supports a static round then dependent rounds built from the prior capture before any
traffic for the dependent round.

| Round | Entries | Bytes | Purpose |
|---|---|---:|---|
| **R1 (static)** | `0x413B5B94` 4 B; `0x40D7BCE0` **0x18 B** (or minimal `0x40D7BCF4` 4 B) covering T1; `0x40D65424` 4 B (P24 slot) | 32 B (or 12 B minimal) | gate 0 view slot; layer word; P24 slot |
| **R2 (static)** | `0x40E0F514` **0x10 B** (PB slots incl. `[0x40E0F51C]`) | 16 B | PB slot/base |
| **R3 (dependent on R1 slot)** | at `P = le32(R1[0:4])`, **0x2C B** (node block incl. `+0x20` callback) — **only if slot valid/nonzero** | 44 B | T2/T3: view descriptor + draw callback |
| **R4 (dependent on R2 PB slot)** | at `P_pb = le32(R2[8:12])`, **0x60 B** | 96 B | T4: PB value source |
| **R5 (dependent on R1 P24 slot)** | at `P24 = le32(R1 bytes)`, **0xA0 B** | 160 B | T5: L2 `+0x9D` vs SnapOneHold `+0x9B/+0x9A` markers |

Each dependent round is built only after its source capture exists and before any
camera traffic for that round; refusal → nothing sent for that round, restore+verify,
session closed, INCONCLUSIVE. **Recommended minimal decisive set:** R1 (view slot,
layer, P24 slot) + R2 (PB slot) + R4 + R5; R3 is the T-344 view/callback half and is
skipped on the NULL-slot gate.

**Baseline note:** `+0x9D`, `+0x9B`, `+0x9A`, PB fields and the layer byte are RAM
values; without a pre-lever baseline read the table can only say *supporting*
(stale prior values cannot be excluded). If the plan can afford a baseline tethered
read before the owner unplugs/presses the lever, the same target set read twice makes
L-1/S-1 attribution stronger; if not, pre-declare them PROVISIONAL.

---

## 6. Self-check (pre-handoff)

1. **Bytes/operands/ranges:** every cited instruction word, literal-pool word and
   static pointer initialiser is asserted by `t450_h12_read_targets.py --check`
   (**125 PASS, 0 FAIL**); `APP` slice and L1 map are hash-gated; ranges end-exclusive;
   VAs are the PROVISIONAL mapping; BSS addresses explicitly marked outside the image.
2. **Branch targets / CFG:** all cited BL/BL conditional targets were recomputed with
   `xhalf.branch_target` (L2 arm entry `0x4041ABFC→0x4041C8CC`, `0x4041CD7C→0x405621D4`,
   `0x4041C984→0x404470BC`, SNAP2 dispatch `0x4041F984→0x40420460`, caller
   `0x404204CC→0x4044520C`, drawer tails, etc.); the L2 arm's no-slot-write and
   no-SnapOneHold/no-dispatcher-call negatives are re-scanned over its exact range.
3. **Value/length flow:** slot→node→callback chain and offsets (`0x2C` covers `+0x28`;
   `0x60` covers `+0x5E`; `0xA0` covers `+0x9D`); static slot pointers 0x413DA2D4 /
   0x40E65D88; writer instructions for `+0x9D` vs `+0x9B/+0x9A` drive the readout table;
   refusal arithmetic re-exercised.
4. **Alternative interpretation / honesty:** layer/callback/PB can be ambiguous and
   are disclosed as such; the L2 arm's direct draw is not a node callback; the SNAP2
   marker supports the SnapOneHold state but does not by itself capture the
   `0xF0000001` message word; persistence across attach is NOT established and is named
   as the first-gate risk; PROVISIONAL vs CONFIRMED distinctions are explicit.
5. **Label fit:** target bytes CONFIRMED (script 125/125); persistence UNKNOWN /
   first-gate risk; readout rules and refusal set are the design facts; no live work,
   no payload, no Linear writes. No contradiction with a validated finding: this report
   uses T-379 §1's functional PB slot (T-342 §4 split superseded), T-370's per-view
   slot map, T-397's SnapOneHold/SNAP2 facts, and T-435/T-367 live/attach facts.

---

## 7. Handoff

- **Pinned target set:** T1 `0x40D7BCE0+0x14` (`0x40D7BCF4`) layer byte; T2
  `0x413B5B94` → node `P` block 0x2C B; T3 `[P+0x20]` callback; auxiliary T4
  `0x40E0F514`/`0x40E0F51C` → PB block 0x60 B; T5 `0x40D65424` → P24 block 0xA0 B.
- **Persistence answer:** NOT established, first-gate risk; record leans against the
  view slot surviving the USB attach (T-367 live NULL in tethered state; T-370
  per-view slot; T-435 UI group transition); gate 0 = static slot read, NULL →
  INCONCLUSIVE/stop dependent node read; RAM markers may persist but become
  stale-sensitive without active view context.
- **Readout:** table §3; decisive markers `[P24+0x9D]` (L2) vs
  `[P24+0x9B]/[P24+0x9A]` (SnapOneHold); layer/callback/PB non-discriminating alone;
  default row with named offline follow-up; no undecodable value.
- **Refusal set:** §4 (T-380/T-446 validated read layer reusable; all static targets
  pass; dependent NULL/misaligned/absent/crossing/length/entry-count refuse fail-closed;
  observed NULL slot is the named first-gate refusal).
- **Deliverables:** `research/disassembly/T-450-h12-read-targets.md`;
  `scripts/disassembly/t450_h12_read_targets.py` (`--check`, 125 PASS, 0 FAIL).
- **Commit:** returned to the lead after commit (this report + script only; no bytes).
- **Single best next experiment:** take this target/readout/refusal spec into the
  **plan-critic-reviewed H12 resolver session-plan design** — instantiate R1/R2/R3/R4/R5
  on the unchanged validated payload/driver with gate 0 and the §3 readout table
  (baseline read if the plan allows it), before any owner go; no live work from here.
