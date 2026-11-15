# T-113 — Normal-still RAW data flow, `+0x148` invoker resolution and classified RAW inventory

**Task:** T-113 (2026-11-15). **Scope:** read-only static analysis of the already-approved 2.00 main
application slice. No execution, emulation, device interaction, extraction, or modification. No
Notion/ledger edits.

**Question.** Starting from Finding #47 (T-103 + corrected T-105): does *normal still photography*
have a direct static path that fills a full-resolution usable Bayer frame, or is only RAW-capable
memory allocated? Resolve the object `+0x148` RAW-callback invoker and its descriptor provenance if
possible, then classify the existing RAW functionality.

**Executable status.** The APP slice is the already-validated ARM/A32 ThreadX application
(T-015/T-018/T-024 lineage). Architecture and the `VA = 0x40000000 + f` link base are inherited, not
re-proven here. No whole-image analysis was started.

## 1. Inputs and tooling actually used

| File | Size | SHA-256 (re-verified this session) |
|---|---|---|
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` **VERIFIED** |
| `research/tooling/firmware-2.00-app-index.json` | 13,410,674 B | `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` **VERIFIED** |

Mapping used throughout: `VA = 0x40000000 + f`; original source offset `orig = 0x8FE3D20 + f`; image
end `0x40E38400`. All ranges are 4-byte instruction words at the stated VA (`[VA, VA+4)`); function
bodies are end-exclusive.

**Tools:** Python 3.14.6; `scripts/analysis/xhalf.py` (hash-gated slice/address translation/`FunctionIndex`,
T-107); `scripts/analysis/locate.py` (T-109) for routine discovery; Capstone 5.0.7 as the independent
A32 decoder; the committed Ghidra 12.1.4 index for boundaries and string/edge attribution only.
**REA/Ghidra was not run this session** — the index already supplied the needed boundaries, and every
quoted instruction was re-decoded from raw bytes with Capstone and the shared decoder. This is recorded
as a tooling choice, not a limitation that changes any verdict.

Task scripts (unique):

| Script | Purpose | SHA-256 at handoff |
|---|---|---|
| `scripts/disassembly/t113_scan.py` | bounded slot/offset census, indirect-branch windows, targeted disassembly | `4629cb61822681d2d5abb1ce5757d91be4134c8f2d3e1d51b0ab1b1d9334a98e` |
| `scripts/disassembly/t113_verify.py` | 117 raw-byte / independent-decoder / branch-target / edge checks | `478ddb982fa48cf7f5fefecb323ec8eafd2e3135a53b06796e4efb560693316d` |

```
python3 scripts/disassembly/t113_verify.py     # 117 passed, 0 failed, exit 0
python3 scripts/disassembly/t113_scan.py dis 0x40193ff8:0x40194f44
python3 scripts/disassembly/t113_scan.py slot --off 0x148 --off 0x14c
```

---

## 2. Verdict in one paragraph

**The `+0x148` RAW callback is not orphaned: an invoker exists.** The CDSP raw-data event handler
`0x40193FF8` calls a slot dispatcher `0x4016F04C`, which builds a 0x3c-byte typed Bayer descriptor and
executes `blx r5` at `0x4016F174` on a pointer loaded from `+0x148`. The descriptor's buffer, width and
height are the CDSP-reported words at `[cdsp_state+0xf0]/[+0xf8]/[+0xfc]`; the bit mode is the sensor
object's `[+0x1f0]/[+0xec]`; the CFA first-pixel code is computed in-APP by `0x400E05C8` from a
device-read sensor-config byte plus readout flip bits. The registered target is `ViewCB_RawData
0x4049F0C8`, which derives stride (1 / 1.5 / 2 bytes/pixel), runs dark-cal/defect-pixel processing on the
frame in place, and can write a `.RAW` file when a runtime settings byte is 1/2/3. Registration comes
from capture-sequence/AE/OB/calibration functions, and the event handler is a first-class CDSP table
record, not a debug hook. **However, the Bayer fill itself, the full-resolution dimensions, and the
activation state are all outside the held bytes or runtime:** the CDSP firmware is not in this slice
(nor an extracted component), and the handler's `+0x148` gate reads a *different* object bank
(`table[idx+4]`) than the bank the registration writes (`table[idx]`). **Verdict: PASS for the
APP-side invoker/descriptor path (scope explicit); INCONCLUSIVE for "normal still fills a full-resolution
usable Bayer frame".** The precise missing artifacts are named in §9.

---

## 3. Claims

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T113-1** | Inputs match recorded hashes/sizes | **PASS** | CONFIRMED |
| **T113-2** | The `+0x148` callback slot is *invoked*, not merely stored: `0x40193FF8` → `0x4016F04C` → `blx r5` at `0x4016F174` | **PASS** (code) | CONFIRMED (mechanism); target pointer runtime |
| **T113-3** | Slot selection: `[table[idx]+0x148]` if `[table[idx]+0x239]!=0`, else `[table[idx+4]+0x148]`; `table=[0x40B02154]`; bank B is a boot clone of bank A | **PASS** (instructions) | CONFIRMED (mechanics); runtime bank UNKNOWN |
| **T113-4** | The raw descriptor handed to the callback is `{buffer=state[+0xf0], W=state[+0xf8], H=state[+0xfc], bitmode=obj[+0x1f0]/[+0xec], extra dims=obj[+4]/[+8], CFA=0x400E05C8(1, cfg[2]), sensor-info block}` | **PASS** (data flow) | CONFIRMED (within APP); state values runtime |
| **T113-5** | `0x40193FF8` is a first-class CDSP event handler: table `0x40D7379C` record #1 `{0x0202, 0x0285, 0x40193FF8, 0xFFFFFFFE}`, sibling of the JPEG-trigger and quick-view handlers | **PASS** | CONFIRMED |
| **T113-6** | `ViewCB_RawData 0x4049F0C8` turns the frame into a typed Bayer descriptor (8/12/16-bit stride + CFA order), consumes it in place (dark-cal / defect-pixel), and can save `.RAW` when settings byte `[0x40E4DF76]` ∈ {1,2,3} | **PASS** (code) | CONFIRMED (code/format); save mode runtime |
| **T113-7** | Registration of `ViewCB_RawData` is **mode/flag-conditional**: `0x404A5EAC` sets `table[0]+0x148` on some mode/flag states and clears it on others; `StillCapAndGetLuma 0x4060F888` sets it directly | **PASS** (code) | CONFIRMED (code paths); shipped state UNKNOWN |
| **T113-8** | Normal still photography has a demonstrated path that *fills* a full-resolution usable Bayer frame | **INCONCLUSIVE** | Missing: CDSP producer/event emission + runtime dims/activation (§9) |
| **T113-9** | Allocation ≠ fill ≠ availability ≠ save for RAW | **PASS** (separation) | CONFIRMED |
| **T113-10** | "Existing RAW is debug-only" is **not** supported | **PASS** (bounded) | PROVISIONAL |
| **T113-11** | Bank-A registration (writes `table[idx]+0x148`) vs bank-B gate (reads `table[idx+4]+0x148`) leaves the runtime arming of the gate unresolved; no post-boot A→B sync of the callback pointer was found | **OPEN** | UNKNOWN (bounded scan; computed/table copies not excluded) |
| **T113-12** | The callback buffer is the CDSP-reported pointer `[state+0xf0]`; it is **not** shown to be a `snapBufAlloc` raw pool buffer | **PASS** (distinction) | CONFIRMED (pointer provenance); identity UNKNOWN |

No claim of on-device execution, UI exposure, image quality, or full-frame capture is made.

---

## 4. The `+0x148` invoker (resolved)

### 4.1 Call chain

```
CDSP event record #1 (0x0202, 0x0285) ──► 0x40193FF8  cdsp raw-data event handler
                                             │  (a) copy CDSP cbuf: [state+0xf0..0xfc] → sp+0x78..0x84
                                             │  (b) rawBit = 0x4015EE20(sensor idx)
                                             │  (c) hard gate: [table[idx+4]+0x148] != 0
                                             ▼
                                         0x4016F04C  slot dispatcher
                                             │  builds 0x3c-byte descriptor at sp
                                             │  slot = [table[idx]+0x148] if [table[idx]+0x239]!=0
                                             │         else [table[idx+4]+0x148]
                                             ▼  blx r5  @ 0x4016F174
                                         0x4049F0C8  ViewCB_RawData
```

Instruction evidence (all words re-decoded; see §10):

| Site | Word | Meaning |
|---|---|---|
| `0x40194004` | `E5963024` | `ldr r3,[r6,#0x24]` — `r6 = 0x40F81764` (CDSP module context); `r3` = capture/cbuf state object |
| `0x4019400c` | `E5934114` | `ldr r4,[r3,#0x114]` — sensor index |
| `0x40194010` | `E28330F0` | `add r3,r3,#0xf0` |
| `0x40194014` | `E893000F` | `ldm r3,{r0,r1,r2,r3}` — four words `[state+0xf0..0xfc]` |
| `0x40194018` | `E88C000F` | `stm ip,{r0,r1,r2,r3}` — to `sp+0x78..0x84` |
| `0x40194020` | `EBFE61EC` | `bl 0x4012C7D8` → `r5 = table[idx+4]` (bank B) |
| `0x40194e54` | `E5952148` | `ldr r2,[r5,#0x148]` — **hard gate** |
| `0x40194e58/5c/60` | `E3520000` / `01A07002` / `0A00005D` | `cmp r2,#0; moveq r7,r2; beq 0x40194fdc` — no callback ⇒ alternate path |
| `0x40194ebc` | `EBFF6862` | `bl 0x4016F04C` |
| `0x4016f140` | `159A5148` | `ldrne r5,[sl,#0x148]` — bank A (`sl=table[idx]`) |
| `0x4016f144` | `05965148` | `ldreq r5,[r6,#0x148]` — bank B (`r6=table[idx+4]`) |
| `0x4016f174` | `E12FFF35` | `blx r5` |

`0x4016F04C` is the only **sensor-object-family** site found with a `blx` that consumes a `+0x148`
load (bounded whole-image window scan, §14; other object families do use `+0x148` function pointers,
e.g. `0x407B8xxx`, and were excluded by address range). Its only direct caller is the CDSP raw handler
(`0x40194EBC`). This site was not reported by T-105's bounded search; the earlier check examined the
`0x40160778` getter, which copies the *global context* slot at `0x40F13494+0x148` — a different object.

### 4.2 Descriptor construction (provenance)

At `0x4016F04C`, with entry args `r0=idx, r1=buf, r2=bitmode, r3=W, stack=[H, obj+4, obj+8]`:

| Descriptor word | Value | Source |
|---|---|---|
| `desc[0]` | width | `[state+0xf8]` (CDSP-reported) |
| `desc[1]` | height | `[state+0xfc]` (CDSP-reported) |
| `desc[2]` | extra dim | `[table[idx+4]+4]` (sensor-config width from `0x401154EC`) |
| `desc[3]` | extra dim | `[table[idx+4]+8]` |
| `desc+0x10..0x12` | `02 00 01` | constants |
| `desc+0x13` | CFA order 0..3 | `0x400E05C8(1, cfg[2])` |
| `desc+0x14..0x50` | sensor-info block | `0x401154EC` (device read, 0x3c bytes) |

Mechanics:

* `0x4016F08C` `E28D1014` `add r1,sp,#0x14`; `0x4016F090` `E3A0203C` `mov r2,#0x3c`;
  `0x4016F094` `EBFE9914` `bl 0x401154EC` — fills the descriptor tail.
* `0x4016F114` `E5DD2016` `ldrb r2,[sp,#0x16]`; `0x4016F118` `E3A01001` `mov r1,#1`;
  `0x4016F11C` `EBFDC529` `bl 0x400E05C8`; `0x4016F124` `E5CD0013` `strb r0,[sp,#0x13]`.
* `0x400E05C8` (independent decode): calls `0x400E0570`, then
  `0x400E05E0` `addne r0,r0,#2` / `0x400E05E4` `andne r0,r0,#3` (if flag bit 2) and
  `0x400E05EC` `eorne r0,r0,#1` (if flag bit 1). This is a **Bayer-phase adjustment** for sensor
  mirror/flip, applied to a device-read config byte. The CFA byte is therefore computed in the APP and
  is not an opaque CDSP value.

Function signature check (`ViewCB_RawData`): `0x4049F0D0 mov r5,r3` (desc), `0x4049F0D4 mov r4,r2`
(bit mode), `0x4049F0D8 mov r6,r1` (buffer); it then reads `[r5]`, `[r5,#4]`, `[r5,#0x13]` — consistent
with the descriptor layout above.

### 4.3 Registration (and its mode gating)

Set `table[0]+0x148` through the generic capture-callback setter:

```
0x404A5F14  E3A01001  mov r1,#1
0x404A5F18  E59F20C4  ldr r2,[pc,#0xc4]   ; 0x4049F0C8  ViewCB_RawData
0x404A5F1C  EBF37E4D  bl 0x40185858        ; veneer → 0x401AD970
0x401AD97C  EBFDFB91  bl 0x4012C7C8        ; r0 = table[idx] (bank A)
0x401AD984  979FF105  ldrls pc,[pc,r5,lsl #2]
0x401AD9FC  E5804148  str r4,[r0,#0x148]   ; field index 1
```

`0x404A5EAC` is **conditional**: it jumps to the direct registration (`0x404A5F10`) only when a
mode byte `[0x40E6592E]` is 6 or 7, or one of three runtime flags is zero
(`[0x40D65430]→+0x68`, `[0x413AD268]`, `[0x40E65950+0x1008] & 0xf000 == 0xe000`); otherwise it calls
`0x404A5D74(0)`, which **clears** the slot (`0x404A5D78` `ldrne` not taken ⇒ `r2=0`, `r1=1`,
`str 0` at `0x401AD9FC`). So the RAW callback is armed for a subset of mode/flag states and disarmed
otherwise. Which state ships is a runtime value.

`0x404A5EAC`'s 14 direct callers are capture/AE/OB/calibration routines, not a debug console:
`0x405D4BD8` (Auto OB), `0x405D643C` (AF), `0x405D7708` (LSC calib), `0x405D7BD8` (WB calib),
`0x405DFC90` (IQ / "BlackWhite … Both PV and Cap"), `0x4060E53C` (`PrvTv/CapTv` exposure program),
`0x4060EDA8`/`0x4060EEB4` (line delay), `0x4060F750` (`capCnt … CLBT_OB … 12 bits`),
`0x4060F888` (**`StillCapAndGetLuma`**), `0x40615608`, `0x40615724`, `0x4060B280`, `0x404A6004`
(`*** IsDoingBGStore!!`).

`0x4060F888` (`StillCapAndGetLuma`) both arms the raw slot directly
(`0x4060F8F0 mov r0,#1`; `0x4060F8F4 bl 0x404A5D74`) and then reconfigures the whole callback table
(`0x4060F94C bl 0x404A5EAC`), so the raw callback is part of a real still-capture routine (its purpose
is luma measurement for AE; it is not the final image save).

---

## 5. CDSP data-path classification

The CDSP module `CDSP_BK_task 0x40191958..0x40191A20` stores a 64-entry event table at
`0x40D7379C` (`[ctx+0x3c]=0x40D7379C`, `[ctx+0x40]=0x40`, `[ctx+0x44]=0x200`,
`[ctx+0x50]=0x40D73B9C`). The 16-byte stride is code-confirmed (`0x40193428` copies four words per
slot; `0x400/0x40 = 16`); the meaning of the first two words is **PROVISIONAL** — the layout is
consistent with `{event/command id, command, handler, terminator}` but the exact split is not proven:

| # | VA | word0 / word1 (PROVISIONAL semantics) | handler | Handler's own strings / role |
|---|---|---|---|---|
| 0 | `0x40D7379C` | `0x0200`/`0x0280` | `0x4019154C` | "CDSP build @ %s %s" — version |
| 1 | `0x40D737AC` | `0x0202`/`0x0285` | **`0x40193FF8`** | "cdspSnapRawCbProcess", "iCatTune raw flow", "WB callback bypass" — **raw data** |
| 2 | `0x40D737BC` | `0x0221`/`0x0287` | `0x40191684` | not classified |
| 3 | `0x40D737CC` | `0x0223`/`0x0288` | `0x4019374C` | not classified |
| 4 | `0x40D737DC` | `0x0224`/`0x0289` | `0x40190F58` | "cdspTrigJpg", "fpYuvCallBackInJpeg" — **JPEG trigger** |
| 5 | `0x40D737EC` | `0x0210`/`0x0295` | `0x40190F58` | same |
| 6 | `0x40D737FC` | `0x0225`/`0x0286` | `0x401924AC` | not classified |
| 7 | `0x40D7380C` | `0x0228`/`0x0286` | `0x401927A8` | "SendBuf", "qv_disp" — **quick-view display** |

Record #1's words are `0x00000202, 0x00000285, 0x40193FF8, 0xFFFFFFFE` (verified). This places the raw
handler beside the JPEG-trigger and quick-view handlers: it is a **standard CDSP data/event channel**,
not a debug-only hook. The dispatcher that walks the table is not resolved (`0x40193428` registers
records; its callers `0x4017F390`, `0x40196C0C`, `0x40197414` were not traced).

---

## 6. Graded pipeline (DIRECT / DATA FLOW / INDIRECT / UNKNOWN)

```
sensor exposure + readout  (regs 0x290..0x294 etc., T-103 §3.1)
        │                                                     [UNKNOWN: outside APP]
        ▼
CDSP produces a Raw frame + cbuf descriptor {ptr,dims}           [UNKNOWN: CDSP firmware absent]
        │  event record #1 {0x0202,0x0285}                        [DATA FLOW: static table 0x40D737AC]
        ▼
0x40193FF8  cdsp raw event handler
        ├─ copy [state+0xf0..0xfc] → sp+0x78..0x84               [DIRECT]
        ├─ rawBit = 0x4015EE20(idx)  (bank B [+0xec]/[+0x1f0])    [DIRECT / DATA FLOW]
        ├─ [bankB+0x148] == 0 → alternate path 0x40194FDC         [INDIRECT, runtime]
        ▼
0x4016F04C  slot dispatcher
        ├─ desc = {W,H,obj+4,obj+8,0x13=CFA, sensor-info}          [DIRECT]
        ├─ slot = [bankA+0x148] if [bankA+0x239]!=0 else [bankB+0x148]
        │                                                          [INDIRECT TARGET RESOLVED to 2-slot set]
        ▼  blx r5 @ 0x4016F174
0x4049F0C8  ViewCB_RawData
        ├─ typed descriptor {W,H,stride,CFA,buffer,bitmode}        [DIRECT]
        ├─ 0x4051B340  "Alloc Raw buf NG" / "Dark CalDPValueFromRawData"
        ├─ 0x402CE16C  raw-descriptor consumer/log
        ├─ 0x405B3528  "DP_FixDefPix"
        └─ [0x40E4DF76] ∈ {1,2,3} → 0x4051F76C → 0x4051F210 .RAW writer  [INDIRECT, settings]
                                                                    ▼
                                                          `D:\DCIM\RAW.RAW` (VFS)
```

Preview is a **separate** branch: `ViewCB_QuickView 0x4049EEE4` ("QV:%dx%d", "======ViewCB_QuickView=========")
and `0x401927A8` ("SendBuf", "qv_disp"). The shared `ViewCB_` prefix is a naming convention, not evidence
that `ViewCB_RawData` is preview-only.

---

## 7. Buffer lifecycle and memory bounds

| Stage | Owner | Evidence | Grade |
|---|---|---|---|
| **Allocation** | `snapBufAlloc 0x40164800` allocates per-sensor raw+YUV+RGB+VLC pools; constructor `0x4012C238` sets `[obj+0x1e8]=1`, `[obj+0x1f0]=4` (gate non-zero, T-105) | T-103/T-105 confirmed; re-checked constructor words at `0x4012C3CC/D0`, `0x4012C370` | CONFIRMED (allocation) |
| **CDSP buffer** | pointer `[cdsp_state+0xf0]`, dims `[+0xf8]/[+0xfc]` reported by the CDSP | `0x40194010-18` copy; `0x40194E8C/9C/B8` pass | DATA FLOW; values runtime |
| **Fill** | sensor + CDSP (external) | no APP store fills the frame; APP only reads | **UNKNOWN (outside slice)** |
| **Availability to APP** | handler always obtains the pointer and, even when `+0x148` is 0, calls `0x4016B344(buffer,W,H,0)` when `[bankB+0xec]!=0` (`0x40195008-18`) | `0x40194FDC..0x40195018` | CONFIRMED (code path) |
| **Copy/relocation** | none: `ViewCB_RawData` consumes in place using descriptor stride | `0x4049F0C8..0x4049F22C` | CONFIRMED (no copy in callback) |
| **Save** | `.RAW` writer `0x4051F210`, gated by setting `[0x40E4DF76]` (`0x4051F76C` reads it; `0x4051892C` is the getter) | §8.3 | CONFIRMED (code); mode runtime |

**Bounds.** The descriptor carries `{W,H,stride}` but **no length field**. `ViewCB_RawData` derives
stride from the bit mode (`0x4049F148` `lsl #1`; `0x4049F154` `add/ lsr #1`) and hands it to
`0x402CE16C`/`0x405B3528`, which compute line-jump bytes ("psInfo->uiLineJumpInBytes"). No check against
a buffer capacity exists in the callback; the frame size is trusted from the CDSP/descriptor. Static
byte counts can only be given as formulas (W, 3W/2, 2W), not values, because W/H are runtime.

**Identity of the callback buffer is UNKNOWN.** The handler also manipulates buffer records via
`0x40165234(id=8)` / `0x401652EC(id=8/9)` (`0x40194180/90/CC` and `0x40194200`), which belong to the
snapshot buffer-pool module (`0x4016400C`), but the pointer actually passed to the callback is
`[state+0xf0]`. No static store links the two. This is why "raw allocation is non-zero" (T-105) does
**not** by itself prove "the callback receives that allocation".

---

## 8. Format model and save gating

### 8.1 Typed Bayer descriptor

`ViewCB_RawData` (`0x4049F0C8..0x4049F2EC`):

* `0x4049F128`/`2C` `ldr r3,[r5]` / `ldr r2,[r5,#4]` — width/height.
* `0x4049F130-140` `cmp r4,#0` / `beq` → stride = W (8-bit); `0x4049F144` `cmp r4,#4` →
  `0x4049F148` `lsl r2,r3,#1` → stride = 2W (16-bit); otherwise `0x4049F154` `add r3,r2,r3` /
  `0x4049F158` `lsr r3,#1` → stride = 3W/2 (12-bit).
* `0x4049F160` `E5D53013` `ldrb r3,[r5,#0x13]`; `0x4049F164` `and #0x7f`; `0x4049F16C` `979FF103`
  `ldrls pc,[pc,r3,lsl #2]`; table `0x4049F174 = {0x4049F184, 0x4049F194, 0x4049F19C, 0x4049F1AC}`
  → order codes 4/0/5/1 and logs GR/RG/BG/GB.
* Consumers: `0x4049F1CC bl 0x4051B340` ("Alloc Raw buf NG", "Dark CalDPValueFromRawData Finished"),
  `0x4049F20C bl 0x402CE16C` (re-reads `+0x13&0x7f`, logs "Raw X:%d Y:%d FC:%d"), and
  `0x4049F21C bl 0x405B3528` ("DP_FixDefPix", line-jump bytes).

This is a usable Bayer frame model: CFA phase, bit depth/stride, dimensions, and in-place dark/defect
processing are all explicit.

### 8.2 CFA provenance

The CFA byte is **not** copied from the CDSP; it is computed at `0x400E05C8` from `cfg[2]`, a byte of the
0x3c-byte sensor-info block read by `0x401154EC` (a device-read wrapper: `0x40115500 bl 0x401153C4`,
then `0x40115524 b 0x40115D14`). The helper applies sensor flip bits (bit 1 ⇒ XOR 1; bit 2 ⇒ +2 mod 4).
So the "first pixel" field is derived from the fitted sensor's module data and readout orientation — a
real format datum, not a generic tag.

### 8.3 `.RAW` save gate

```
0x4051F76C  E59F300C  ldr r3,[pc,#0xc]     ; 0x40E4DF02 (settings block)
0x4051F770  E1D337B4  ldrh r3,[r3,#0x74]   ; 0x40E4DF76, low byte = save mode
0x4051F774  E3530000  cmp r3,#0
0x4051F778  012FFF1E  bxeq lr              ; mode 0 -> no save
0x4051F77C  EAFFFEA3  b 0x4051F210         ; .RAW writer (OB stats, 12→16 <<4)
```

`ViewCB_RawData` calls this entry when `0x4051892C` (a 12-byte getter of the same byte) returns 1 or 2
(`0x4049F1E8`) or 3 (`0x4049F230`). The byte is accessed by tiny getter/setter leaves in the settings
module (`0x401251DC..0x401252B0`); it is a **runtime settings field**, not a console command. Default
shipping value is not statically visible (BSS).

---

## 9. Why T113-8 is INCONCLUSIVE — exact missing artifacts

The APP-side chain is complete *given* (a) a CDSP-produced raw cbuf and (b) an armed slot. Neither is in
the held bytes:

1. **CDSP firmware / microcode is absent.** The producer of `[state+0xf0..0xfc]` and the emitter of
   event `{0x0202,0x0285}` are not in `main-app_…bin`. It is not an extracted component
   (`firmware/extracted/2.00/` holds only APP, updater, zImage and squashfs) and no container-map entry
   for it exists. A bounded `strings` check of the extracted zImage/squashfs found no uncompressed
   `cdsp`/`isp` firmware name, but the squashfs is compressed and was not parsed.
2. **Runtime values**: `[bankA+0x239]`, `[bankB+0x148]`, `[bankB+0x140]`, `[bankB+0x108]`,
   `[state+0xf0..0xfc]`, `[0x40E4DF76]`. These decide mode, arming, dimensions and saving.
3. **Bank-A/bank-B arming gap (T113-11).** Registration writes `table[0]+0x148` (bank A); the raw
   handler's hard gate reads `table[idx+4]+0x148` (bank B). Bank B is a **boot-time clone** of bank A
   (`0x4012C480 mov r2,#0x2a8`; `0x4012C484 ldr r0,[r3,r4,lsl #2]` with `r3=0x40B02164`/table+0x10;
   `0x4012C488 bl 0x40008B8C`; memcpy copies `r1→r0`, `0x40008BAC/BB0`). No post-boot A→B copy of the
   callback pointer was found in the bounded A32 scan, yet `0x4016F19C` (`strne r3,[r6,#0x148]` with
   `r3=0`) *clears* bank B after a successful call — implying bank B is expected to be non-zero. The
   missing datum is the runtime writer (or shared-memory producer) that arms bank B.

Any one of (1)–(3) would settle the fork; none is inside this artifact.

---

## 10. Reproduced instruction evidence (selected, all re-decoded)

| VA | orig | bytes | text |
|---|---|---|---|
| `0x40194004` | `0x9177D24` | `243096e5` | `ldr r3,[r6,#0x24]` |
| `0x40194010` | `0x9177D30` | `f03083e2` | `add r3,r3,#0xf0` |
| `0x40194014` | `0x9177D34` | `0f0093e8` | `ldm r3,{r0,r1,r2,r3}` |
| `0x40194018` | `0x9177D38` | `0f008ce8` | `stm ip,{r0,r1,r2,r3}` |
| `0x40194e54` | `0x9178B74` | `482195e5` | `ldr r2,[r5,#0x148]` |
| `0x40194ebc` | `0x9178BDC` | `6268ffeb` | `bl 0x4016f04c` |
| `0x4016f130` | `0x9152E50` | `3932dae5` | `ldrb r3,[sl,#0x239]` |
| `0x4016f140` | `0x9152E60` | `48519a15` | `ldrne r5,[sl,#0x148]` |
| `0x4016f144` | `0x9152E64` | `48519605` | `ldreq r5,[r6,#0x148]` |
| `0x4016f174` | `0x9152E94` | `35ff2fe1` | `blx r5` |
| `0x4016f11c` | `0x9152E3C` | `29c5fdeb` | `bl 0x400e05c8` |
| `0x4016f124` | `0x9152E44` | `1300cde5` | `strb r0,[sp,#0x13]` |
| `0x404a5f18` | `0x9489C38` | `c4209fe5` | `ldr r2,[pc,#0xc4]` → `0x4049F0C8` |
| `0x401ad9fc` | `0x919171C` | `484180e5` | `str r4,[r0,#0x148]` |
| `0x4049f160` | `0x9482E80` | `1330d5e5` | `ldrb r3,[r5,#0x13]` |
| `0x4049f1cc` | `0x9482EEC` | `5bf001eb` | `bl 0x4051b340` |
| `0x4049f20c` | `0x9482F2C` | `d6bbf8eb` | `bl 0x402ce16c` |
| `0x4049f21c` | `0x9482F3C` | `c15004eb` | `bl 0x405b3528` |
| `0x4051f770` | `0x9503490` | `b437d3e1` | `ldrh r3,[r3,#0x74]` |
| `0x4051f77c` | `0x950349C` | `a3feffea` | `b 0x4051f210` |
| `0x4012c480` | `0x91101A0` | `aa2fa0e3` | `mov r2,#0x2a8` |
| `0x4012c484` | `0x91101A4` | `040193e7` | `ldr r0,[r3,r4,lsl #2]` |
| `0x40008bac` | `0x8FEC8CC` | `7010b1e8` | `ldm r1!,{r4,r5,r6,ip}` |
| `0x40008bb0` | `0x8FEC8D0` | `7010a0e8` | `stm r0!,{r4,r5,r6,ip}` (⇒ `r0` is dst) |

`python3 scripts/disassembly/t113_verify.py` asserts every word above, recomputes all branch targets
(`B/BL/BLX(imm)`, H-bit included), checks the CDSP record, the CFA table, the constructor clone and the
bounded edge censuses: **117 passed, 0 failed**.

---

## 11. Classified RAW inventory

Classification key: **still-data-path** / **preview** / **factory calibration** / **diagnostic** /
**generic SDK**.

| # | Item | Address | Classification | Evidence |
|---|---|---|---|---|
| 1 | CDSP raw-data event handler | `0x40193FF8` | **still-data-path** (event) | CDSP table record #1; gate/invoker §4 |
| 2 | Raw-slot dispatcher (`+0x148`) | `0x4016F04C` | **still-data-path** | sole caller = (1); `blx` §4 |
| 3 | Sibling slot dispatcher | `0x4016F1B4` | still-data-path (unknown slot use) | selects `+0x14C/+0x154/+0x1C8/+0x1CC`; 0 direct callers |
| 4 | `ViewCB_RawData` | `0x4049F0C8` | **still-data-path consumer** | typed Bayer descriptor + dark/DP §8 |
| 5 | Capture callback setup | `0x404A5EAC` | **still-data-path (mode-gated)** | 14 capture/AE/OB/calib callers §4.3 |
| 6 | Raw arm/clear helper | `0x404A5D74` | **still-data-path (mode-gated)** | 8 callers incl. `calibration_entry`, `StillCapAndGetLuma` |
| 7 | Raw arm from command switch | `0x4060F61C` | diagnostic (PROVISIONAL) | sole caller `0x40610190`, unindexed sensor-command switch |
| 8 | `.RAW` writer | `0x4051F210` | **save capability** (settings-gated) | §8.3 |
| 9 | `.RAW` save gate | `0x4051F76C` | save capability | §8.3 |
| 10 | `saveRaw` task engine | `0x401C8F4C`, entries `0x401C4310/0x401C4020/0x401C5F0C` | **diagnostic** | T-105: created only by `pvraw` (`0x4030CDD8`) |
| 11 | `Clbt_SaveCapRaw` / `ClbtClacRawSnr` | `0x40521614` / `0x4051E3A8` | **factory calibration** | calibration-region callers |
| 12 | Auto OB / LSC / WB calibration callers | `0x405D4BD8`, `0x405D7708`, `0x405D7BD8`, `0x405DFC90` | **factory calibration** | strings; they call (5) |
| 13 | `rcaraw` / `pvraw` / `cdsppv` console handlers | `0x4031A820` / `0x4030CDD8` / `0x4036EDF8` | **diagnostic** | console table words; T-105 |
| 14 | Host RAW callbacks (`0x40641754`, `0x4064193C`) + `sp5k*PREVIEW_CDSP_RAW*` strings | — | **generic SDK / host** | source-id classifier; preview-named APIs |
| 15 | `ViewCB_QuickView` / `qv_disp` `SendBuf` | `0x4049EEE4` / `0x401927A8` | **preview** | own strings; separate CDSP event `0x0286` |
| 16 | `snapBufAlloc` raw pool | `0x40164800` | allocation only | T-105 non-zero gate; not shown to be the callback buffer |

**Net:** RAW is not "one dormant subsystem". It has a **live still-data event handler and consumer**, a
mode-gated registration path from real capture routines, a settings-gated save capability, and separate
preview/SDK/calibration/diagnostic components. The debug-only parts are the `saveRaw` engine and the
console commands.

---

## 12. Full-frame vs preview separation

| Property | Raw data event | Preview display |
|---|---|---|
| CDSP event | `0x0202/0x0285` (record #1) | `0x0228/0x0286` (record #7) |
| App handler | `0x40193FF8` | `0x401927A8` (`SendBuf`, `qv_disp`) |
| App consumer | `ViewCB_RawData 0x4049F0C8` | `ViewCB_QuickView 0x4049EEE4` (`QV:%dx%d`) |
| Dimensions | CDSP-reported `[state+0xf8]/[+0xfc]` | snapshot object defaults `[obj+0xa8]=640`, `[obj+0xac]=480` (`0x4012C320`/`0x4012C2F4`) |
| Format | Bayer + CFA + 8/12/16-bit | 2 B/px display buffer |
| Save | `.RAW` (settings-gated) | none |

The raw event is a distinct channel from both preview display and the JPEG trigger; the shared `ViewCB_`
prefix is naming, not function.

---

## 13. Competing hypotheses and what discriminates them

| H | Statement | Support | Against | Status |
|---|---|---|---|---|
| **H-A** | Normal still capture receives a full-res raw frame; APP dark-cal/OB consumes it; saving is disabled by settings | Raw event is first-class; `StillCapAndGetLuma` arms it; `capCnt…OB(12 bits)` caller; dark-cal/DP consumers | Final-still CDSP request not visible; bank-B gate unarmed statically; dimensions runtime | **Plausible** |
| **H-B** | Raw is produced only in AE/OB/calibration/tuning captures; the final still is YUV-only | Registration callers are AE/OB/calib; iCatTune strings; T-105 leaned this way | `0x404A5EAC` is generic capture-setup, not tuning-only; raw handler is a main CDSP event; no YUV-only lock found | **Plausible** |
| **H-C** | Raw is produced but only preview/iCatTune (host) output | "iCatTune raw flow" string; host RAW callbacks | Event `0x0285` ≠ qv_disp `0x0286`; callback registered from still-capture code | **Weakened** |

Discriminator: whether the still-capture request arms the `0x0285` event and supplies full-res
`[state+0xf0..0xfc]`. That lives in the CDSP firmware / capture-request builder.

---

## 14. Tooling efficiency log

* `locate.py func/callers/refs` answered ~40 attribution queries at 0.1–0.3 s each. Index coverage is
  38.47%, and one decisive call site (`0x40195018 → 0x4016B344`) falls **outside** every indexed extent,
  so the index reported 0 callers; direct byte scans were required. This is a concrete example of the
  documented coverage blind spot.
* Whole-image Capstone passes (~14 s each) were used for: `+0x148/+0x14C` census (40 candidate
  indirect-branch windows), branch-target census, `+0x239` accesses, `mov r2,#0x2a8` sites, and the
  single-caller/edge negatives. Five passes total.
* ~24 functions disassembled in full or in decisive windows; ~6 more inspected at index/string level
  only (`ViewCB_QuickView`, `qv_disp`, `0x40191684`, `0x4019374C`, `0x401924AC`, settings leaves).
* No Ghidra/REA run was needed: the committed Ghidra 12.1.4 index supplied boundaries and string
  attribution, and every quoted instruction was re-decoded from raw bytes. Re-running Ghidra would not
  change any verdict and would spend the budget on tooling, not evidence.
* Stopped when the remaining edges were (i) outside the held bytes (CDSP firmware), (ii) runtime BSS
  values, or (iii) an unresolved indirect dispatch that a bounded scan cannot close — the task's
  INCONCLUSIVE stop condition.

---

## 15. Single best next experiment

**Trace the writer(s) of the CDSP capture-state object and the still-capture request that arms the raw
event.** Concretely: find every store through the pointer at `[0x40F81764+0x24]` (the object whose
`+0x114/+0xf0..0xfc` the raw handler reads), then the CDSP command/event submission that carries
`0x0285`. If the still path writes `[state+0xf0]=<buffer>`, `[+0xf8]/[+0xfc]=<full W/H>` and issues
`0x0285`, T113-8 becomes **PASS** with an explicit dimension edge; if the only writers are
AE/OB/calibration paths, H-B becomes **PASS** instead. This is bounded, static, and inside the APP.

Fallback (if no APP writer exists): obtain and analyze the **CDSP firmware component** — the exact
missing artifact is the producer of the `{0x0202,0x0285}` event and of the cbuf at `[state+0xf0]`. The
extracted zImage/squashfs are possible containers; parsing them needs a separate, approved task.

**Second-order check for T-115:** resolve the bank-A→bank-B arming of `+0x148`. Candidate places are
table/computed copies not built from an aligned literal (the bounded scan covered only literal loads,
direct branches and aligned words).

---

## 16. Scope of negatives

* Searches were A32, 4-byte-aligned, this APP slice only. Classes: direct `BL`, `BLX(imm)` (H-bit
  included), `BX`/`BLX Rn` windows, aligned-word refs, `LDR` literal (both U directions), `MOVW/MOVT`
  immediates, printable strings, `ldrb/strb` text census.
* **Not excluded:** computed addresses, table-dispatched handlers, shared-memory writes by the CDSP,
  Thumb/non-A32 modes, other firmware components, and all BSS/runtime values.
* The statement "`ViewCB_RawData` has no direct caller" means exactly: no `BL`/`BLX(imm)` target and no
  aligned-word literal reference in this slice. Its invocation is through the `+0x148` slot.
* The statement "`0x40193FF8` has 0 direct callers" is bounded the same way; it is reached through the
  CDSP event table.

---

## 17. Reproduction summary

```
python3 scripts/disassembly/t113_verify.py     # 117 passed, 0 failed, exit 0
python3 scripts/disassembly/t113_scan.py dis 0x40193ff8:0x40194f44
python3 scripts/disassembly/t113_scan.py dis 0x4016f04c:0x4016f1ac
python3 scripts/disassembly/t113_scan.py slot --off 0x148 --off 0x14c
python3 scripts/analysis/locate.py func 0x404A5EAC
python3 scripts/analysis/locate.py callers 0x404A5EAC
```

The report's own hash is reported in the handoff message (a file cannot contain its own hash).
`t113_verify.py` changes whenever an assertion is added — re-hash before citing a value.

---

## 18. Proposed summary wording for the lead (not applied)

> **T-113 — normal-still RAW.** The `+0x148` RAW callback is invoked, not orphaned: the CDSP raw event
> handler `0x40193FF8` (event-table record `{0x0202,0x0285}` at `0x40D737AC`) calls the slot dispatcher
> `0x4016F04C`, which builds a typed Bayer descriptor from the CDSP cbuf (`[state+0xf0..0xfc]`), the
> sensor bit mode (`[obj+0x1f0]/[+0xec]`) and an APP-computed CFA code (`0x400E05C8`), then executes
> `blx r5` at `0x4016F174` on `[table[idx]+0x148]` (or `[table[idx+4]+0x148]` depending on a runtime
> settings byte). The registered target, `ViewCB_RawData 0x4049F0C8`, derives 8/12/16-bit stride and CFA
> order, applies dark-cal/defect-pixel processing in place, and can write `.RAW` through
> `0x4051F76C→0x4051F210` when a settings byte (`0x40E4DF76`) is 1/2/3. Registration is mode-gated from
> real capture/AE/OB/calibration routines (`StillCapAndGetLuma 0x4060F888`, `capCnt…OB 0x4060F750`, …),
> and the raw event is a first-class CDSP channel separate from quick-view (`0x0286`) and JPEG trigger
> (`0x0289`). **Therefore "RAW is debug-only" is not supported.** What remains unresolved is the fill:
> the CDSP firmware that produces the cbuf and emits `0x0285` is not in the slice, the dimensions are
> runtime, and the handler's bank-B `+0x148` gate is not statically shown to be armed (registration
> writes bank A; bank B is a boot clone). **End-to-end "normal still fills a full-resolution usable Bayer
> frame" is INCONCLUSIVE**, with the CDSP component as the named missing artifact. Next: trace the writer
> of `[0x40F81764+0x24]` and the still capture request that arms `0x0285`.
