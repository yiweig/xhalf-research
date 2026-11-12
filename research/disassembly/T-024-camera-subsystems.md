# T-024 — Camera-subsystem entrypoint map and one still-capture chain

**Task:** T-024 (`research/task-board.md`, 2026-11-11). **Scope:** read-only static analysis of the
already-extracted 2.00 main app only. No extraction, execution/emulation, device work, firmware
writes, config changes, or new databases. REA was **not** opened for this task (bounded budget);
Capstone 5.0.7 + own literal/xref scans were used, and the banked Ghidra/REA results for
`sysAppInit` (T-015/T-018/T-019) are cited rather than re-run. T-020's new claims are not used for
code/data semantics here; T-021's `c0,c0,5` correction is neither used nor re-investigated.

**Input (hash-gated):**
`firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B,
SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`.

`VA = 0x40000000 + f` (PROVISIONAL strong virtual/link base); `orig = 0x8FE3D20 + f`;
physical load address UNKNOWN. All names below are **provisional** unless they come from the
image's own debug string used by that function (noted per row).

---

## 1. Claims

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T024-1** | Input matches the recorded size/hash; read-only scope observed | **PASS** | CONFIRMED |
| **T024-2** | `sysAppInit` (`0x40003498`) associates each init log call with the *next* `BL`; `cdspBootInit` is bound to **`0x400D3ECC`** (`0x400036C0` log call → `0x400036C4 BL`) | **PASS** | CONFIRMED |
| **T024-3** | Ten high-value camera entrypoints (four categories, §3) are identified by function entry + own message string / demonstrated call, with file/original offsets | **PASS** (identity); roles | CONFIRMED (entry) / PROVISIONAL (role) |
| **T024-4** | `0x400D8538` is the snapshot-exposure-begin routine: writes `[0x40E6B900+8]`, logs `__sensorDoFuncSnapExpBegin`, `SET [MODE: 0x4%x]`, `SnapPreGain=0x%x`, and calls `0x400DAC38` | **PASS** (instructions/strings) | CONFIRMED (behaviour) / PROVISIONAL (sensor semantics) |
| **T024-5** | `0x4016D110` is the JPEG encoder entry (`jpgEncode` self-log + `#S#JPEG#N#encode%d s` trace) | **PASS** | CONFIRMED (identity) |
| **T024-6** | `0x4016CF34` creates the `"JPG_BK"` background task/queue via `0x4002A310("JPG_BK",1,4)` and installs dispatch table `0x40D73350`; called from `0x4016B660` (`"SNAP_TASK_INIT"`) at `0x4016B6B8` | **PASS** | CONFIRMED |
| **T024-7** | `0x40169F14` carries the `snapYuv2ExifJpgWrite` name and is called by `0x4016B0C4` (at `0x4016B1DC`) and `0x402AE8AC` | **PASS** | CONFIRMED (identity/edges) / PROVISIONAL (role) |
| **T024-8** | `0x4016947C` (`"store init"`) and `0x40169AC8` (`"store fin"`) form the store/file layer; `0x40169AC8` calls `0x4016947C` at `0x40169B8C` | **PASS** | CONFIRMED (strings/edge) / PROVISIONAL (role) |
| **T024-9** | `0x4015F728` is the capture-control candidate: loads `"captureTrigSensorSnap"` (pool `0x4016053C` at `0x4015FD74`) plus other capture traces; no static `BL` caller | **PASS** (facts) | PROVISIONAL (role) |
| **T024-10** | A complete still request→encode→file chain is demonstrated statically | **FAIL / INCONCLUSIVE** | UNKNOWN — the candidate chain has the gaps listed in §5 |
| **T024-11** | `jpgEncode`, `0x4015F728`, `0x400D8538`, `0x40167270` are not reached by any `BL` in this image | **PASS (bounded one-pass)** | CONFIRMED (bounded) |

No UI, RAW, burst, or active-feature claim is made from any debug string. A string match locates
a function; it does not establish that the feature is used by this camera.

---

## 2. `sysAppInit` → init callee binding (direct bytes)

`0x40003498` logs a name through `0x4000459C(level, name, len)` and then calls the labelled
initializer. Decoded sequence (exact instruction bytes in the file):

| Log call | Name string | Binding |
|---|---|---|
| `0x40003560 BL 0x4000459C` | `0x40ADA752 "devInit"` | block `0x40003564`–`0x400035BC` (clock/power ids `0x4000F458/0x4000F51C/0x4000F7B0/0x4000F550`, then `0x40012DA0`,`0x40013638`,`0x400189BC`,`0x4001B17C`,`0x4001C4E4(0x11)`) |
| `0x400035E4 BL 0x4000459C` | `0x40ADA75A "devInit1"` | `0x400035E8 BL 0x4001CD00` |
| `0x4000364C BL 0x4000459C` | `0x40ADA76F "devInit2"` | `0x40003650 BL 0x4001CAF0` |
| `0x40003688 BL 0x4000459C` | `0x40ADA784 "modeswInit"` | `0x4000368C BL 0x400D3A5C` |
| `0x400036AC BL 0x4000459C` | `0x40ADA78F "sysgRes"` | `0x400036B0 BL 0x400D3C58` |
| **`0x400036C0 BL 0x4000459C`** | **`0x40ADA797 "cdspBootInit"`** | **`0x400036C4 BL 0x400D3ECC`** → `0x400036C8 BL 0x400D4074`, `0x400036CC BL 0x400D4AE4` (unnamed follow-ups) |
| `0x400036E0` (log via `0x4000E164`) | `0x40ADA7A4 "resDone"` | `0x400036EC BL 0x40080D6C` |
| `0x400036FC BL 0x4000459C` | `0x40ADA7AC "appInit"` | `0x40003700 BL 0x400F86F4`; `0x40003724 BL 0x400F8914` ("appInit 2") |

`cdspBootInit` `0x400D3ECC` itself: `push {r4-r7,lr}`; writes bytes to `0x1000DC40` (`0x89`) and
`0x1001585C` (`0x40`); calls `0x400A7C10`, `0x4000B608(0x240008)`, `0x4000B61C(0xC,0xC)`,
`0x4009DF34`, `0x400FF9EC`, `0x400F8E38`, `0x400FCA6C`, `0x40101410`, `0x40101E24`,
`0x400E15A8`. Role: CDSP boot/init sequence (MMIO + init calls) — **PROVISIONAL** beyond the name
binding; the sub-callee roles were not resolved.

---

## 3. Candidate entrypoints (10 primary; 3 secondary)

Legend: **E** = demonstrated edge; **S** = own string at a computed/self-log reference;
**C** = caller/callee from a one-pass `BL` scan. All addresses VA; `f` file; `orig` original.

### A. Still-capture request / orchestration

| # | VA | f / orig | Evidence | Role (confidence) | Edges / gaps |
|---|---|---|---|---|---|
| 1 | `0x4015F728` | `0x15F728` / `0x9143448` | entry `push {r4-r8,sb,sl,fp,lr}`; `ldr` at `0x4015FD74` → pool `0x4016053C` = `0x40B072BE "captureTrigSensorSnap"`; same pool block holds `0x40B078EC/0x40B078FB/0x40B07908/0x40B07929/0x40B07940/…` capture traces; calls `0x4012C7D8`, `0x4012C0E0`, `0x40047428` | capture control / trigger state machine (**PROVISIONAL, moderate**) | no `BL` caller (task/table entry); **no demonstrated edge** to §3B |
| 2 | `0x4016B0C4` | `0x16B0C4` / `0x914EDE4` | entry `push {r4-r8,sl,lr}`; reads caller struct `+4/+8`; `ldr ip,[r0,#0x17C]`; `blx ip` (indirect callback); `bl 0x4012C7C8`; `bl 0x40169F14` at **`0x4016B1DC`** | snapshot encode/write request + setup (**PROVISIONAL, moderate-high**) | E → writer `0x40169F14`; caller unknown; callback target at `obj+0x17C` unknown |

### B. Sensor / ISP / exposure

| # | VA | f / orig | Evidence | Role (confidence) | Edges / gaps |
|---|---|---|---|---|---|
| 3 | `0x400D8538` | `0xD8538` / `0x90BC258` | `push {r0-r8,sl,lr}`; `bl 0x4000CC48`; `str r0,[0x40E6B900+8]`; `bl 0x4010C024` ×2; loads `0x40AF3003 "__sensorDoFuncSnapExpBegin"` at `0x400D8584`, `0x40AF5C4B "%s @%d SET [MODE: 0x4%x]"`, `0x40AF5C65 "…SnapPreGain=0x%x"`; **`bl 0x400DAC38` at `0x400D8594`** | begin snapshot exposure; sets mode/gain and a global (**HIGH for behaviour, PROVISIONAL for sensor semantics**) | E → `0x400DAC38` (role unknown); no demonstrated caller |
| 4 | `0x400D83A0` | `0xD83A0` / `0x90BC0C0` | own string `0x40AF2F83 "sonyimx283_SensorRegCtrl"` (pool `0x400D851C`) loaded inside this function | IMX283 sensor register control (**PROVISIONAL, moderate-high**; matches `IMX283` hardware note) | adjacency to #3 but no shown call; register list not decoded |
| 5 | `0x400D93EC` | `0xD93EC` / `0x90BD10C` | own string `0x40AF3557 "sensor_cmdport_exp_write"` (pool `0x400D96A0`); sibling names `sensor_cmdport_frame_write` (func~`0x400D8EF8`), `sensor_cmdport_exp_vtbl_do` (func~`0x400D921C`) | exposure command-port writer (**PROVISIONAL, moderate**) | port/op arguments not decoded |

Secondary: `0x400D7D20` (readout sequence; logs `sensorDoFuncSnapShortExp`/`SnapReadoutEnd`),
`0x400D8104` (`SnapExpEnd`), `0x40129CD8` (`hal_cdsp/hal_cdsp_3a.c` function, 3A interface).

### C. JPEG encode

| # | VA | f / orig | Evidence | Role (confidence) | Edges / gaps |
|---|---|---|---|---|---|
| 6 | `0x4016D110` | `0x16D110` / `0x9150E30` | entry `push {r4-r8,sb,sl,fp,lr}`; `ldr fp,=0x40F2B7BC`; loads `0x40B09DE0 "jpgEncode"` at `0x4016D14C` and `0x40B09F7D "#S#JPEG#N#encode%d s"`; calls `0x4012C7D8`, `0x4000E164` | JPEG encoder entry (**CONFIRMED identity; role as encoder high**) | **no `BL` caller** → indirect dispatch; caller not demonstrated |
| 7 | `0x4016CF34` | `0x16CF34` / `0x9150C54` | logs `"jpg_action.c"` lines 0x162/0x164; `bl 0x4002A310("JPG_BK",1,4)` at `0x4016CF74`; stores `[+0xD4]=0x40D73350`, `[+0xD8]=0xB`, `[+0xDC]=0x300`, `[+0xE0]=6`; **called from `0x4016B660` at `0x4016B6B8`** | create `"JPG_BK"` task/queue + opcode dispatch table (**CONFIRMED**) | E ← `SNAP_TASK_INIT`; table `0x40D73350` = triples `(0x300,0x380,fn)` → `0x4016CC70/0x4016CD78/0x4016CB44/0x4016D940/0x4016CADC`; handlers → `jpgEncode` unproven |

### D. File / storage output

| # | VA | f / orig | Evidence | Role (confidence) | Edges / gaps |
|---|---|---|---|---|---|
| 8 | `0x40169F14` | `0x169F14` / `0x914DC34` | entry `push {r4-r8,sb,sl,fp,lr}`, `sub sp,#0x1EC`; `ldr` at `0x4016A20C` → pool `0x4016AF78` = `0x40B096EB "snapYuv2ExifJpgWrite"`; calls `0x401980A4`, `0x4012C7C8/0x4012C7D8`, `0x401A0EC4` | YUV→EXIF-JPEG write (**PROVISIONAL, moderate-high**) | E ← `0x4016B0C4` and `0x402AE8AC`; **no demonstrated edge to a VFS/file write** |
| 9 | `0x40169AC8` | `0x169AC8` / `0x914D7E8` | `"store fin"` `0x40B09ADC`, `"#P#STORE#N#iT%d"`; calls `0x400326A4(0,"store fin")`, `0x4000CC48`, `0x4000C30C`, `0x401A1448`, `0x40168454`; **`bl 0x4016947C` at `0x40169B8C`** | store finalize (**PROVISIONAL, moderate**) | E → `0x4016947C` |
| 10 | `0x4016947C` | `0x16947C` / `0x914D19C` | `"store init"` `0x40B099D3`; `ldr` at `0x40169784` → `0x40B09A7C "ICAT0001.JPG"`; calls `0x4015D48C(3)`, `0x4015D3C4`, `0x400326A4(0,"store init")`, `0x4012C7D8`; writes `0x40F2AF48` fields | store/file module init + default JPEG name (**PROVISIONAL, moderate**) | no demonstrated writer call |

Secondary: `0x4015D264` (`snapQueCbGet`), `0x4015D300` (`snap_bufque.c` area), `0x40080534`
(`fs_fic.c` area), `0x4006A4B4` (`fs_fif.c` area) — file-system layer, roles unresolved.

---

## 4. Selected chain for the next detailed study

**S1 — snapshot task/JPEG-task + snapshot YUV→EXIF-JPEG write + store module.**
Chosen because it is the only candidate chain with *demonstrated* static edges at both the task
plumbing and the writer, and it is the narrowest path from an encode-stage call to a file/store
layer:

```
0x4016B660  "SNAP_TASK_INIT"  (task create via 0x40036440; three snap sub-inits 0x4016B588)
    │ BL 0x4016B6B8
    ▼
0x4016CF34  "JPG_BK" task/queue create (0x4002A310("JPG_BK",1,4))
    │ stores dispatch table 0x40D73350 (handlers 0x4016CC70/0x4016CD78/0x4016CB44/0x4016D940/0x4016CADC)
    ▼
[jpgEncode 0x4016D110]                       <-- GAP: no BL caller; indirect dispatch
    ▲
0x4016B0C4  snapshot encode/write request (indirect callback [obj+0x17C]; BL 0x4012C7C8)
    │ BL 0x4016B1DC
    ▼
0x40169F14  "snapYuv2ExifJpgWrite" (0x1EC frame; 6 args)
    │
    ▼
[VFS/file write 0x40080534 fs_fic / 0x4006A4B4 fs_fif]   <-- GAP: no call demonstrated
    ▲
0x40169AC8  "store fin" ── BL 0x40169B8C ──► 0x4016947C "store init" (+ "ICAT0001.JPG")
```

**Edge ledger.**

| Edge | Status | Evidence |
|---|---|---|
| `0x4016B660` → `0x4016CF34` | **DEMONSTRATED** | `0x4016B6B8 BL 0x4016CF34`; caller logs `"SNAP_TASK_INIT"` (pool at `0x4016B664`) |
| `0x4016CF34` → `0x4002A310` | **DEMONSTRATED** | `0x4016CF74 BL`; arg `r0`=pool `0x40B09F51 "JPG_BK"`, `r1=1`, `r2=4` |
| `0x400D8538` → `0x400DAC38` | **DEMONSTRATED** | `0x400D8594 BL 0x400DAC38` |
| `0x4016B0C4` → `0x40169F14` | **DEMONSTRATED** | `0x4016B1DC BL 0x40169F14` |
| `0x40169AC8` → `0x4016947C` | **DEMONSTRATED** | `0x40169B8C BL 0x4016947C` |
| capture control `0x4015F728` → sensor exposure `0x400D8538` | **GAP** | no `BL` between them; both have no `BL` callers (task/table dispatch) |
| `jpgEncode 0x4016D110` caller (table/handler) | **GAP** | zero `BL` callers; `0x40D73350` handlers not yet disassembled |
| writer `0x40169F14` → VFS write | **GAP** | callees `0x401980A4/0x401A0EC4` and the store layer unresolved |
| `0x4016947C` → actual JPEG file creation | **GAP** | `"ICAT0001.JPG"` is loaded in the store-init function, but no write call is shown |

No end-to-end completeness claim is made. The capture-request half and the file-output half are
both identified, but the static `BL` graph does not connect them; most entries are task bodies or
table targets, so `BL`-only call graphs under-count edges. That limitation is consistent with the
validated ThreadX task/queue architecture and is not evidence against the chain.

---

## 5. Gaps, alternatives and limitations

* **Alternative for the encoder stage:** `jpgEncode` may be entered from the `JPG_BK` dispatch
  handlers (`0x4016CC70`, `0x4016D940`, …) or through the `[obj+0x17C]` callback in `0x4016B0C4`.
  Both are testable in one bounded pass; neither is proven.
* **Alternative for "capture request":** `0x4015F728` may be a *capture status/print* helper rather
  than the request entry. Its many capture trace strings support the capture state-machine
  reading, but no request message/queue write was demonstrated.
* **Names:** only strings that the function itself loads (self-log) are treated as name evidence;
  `"ICAT0001.JPG"`, `"store init"`, `"captureTrigSensorSnap"`, etc. are debug text, not ABI names.
* **Indirect edges:** `blx ip` at `0x4016B12C` (callback `[obj+0x17C]`) and task/queue dispatch are
  not resolved. Function-pointer tables (`0x40D73350`) are data, not analyzed as code.
* **Sensor semantics:** `0x400D8538` writes mode/gain values and calls `0x400DAC38`; that the latter
  performs I²C/command-port register writes is **not** demonstrated.
* No UI/RAW/burst capability is inferred from `"Capability"`, `"snapRaw"`, `"MJPG"`, or mode
  strings.
* `cdspBootInit` sub-callees (`0x4009DF34`, `0x400FF9EC`, `0x400F8E38`, `0x400FCA6C`, `0x40101410`,
  `0x40101E24`) are listed but not characterized.

---

## 6. Proposed summary wording for the lead (not applied)

> **20. Camera-subsystem entrypoint map and a candidate still chain (T-024, bounded).**
> In the 2.00 main app (SHA-256 `80350bd2…`), `sysAppInit` (`0x40003498`) binds its init log names
> to the next `BL`: `"cdspBootInit"` (`0x40ADA797`, log at `0x400036C0`) → **`0x400D3ECC`**, which
> runs a CDSP boot/init sequence (`0x1000DC40`, `0x1001585C`, calls `0x4009DF34/0x400FF9EC/
> 0x400F8E38/0x400FCA6C/0x40101410/0x40101E24`). Ten camera entrypoints were identified with
> file/original offsets: capture control `0x4015F728` (`"captureTrigSensorSnap"` pool loaded at
> `0x4015FD74`), snapshot write request `0x4016B0C4`, snapshot exposure begin `0x400D8538`
> (`__sensorDoFuncSnapExpBegin`; calls `0x400DAC38`; logs mode/SnapPreGain), IMX283 register
> control `0x400D83A0`, exposure command-port writer `0x400D93EC`, JPEG encoder `0x4016D110`
> (`jpgEncode`), `"JPG_BK"` task/queue create `0x4016CF34` (called by `"SNAP_TASK_INIT"`
> `0x4016B660`), YUV→EXIF-JPEG writer `0x40169F14` (`snapYuv2ExifJpgWrite`; called by
> `0x4016B0C4`), and store init/fin `0x4016947C`/`0x40169AC8`. Edges demonstrated:
> `0x4016B660→0x4016CF34`, `0x4016B0C4→0x40169F14`, `0x40169AC8→0x4016947C`,
> `0x400D8538→0x400DAC38`. **Gaps:** capture-control→sensor edge, the `jpgEncode` caller, and
> writer→VFS are not demonstrated; no end-to-end capture claim. Names are provisional except where
> a function's own debug string supplies them.

---

## 7. Next smallest experiment (choose S1, file-output half)

One bounded pass (~10 functions) on **`0x4016B0C4` → `0x40169F14`**:

1. Decode the argument struct of `0x4016B0C4` (fields `+4/+8`, fifth arg on stack) and the
   `[obj+0x17C]` callback target (one xref/table pass).
2. Decompile/disassemble `0x40169F14` and its callees `0x401980A4`, `0x401A0EC4`, `0x4012C7C8/7D8`
   to find the call that reaches a VFS write (`0x40080534` fs_fic / `0x4006A4B4` fs_fif).
3. Disassemble the `0x40D73350` handlers (`0x4016CC70`, `0x4016D940`, `0x4016CB44`) to see which
   one calls `0x4016D110` — this closes or refutes the encode edge.

Success = one demonstrated encode→write→file edge; failure = documented indirect edge and a
narrower question. No extraction or execution required.

---

## 8. Reproduction

```
python3 scripts/disassembly/t024_scan.py      # bounded string + pool-xref scan (caps output)
# targeted disassembly windows quoted above were produced with Capstone 5.0.7, Python 3.14.6
```

Script: `scripts/disassembly/t024_scan.py`, SHA-256
`fb802beaa11e6bb0885950a85529b019fe6699e935d2669710dbc5acf9c2c5de`.
Inputs re-hashed inside the script (exits 2 on mismatch). No REA session was opened; no Ghidra
database was created or modified; T-020 and all historical/shared files were left untouched.
