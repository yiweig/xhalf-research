# T-431 — SetupMenu confirm screen + cancel path census (executed-code basis)

**Task:** T-431 (Linear `XHF-678`, team XHF). **Role:** `disassembly-analyst`.
**Date:** 2026-12-15. **Mode:** offline, read-only, static, Tier 0. No firmware
execution, no new extraction, no build, no camera/USB/flash work, no Linear/Notion
writes, no firmware bytes committed. `firmware/extracted/2.00/main-app_*.bin` was
opened read-only (hash-verified via `xhalf.load_slice("app")`).

## 0. Verdicts (per owner question)

| Q | Claim | Verdict | Grade |
|---|---|---|---|
| **1** | After verify-pass + version-pass on the SetupMenu version-up path (`0x40498E08` state body), a screen state exists that follows the pass, and its cancel/back path is executable code | **PASS** — state 1 pass sets eStage=2 and draws `VerMsgDrawer 0x4058E69C`; OK at eStage=2 re-checks version and draws eStage=3 `PowerMsgDrawer 0x4058E990`; OK at eStage=3 is the install trigger. The Creator's OK/Cancel/Return virtual-key dialog is created once at eStage=1 and is not cleared on the pass path/drawers. Cancel (or Return) at eStage=2 or 3 posts `0xF1000035` → back-key handler `0x40498D78` → posts `0xF6000033` → `MSG_UI_SETUP_UPGRADE_CANCEL 0x40498CD8` → eStage=6 `CancelDrawer 0x4058F9FC`; handler returns 1 at `0x404992E8`. | **CONFIRMED** |
| **2** | Cancel is provably write-free (no flash/NAND erase/write, no CardUpdate/ISP engine, no RTC writes, nothing outside RAM + staged `H:\FW_TEMP.DAT`); staged-file fate exact; power-off clean | **PASS for the post-verify confirm-state cancel (eStage 2 or 3):** the executed closure contains **none** of the engine/NAND/RTC/file-write primitives; the only storage-class calls are read-only resource loads (`A:\RO_RES\...PNG`, open mode 0x10, vfsRead). `H:\FW_TEMP.DAT` is **left on the card, unchanged/undeleted** (no unlink/delete/copy/write call and zero `H:\FW_TEMP.DAT` literal users in the closure). State after cancel is eStage=6, no engine/verify call pending; power-off is clean on the APP state machine. **DIVERGENCE (must be carried to the owner):** the *stage-1* (pre-verify, eStage=1) Cancel/Return path calls `0x40452664`, whose closure **does** reach `B:\USER_RES\*.BIN` write functions (`vfsWrite`/uiDataSave/OpenPara) under a dirty-checksum condition. See §4.4. If the owner's "CANCEL on the confirm screen" is executed at eStage=2/3 (after verify+version pass, as the directive says), the stop condition does **not** fire; if the owner cancels at the eStage=1 screen instead, the cancel path is NOT storage-write-free. | **CONFIRMED** (eStage 2/3 path); stage-1 divergence reported below |
| **3** | Between verify-pass and the confirm screen, nothing commits (no pre-confirm erase, no staging write outside `H:\FW_TEMP.DAT`, no partial-commit call) | **PASS** — interval is UI/state-only: version gate `0x40485F08` (read-only file parse + RAM state), RAM stage updates, and the stage-2/3/4 drawer draws (read-only icon loads). The first commit-class call is `0x404990E0 bl 0x40485D00` in the stage-3 OK handler (`state 3`, before it only sets eStage=4 and draws `ProcessDrawer 0x4058EBD0`). | **CONFIRMED** |

**Stop-condition statement:** the owner's stop condition targets the cancel path of
the *confirm screen after verify-pass + version-pass*. That path (eStage=2 or 3) is
provably storage/flash/RTC-write-free on the held APP slice, so the stop condition
does not fire **for that path**. The stage-1 Cancel/Return divergence (§4.4) is a
new, sharply-scoped fact the lead must put in front of the owner before the dry-run
plan: the initial (pre-verify) screen's Cancel is **not** write-free. The dry-run
procedure must press **OK** at the initial screen (to run copy+verify+version) and
only press **CANCEL** on the post-verify screen.

---

## 1. Provenance, script, method

| Input | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` — 14,910,464 B (`0xE38400`); SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`; `xhalf.load_slice("app")` hash/size-verified before decode |
| Mapping | `VA = 0x40000000 + slice_offset` (**PROVISIONAL** link mapping; physical load address UNKNOWN). Stock-container source-file offset = `0x08FE3D20 + slice_offset` (APP part base carried from T-339/T-404; used for reference only). All ranges end-exclusive `[start,end)`. |
| Task script | `scripts/disassembly/t431_cancel_census.py` — SHA-256 `e762da24d3f2480af85c4a48f69263e881d3fbabaca94d41eb9231c8fae8b3ac` |
| Run | `.venv/bin/python3 scripts/disassembly/t431_cancel_census.py` → **41/41 PASS, exit 0** (stdout SHA-256 `5f490d9295d1c419da636799858d1fbc69c0f3fddb4381d55c0c9c31be642075`); `--self-test` → **49/49 PASS (8/8 byte mutants caught), exit 0** (stdout SHA-256 `bf5b622df05b10412a09e6f310669f9ec07336e5278dab00b629da67c536472b`); two consecutive runs of each are byte-identical |
| Tooling | Python 3.14 (`xhalf` for slice hash only); **own** A32 branch/literal decoders (any-cond B/BL/BLX-imm incl. `cond=0xF`, LDR-literal, MOVW/MOVT not needed) and Thumb-2 2-byte-aligned BL/BLX-imm scanner; **Capstone 5.0.7** as a second instruction-shape decoder inside the CFG walker; raw critical words and branch targets are asserted in the script |

Key location table (all ranges end-exclusive; `slice_off = VA − 0x40000000`;
`source_off = 0x08FE3D20 + slice_off`; 0x08FE3D20 is the APP part base in the
stock container, carried from T-339/T-404):

| Region | VA range | slice offset | stock source offset |
|---|---|---|---|
| `SetupMenuVersionUpHandler` | `[0x40498A3C, 0x404992EC)` | `[0x00498A3C, 0x004992EC)` | `[0x0947C75C, 0x0947D00C)` |
| Creator `SetupMenuVersionUpCreator` | entry `0x4048680C` | `0x0048680C` | `0x0946A52C` |
| Dialog builder `0x40486608` | entry `0x40486608` | `0x00486608` | `0x0946A328` |
| OK / Cancel / Return callbacks | `0x404799E0` / `0x40479A34` / `0x4047CDEC` | `0x004799E0`/`0x00479A34`/`0x0047CDEC` | `0x0945D700`/`0x0945D754`/`0x09460B0C` |
| Drawer dispatcher `0x4047B580` | `[0x4047B580, 0x4047B660)` | `[0x0047B580, 0x0047B660)` | `[0x0945F2A0, 0x0945F380)` |
| Version gate `0x40485F08` | `[0x40485F08, 0x404862C8)` | `[0x00485F08, 0x004862C8)` | `[0x09469C28, 0x09469FE8)` |
| Stage-2 / 3 / 4 drawers | `0x4058E69C` / `0x4058E990` / `0x4058EBD0` | `0x0058E69C`/`0x0058E990`/`0x0058EBD0` | `0x095723BC`/`0x095726B0`/`0x095728F0` |
| CancelDrawer `0x4058F9FC` | `[0x4058F9FC, 0x4058FBC4)` | `[0x0058F9FC, 0x0058FBC4)` | `[0x0957371C, 0x095738E4)` |
| Stage-1 menu-close `0x40452664` | entry `0x40452664` | `0x00452664` | `0x09436384` |
| `0x40451084` (UI-para dispatch) | entry `0x40451084` | `0x00451084` | `0x09434DA4` |

Method: (i) verify hash, (ii) assert raw words/branch targets at every cited
instruction, (iii) CFG walk from the executed roots (A32 with any-cond calls, switch
tables resolved explicitly), (iv) whole-slice direct-branch scan for forbidden
targets using the any-cond/aligned/Thumb/BLX-imm technique from `tests/t428-verify.py`,
(v) closure vs. forbidden write-target universe, (vi) byte-mutant self-test.
**Strings/dialog text are NOT used as evidence** (only logging format strings are
quoted to identify branches); every causal claim rests on the instruction words and
the call/control-flow graph. The one external fact carried is the APP slice base
container offset `0x08FE3D20` (T-339/T-404).

---

## 2. State machine mapping (SetupMenu version-up item)

### 2.1 Objects and pointer resolution (executed-code basis)

| Object | Address | Evidence |
|---|---|---|
| Item descriptor (current screen `S` = `[0x413B5B94]`) | `0x413B874C` = `0x413B7828 + 0xF24` = `sl 0x413B85C4 + 0x188` | `SetupMenuBasicInit` `0x4048AD24..0x4048AD4C`; `0x40450CC0(desc)` zeroes 0x34 B; stores — raw words asserted (B13) |
| descriptor `+0x1c` → Creator | `0x4048680C` (`SetupMenuVersionUpCreator`) | pool `0x4048B098`, stored `0x4048AD2C str r2,[r4,#0xF40]` (`desc+0x1c`) |
| descriptor `+0x20` → Drawer (used as `[S+0x20]`) | `0x4047B580` (`SetupMenuVersionUpDrawer` dispatcher) | pool `0x4048B09C`, stored `0x4048AD38 str r2,[r4,#0xF44]` |
| descriptor `+0x24` → Handler (event entry) | `0x40498A3C` (`SetupMenuVersionUpHandler`) | pool `0x4048B0A0`, stored `0x4048AD44 str r2,[r4,#0xF48]` |
| `[S+0x28]` → param descriptor | `0x413B8888` (`sb=0x413B86E4 + 0x1A4`) | `0x4048AD48/4C` |
| `[0x413B8888+4]` → state/context `ctx` | `0x413B786D` = `0x413B7828 + 0x45` | Creator `0x404868C4/8C8`: `[S+8]=0`, `[r2+4]=0x413B786D`; handler `0x40498A44..54`: `r4=[ [S+0x28]+4 ]` |
| `ctx` bytes (handler `r4`) | `[ctx+0] = 0x413B7828+0x45` = **ePreStg**; `[ctx+1] = +0x46` = **eStage**; `[ctx+2] = +0x47` = **Err**; `+3..5` CurrVer, `+7..9` NewVer, `+0xB`/`+0x13` version strings | Creator stores `0x40486834/38/54/58/5C`; handler/version gate stores; logs "ePreStg:%d, Stg:%d, Err:%d" |

`[S+8]` (dynamic RAM) is the screen's selection/curItem word (logged as `curItem:%u`
at `0x40498E18`, and tested as `==1` by states 1/2/3). The Creator sets it to 0;
the OK key callback sets it to 1; Cancel sets it to 0.

### 2.2 Event dispatch in `SetupMenuVersionUpHandler` (entry `0x40498A3C`, body `0x40498A40..0x404992EC`)

| Event | Route (all raw targets asserted) | Handler branch |
|---|---|---|
| `0xF0000007` | `0x40498AB0 cmp r5,#0xF0000007; 0x40498AB4 beq` | `0x40498E08` (state body, jumps on eStage) |
| `0xF1000036` | pool `0x40499308`; `0x40498B18/1C beq` | `0x40498E08` |
| `0xF1000035` | pool `0x404992F8`; `0x40498AC8/ACC beq` | `0x40498D78` (**MSG_UI_BACK_KEY / cancel-back**) |
| `0xF6000032` | pool `0x40499310`; `0x40498B34/B38` | `0x40498B74` (MSG_UI_SETUP_UPGRADE_FW_FAIL) |
| `0xF6000033` | pool `0x40499328`; `0x40498B40/B44` | `0x40498CD8` (**MSG_UI_SETUP_UPGRADE_CANCEL**) |
| `0xF6000001` | pool `0x4049930C`; `0x40498B50..` | `0x40498B50`: calls `[S+0x1c]` (Creator) then draw `[S+0x20]` |
| `0xF6000002` | pool `0x40499304`; `0x40498BC8..` | redraw `[S+0x20]` |
| `0xF0000003` / `0xF0000004` | `0x40498D1C` / `0x40498D48` | direction keys: call `0x40452898(±1,1)` unless eStage ∈ {4,5,6,8} |
| `0xF000000F` | `0x404992C0` | if eStage≠4 posts `0xF2000080` |
| `0xF0000012` / `0xF0000032` | `0x404991E0` | only for (ePreStg=0,eStage=1) or (ePreStg=1,eStage=8): clears Err/+0x926, UI/LED sequence, posts same event, `0x40492EA4` |

The **state body `0x40498E08`** logs `curItem=[S+8], eStage=[ctx+1]`, then switches
on `eStage-1` via `0x40498E2C ldrls pc,[pc,r2,lsl #2]`; table at
`0x40498E34..0x40498E44` (asserted B9):

| eStage | State body | Behavior |
|---|---|---|
| **1** | `0x40498E48` | requires `[S+8]==1` (else `0x40498DE8` bl `0x40452664`). Calls: `0x40486468(1,1)` (APP_BusyWindow draw), `0x40123C30(0)`, `0x404862C8(D:\FPUPDATE.DAT,ctx,0xF)` (SkipFWCheck env/stat), `0x404721AC(0xB4)` (View_RamDiskCreate/WaitForPTPAcquiringDataOver wait), `0x401316B8(D:→H:)` (vfsFileCopy), `0x40583FC0(H:)` (verify), log `0x40004064`, then on r0(verify)==0 `0x40485F08(H:,ctx,0x2F)` (version gate). **Pass (r6==0)** → `0x40498F64..88`: `[0x413B7828+0x926]=0`, `eStage=2`, `[S+8]=0`, draw `[S+0x20]`, return 1. |
| **2** | `0x40499024` | requires `[S+8]==1` else posts `0xF6000033` (cancel) at `0x40498E00`. Calls `0x40123C30(0)`, `0x40485F08(H:,ctx,0x2F)` again. Pass → `+0x926=0`, `eStage=3`, `[S+8]=0`, draw `[S+0x20]`, return 1. Fail → `+0x926=1`, `ePreStg=2`, posts `0xF6000032`. |
| **3** | `0x404990A8` | requires `[S+8]==1` else posts `0xF6000033`. Sets `eStage=4` (`0x404990C0`), draws `[S+0x20]`, then **`0x404990E0 bl 0x40485D00(H:\FW_TEMP.DAT, 0x4047B670)`** (~`Setup_FwUpgradeProcess` → `0x405ADE18`; the install/commit boundary). r0==0 → sleep, eStage=5, draw Done, "Upgrade done. wait PWR key" loop; r0≠0 → eStage=8 fail UI. |
| **4** | `0x404992E0` | return 1 (no-op) |
| **5** | `0x404991C4` | if byte `[0x40E7AB71]==0` sets `[0x40E7AB74+8]=0x000C0090`; return 1 |
| other (incl. 6,7,8) | `0x40498E30` | return 1 (`0x404992E0`) |

**Fail branches inside state 1:**
- verify r7≠0, r7≠2 → `0x40498F00` logs `BrokenFW!` (pool `0x40499340` → `0x40BAC764`), sets `Err=4` (`0x40498F14`) and `eStage=8` (`0x40498F34`); then `0x40499010..0x40499020`: `[+0x926]=1`, `ePreStg=1` (`0x4049901C`), then `0x404990A0 ldr r0,=0xF6000032; 0x404990A4 b 0x404992D0` → posts `0xF6000032`.
- verify r7==2 → `0x40498EE4 BtTimeout!`; copy/parse fail → `0x40498F1C Copy Failed!`.
- version gate fail (`0x40485F08` returns 1; e.g. OlderVer sets Err=5/eStage=8 inside `0x40485F08` at `0x4048624C/58/5C`) → `0x40498F8C..0x4049901C` → `ePreStg=1`, posts `0xF6000032`.

### 2.3 Screen creation and key handling

- **Creator `0x4048680C`** (called when the item is created, before any verify):
  sets `ePreStg=0`, `eStage=1`, `ctx+3..5=(2,0,6)`, version string, calls
  **`0x40486608`** which builds the three on-screen virtual keys via `0x404A9DEC`
  (alloc entry) + `0x404A9E0C` (entry) + `0x404AA1C0` (register callbacks at slots
  0 and 3), then stores `[S+8]=0`, `[S+0x28]+4=ctx`, and calls `[S+0x20]` (drawer).
  Script checks B2/B3/B13.
- **Dialog callbacks (table `0x40486800/04/08` = `0x4047CDEC / 0x40479A34 / 0x404799E0`):**
  - **OK `0x404799E0`**: log, `0x4044B668` (→ OSD refresh `0x401FD800`), `[S+8]=1` (`0x40479A04`), `0x404C06B8(0xA)`, posts **`0xF1000036`** (`0x40479A20`).
  - **Cancel `0x40479A34`**: log, `0x4044B668`, `[S+8]=0` (`0x40479A58`), `0x404C06B8(0xA)`, posts **`0xF1000035`** (`0x40479A78`).
  - **Return `0x4047CDEC`**: log, `0x4043C7F8(2)`, sleep `0x4006A074(3,0x3C)`, `0x4043C7F8(0)`, posts **`0xF1000035`** (`0x4047CE2C`).
- **`0x404C06B8(0xA,0)`** → `0x404C04D4` (`MainLcdBtn_CancelOk_Draw`) switch on
  `eMenu=0xA` via table at `0x404C0510` → `0x404C05D8` → `0x4058E314` (small OSD
  draw; no storage I/O). Switch resolution is explicit (C4/E6 family).
- **Drawer dispatcher `0x4047B580`** (`SetupMenuVersionUpDrawer`): calls
  `0x405ACB88` (screen prep + `A:\RO_RES\PNG\ICON_SUB\FUNCTION\ICO_SUB_FUNCTION_CLOSE_NORMAL.PNG`
  read-only draw), logs, then switches on `eStage-2` via table `0x4047B604..0x4047B61C`
  (`0x4047B5FC ldrls pc,[pc,r3,lsl #2]`), then tails `0x401FD800` (OSD refresh).

| eStage | index | drawer target |
|---|---|---|
| 1 (and 7/default) | default / idx5 | `0x4058E380` `SetupMenuVerUpInitDrawer` |
| **2** | idx0 | **`0x4058E69C` `SetupMenuVerUpVerMsgDrawer`** (screen shown after verify+version pass; formats `: %X.%02X -> %X.%02X`) |
| **3** | idx1 | **`0x4058E990` `SetupMenuVerUpPowerMsgDrawer`** (shown after OK at eStage=2) |
| 4 | idx2 | `0x4058EBD0` `SetupMenuVerUpProcessDrawer` (drawn immediately before commit call) |
| 5 | idx3 | `0x4058EFCC` `SetupMenuVerUpDoneDrawer` |
| **6** | idx4 | **`0x4058F9FC` `SetupMenuVerUpCancelDrawer`** |
| 8 | idx6 | `0x4058F254` `SetupMenuVerUpFailDrawer` |

### 2.4 Cancel/back path from the post-verify confirm state (eStage 2 or 3)

1. **Cancel `0x40479A34`** or **Return `0x4047CDEC`** → posts `0xF1000035` (event post `0x4006F330`).
2. Handler event dispatch → **`0x40498D78`** (`MSG_UI_BACK_KEY`): logs; reads `ePreStg=byte[0]` (`0x40498D94`) and `eStage=byte[1]` (`0x40498DA0`).
   - `ePreStg==0 && eStage!=1` → `0x40498DF0`: if `eStage−4 ≤ 2` (4/5/6) return 1; else `0x40498E00`: `ldr r0,=0xF6000033`; `0x40498E04 b 0x404992D0` → **posts `0xF6000033`** via `0x4006F330`; return 1 at `0x404992E0`.
   - `ePreStg==0 && eStage==1` → `0x40498DE8 bl 0x40452664` (menu-close — the **stage-1 divergence**, §4.4).
   - `ePreStg==1` branch `0x40498DB0`: for Err ∈ {2,3,7,8} clears ctx bytes + `0x401FD014` + `0x40452664`; Err ∈ {4,5,6} returns 1 no-op (so the BrokenFW Err=4 back-key is a no-op in this handler).
3. Event **`0xF6000033`** dispatch → **`0x40498CD8`** (`MSG_UI_SETUP_UPGRADE_CANCEL`):
   - logs `MSG_UI_SETUP_UPGRADE_CANCEL, ePreStg:%d, Stg:%d, Err:%d`;
   - `0x40498CF8 bl 0x40123C30(0)` (clears RAM fields `0x40E7A2A4+0x8f0/0x908/0x90c` and possibly `0x40D70C7C+0xb` — RAM only);
   - `0x40498CFC..0x40498D08`: `[0x40E7AB74+8]=0`, `[+0xC]=0`;
   - `0x40498D0C bl 0x4047E928` (clears the touch-key table: `0x404AB454`, `0x404A9CF0`, `0x404AB304`);
   - `0x40498D10/14`: **`eStage=6`**;
   - `0x40498D18 b 0x40498BC8` → draw via `[S+0x20]` at `0x4049908C blx ip` (indirect resolved: `[S+0x20]=0x4047B580`; eStage=6 → `0x4047B650 bl 0x4058F9FC` `CancelDrawer`, then `0x4047B65C b 0x401FD800`);
   - `0x40499090 b 0x404992E0` → **returns r0=1 at `0x404992E8` (`pop {r4,r5,r6,r7,pc}`)**.
4. State stays at **eStage=6**; handler remains `SetupMenuVersionUpHandler`. At eStage=6
   the state-body jump table takes default `0x40498E30` → return 1; back key
   (`0x40498D78`→`0x40498DF0`, eStage 6 in {4,5,6}) returns 1; direction keys return 1;
   `0xF6000001` would re-invoke the Creator (`[S+0x1c]`); `0xF000000F` posts `0xF2000080`;
   `0xF0000012/32` condition fails (returns 1). No further code path in this handler
   reaches the install call `0x40485D00` from eStage=6.
5. `0x40485D00` (install wrapper) whole-slice callers (any-cond/Thumb/BLX-imm scan, D6):
   **only `0x40486BE0` (WiFi-OTA path `FUN_404869CC`) and `0x404990E0` (state 3 OK)**.

---

## 3. Q1 — confirm screen existence and cancel path (BASIS)

**CONFIRMED.** Key executed-code facts (all script-asserted; checks B1–B14, C1–C6):

- Creator `0x4048680C` establishes eStage=1 and the OK/Cancel/Return dialog
  (`0x40486608`). **Not** the post-verify screen.
- Verify is `0x40498EA8 bl 0x40583FC0` on **`H:\FW_TEMP.DAT`** after
  `0x40498E98 bl 0x401316B8` copied `D:\FPUPDATE.DAT → H:\FW_TEMP.DAT`
  (pools `0x40499330`/`0x40499334` dereferenced to bytes).
- **Version compare** is `0x40498ED0 bl 0x40485F08` (args: `r0=H:\FW_TEMP.DAT`,
  `r1=ctx`, `r2=0x2F`) only when verify returned 0 (`0x40498EBC/EC0` branch).
  On r6==0 the pass path `0x40498F64..0x40498F88` sets `eStage=2`, `[S+8]=0`,
  clears `[0x413B7828+0x926]`, and calls `[S+0x20]` → `0x4047B580` → idx0 →
  `0x4058E69C` (`VerMsgDrawer`) — **this is the screen/state that follows the
  verify+version pass**.
- The same OK/Cancel/Return keys remain registered: the pass block and the
  stage-2/3 drawer closures contain **none** of the key-clear/reset calls
  `0x4047E928 / 0x404A9CF0 / 0x404AB454 / 0x404AB304` (C3). (Only the Creator's
  dialog builder `0x40486608` calls them at key creation.)
- Pressing **OK** on eStage=2 (`0xF1000036`/`0xF0000007` with `[S+8]==1`) enters
  state 2 `0x40499024`, runs the version gate a second time (`0x40499048`), sets
  `eStage=3` and draws `0x4058E990` (`PowerMsgDrawer`). Pressing **OK** on
  eStage=3 enters state 3 `0x404990A8`, sets `eStage=4`, draws `0x4058EBD0`
  (`ProcessDrawer`), and only then calls `0x404990E0 bl 0x40485D00` (install).
- Pressing **Cancel** (or **Return**) on eStage=2 or 3 executes the chain in
  §2.4: `0xF1000035` → `0x40498D78` (ePreStg=0, eStage≠1 → `0x40498DF0` →
  `0x40498E00`) → `0xF6000033` → `0x40498CD8` → `0x4047E928` + `eStage=6` +
  `0x4047B580`/`0x4058F9FC` CancelDrawer; returns r0=1 at `0x404992E8`.
  `0x40498D78`'s `bl 0x40452664` at `0x40498DE8` is **not** on this path (it is
  reached only from `ePreStg=0 && eStage==1` or the Err∈{2,3,7,8} clear branch).

**Note on the "confirm screen" wording.** The code has no fresh confirm dialog
created after verify; the Creator's OK/Cancel/Return dialog persists across
eStage 1→2→3, and the screen drawn immediately after verify+version pass is
eStage=2 (`0x4058E69C`), with eStage=3 (`0x4058E990`) one OK press further. Both
post-verify states route Cancel to the same write-free cancel branch. The
eStage=1 screen (before verify) is the one whose Cancel uses `0x40452664`
(§4.4). Also carried context (T-395): the VerMsg drawer formats only major/minor
bytes (`: %X.%02X -> %X.%02X`), so it displays `2.00 -> 2.00` for the 2.00.07
candidate; dialog text was not relied on for any verdict here.

---

## 4. Q2 — cancel write-freedom, staged file fate, power-off state

### 4.1 Executed cancel closure and forbidden-target census

Post-verify cancel closure roots (precise executed functions; resolved indirect
edges included: `[S+0x20]`→`0x4047B580`, `0x404C04D4` switch eMenu=0xA→`0x4058E314`,
`0x400BBF50` sel=0x16→`0x400BC404`):
`{0x40479A34, 0x4047CDEC, 0x40498CD8, 0x4047B580, 0x4058F9FC, 0x405ACB88,
0x4047E928, 0x4058E314}` (plus the handler dispatch/log/return code and event
posts `0x4006F330`/`0x40004064`).

**Forbidden write-class target universe checked (all addresses asserted):**
- CardUpdate/ISP engine: `0x405ADE18`, `0x405AEDAC`, `0x405ADE54`, `0x405F9678`,
  `0x405F9B04`, `0x405EFDDC`, `0x405F8FDC`, `0x405F94B4`, `0x405F94C0`,
  `0x405F9794`, `0x405F99F4`, `0x40485D00`.
- NAND: `0x400CDE5C` (nandWrite), `0x400CE300`, `0x400CE594`, `0x400CD750`.
- RTC: `0x40057484` (mailbox write), `0x400283F0`, `0x40028124`, `0x40041550`,
  `0x400576FC`.
- File write/delete/copy: `0x40010330` (vfsWrite), `0x401408E8`, `0x40140948`
  (unlink), `0x40010BE4` (vfsFDel), `0x40010C24`, `0x401316B8`/`0x40011838`
  (vfsFileCopy), `0x4015B840`/`0x4015B928`/`0x4015B92C`/`0x4015B3F8`
  (uiDataSave/Recover), `0x401279F4`/`0x40127AFC`/`0x40127D00`/`0x401276C4`/
  `0x40127830` (OpenPara/ViewModePara/SetupPara/PlaybackPara B:\USER_RES writes),
  `0x40127644` (fsFifSaveAll).

**Result (D1/D2):** none of these targets is in the cancel closure, and the
whole-slice any-cond A32 + Thumb-2 2-aligned BL/BLX-imm scan finds **zero**
direct branch sites to any of them inside the cancel executed instruction set.
(The scanner's sanity is checked: it finds 32 RTC-write callers, 161 vfsWrite
callers, 3 engine-builder callers elsewhere in the slice — F3.)

**Only storage-class calls in the cancel closure (D3/D4):**
`0x4013F4AC` (vfs open), `0x4013F500` (size), `0x4013F598` (read API),
`0x4013F604` (close), `0x401FF348` (PNG icon draw), `0x402AC78C` + `0x402A8BE4`
(lodepng load/read helper). `0x402A8BE4` opens both times with `r1=0x10` (read;
words `0x402A8BF4`/`0x402A8C50 = E3A01010`) and fills a malloc buffer via
`0x4013F598`; **`0x4013F598` is a read API** (its fallback tail branch goes to
vfsRead `0x400102D4`; its high-nibble/cached branches go to read-side helpers
`0x40080744`/`0x4006AD80`; the write counterpart `0x401408E8` tail-branches to
vfsWrite `0x40010330`, with distinct cached writer `0x4006AE08`). The two icons are
`A:\RO_RES\PNG\ICON_MAIN\ICO_MAIN_FWUP_WARNING_B.PNG` (CancelDrawer
`0x4058FB18`) and `A:\RO_RES\PNG\ICON_SUB\FUNCTION\ICO_SUB_FUNCTION_CLOSE_NORMAL.PNG`
(close-button draw `0x405ACB88` tail). Other effects are RAM/OSD/key-table/LED
drawing only (e.g. `0x40123C30` writes RAM flags; `0x4047E928` clears the
RAM touch-key table; `0x4006F330` posts the internal UI event).

**Correction to T-409's label:** T-409 called `0x4013F598` "fwrite"; the
executed-code shape here is read-only (used by lodepng after an open mode 0x10
and by `0x405AE61C`/`0x405AE6E4` with mode 0x10: `bl 0x4013F598` to fill a
buffer). The write API in this codebase is `0x401408E8` → vfsWrite `0x40010330`.

### 4.2 Staged file `H:\FW_TEMP.DAT` fate (from the code)

- The string VA `0x40BAC252` (`H:\FW_TEMP.DAT`) has **13** whole-slice LDR-literal
  users: `0x4048A648`, `0x40498E8C`, `0x40498EA4`, `0x40498EC4`, `0x40499044`,
  `0x404990D8`, and 7 in the boot/offer staging function (`0x405AE04C`..`0x405AE2D0`).
  **None** is in the post-verify cancel closure (D5).
- `D:\FPUPDATE.DAT` (`0x40BAC716`) has 3 users: `0x40498E6C`, `0x40498E94`, `0x405AE054`.
- The cancel closure contains no unlink/delete (`0x40140948`/`0x40010BE4`), no
  `vfsFileCopy` (`0x401316B8`/`0x40011838`), no `vfsWrite` (`0x40010330`/`0x401408E8`)
  and no `H:\FW_TEMP.DAT` string reference.

**Conclusion: cancel leaves the already-staged `H:\FW_TEMP.DAT` on the card — it
is neither deleted nor rewritten.** (APP-side census; the Linux AbilityWiFi
verifier that ran earlier in state 1 opens `/media/diskh/FW_TEMP.DAT` with
`fopen(...,"r")` and has no unlink in the mapped verify path — T-405/T-428/T-429
carried, not re-censused here.)

### 4.3 Camera state after cancel / power-off

- Handler state: `eStage=6` (`CancelDrawer`), `ePreStg=0`; `[S+8]=0` (set by
  Cancel cb); `[0x40E7AB74+8]=0`, `[+0xC]=0`; touch-key table cleared by
  `0x4047E928`; screen drawn by `0x4058F9FC`; handler returns r0=1 at `0x404992E8`.
- **No armed state / pending engine work:** the cancel closure calls no
  engine/verify/commit wrapper (`0x405ADE18`, `0x405AEDAC`, `0x405EFDDC`,
  `0x40485D00`, `0x40583FC0`, `0x404CA1DC` all absent; D1/F1). The only event
  posted by the cancel chain is the internal UI event `0xF6000033`, which is
  consumed by `0x40498CD8` to draw `CancelDrawer`. `0x40485D00` is globally called
  only from the state-3 OK handler (`0x404990E0`) and the unrelated WiFi-OTA path
  (`0x40486BE0`) (D6).
- **Power-off clean:** on the held APP execution, power-off clears the RAM state
  (`eStage=6`, key table, UI flags); there is no flash/NAND/RTC write and no
  queued engine call to flush. (Power-off hardware/shutdown path itself is not
  part of this census.)
- At eStage=6 the state-body jump table has no stage-6 entry (default `0x40498E30`
  → return 1); back key at eStage 6 is in the {4,5,6} early-return set; direction
  keys return 1. If some other event arrives: `0xF6000001` re-invokes Creator
  (`[S+0x1c]`), `0xF000000F` posts `0xF2000080` (the handler of `0xF2000080` is
  outside this census — blind spot).

### 4.4 DIVERGENCE — the stage-1 (pre-verify) Cancel/Return path is NOT write-free

This is the owner's requested precise divergence report. It is **not** the
post-verify confirm-state cancel path, but the same Cancel/Return virtual keys
are active at eStage=1 (before verify):

- Exactly the same Cancel cb `0x40479A34` (or Return `0x4047CDEC`) posts
  `0xF1000035`. At `ePreStg=0, eStage=1`, the handler takes **`0x40498DA8` not
  taken → `0x40498DAC` → `0x40498DE8 bl 0x40452664`** (menu-close), not the
  `0x40498DF0` cancel-event branch (B11/C6 asserts both targets).
- `0x40452664` calls `0x40451084` (plus `0x40451CB4`, `0x40123160`, `0x401FE838`,
  `0x40451258`, and an indirect draw callback via the `0x413B5B8C` screen state).
  `0x40451084` switches on `[0x40E65950+0x1008]` and for
  the non-0x3000/0x10a0/0xc000 mode calls `0x40127AFC`, `0x401279F4`,
  `0x40127644` (and `0x40127D00`/`0x401276C4` in the other dispatch arms).
- Those parameter helpers (**OpenPara `0x401279F4`**, ViewModePara `0x40127AFC`,
  SetupPara `0x40127D00`, PlaybackPara `0x401276C4`, PlaybackPara create
  `0x40127830`) compare a checksum via `0x401275C0`; on "dirty" mismatch they
  call `0x4015B928`/`0x4015B92C` (`uiDataSave`/`uiDataCreate`, also
  `0x4015B3F8` backup copy and `0x401316B8` `A:\RO_RES\BK_UI.BIN →
  B:\USER_RES\UIDATA.BIN`), which open with mode `0x20`/`0x4` and write via
  **`0x401408E8 → vfsWrite 0x40010330`**. Target files are
  `B:\USER_RES\UIOPEN.BIN` / `UIVIEW.BIN` / `UISETUPO.BIN` / `UIPLAYBZ.BIN` /
  `UIDATA.BIN` (B: is the FAT16 USER_RES volume, T-041/T-237 — not the SD card).
- **Script proof (D8):** `closure(0x40452664, 0x40451084)` contains
  `0x40010330`, `0x401408E8`, `0x4015B840`, `0x401279F4`; the post-verify cancel
  closure contains none of them.
- **Consequence for the dry-run:** if the owner presses **Cancel** at the
  eStage=1 (initial, pre-verify) screen, the path is *conditionally* not
  write-free (UI-parameter save to B:\USER_RES, not flash/engine). It must press
  **OK** at eStage=1 to start copy+verify+version, reach eStage=2 (or 3), and
  press **Cancel** only there. The owner's stop condition ("if cancel is not
  provably write-free: STOP") is therefore satisfied for the specified post-
  verify confirm-screen cancel, but the lead should report this stage-1
  divergence to the owner before the plan is finalized, because the same Cancel
  key is present one screen earlier.

---

## 5. Q3 — interval between verify-pass and confirm screen (BASIS)

**Interval definition (executed code):** from verify `0x40583FC0` returning 0 at
`0x40498EAC`, through `0x40498EB8` log, version gate `0x40498ED0 bl 0x40485F08`
(and its RTOS/FS callees), pass block `0x40498F64..0x40498F88` (state 1), stage-2
drawer `0x4058E69C`, state-2 handler `0x40499024..0x4049908C` (second version gate
`0x40499048` + stage-3 drawer `0x4058E990`), and state-3 handler up to the draw at
`0x404990D4` (which sets eStage=4 and draws `0x4058EBD0`); the commit boundary is
`0x404990E0 bl 0x40485D00`.

- **Interval closures (E1/E2):** `0x40485F08`, `0x4058E69C`, `0x4058E990`,
  `0x4058EBD0` contain **zero** of the forbidden write-class targets. Their only
  storage-class calls are read-only: `0x401316BC` (stat/exists via `0x405AE5F4`),
  `0x4013F4AC`/`0x4013F500`/`0x4013F598`/`0x4013F604` (open mode 0x10 / size /
  read / close for PNG icons and the `H:\FW_TEMP.DAT` version parse),
  `0x402A8BE4`/`0x402AC78C` (lodepng). No vfsWrite/vfsFileCopy/unlink, no engine,
  no NAND, no RTC call.
- **Version gate `0x40485F08`:** called with `r2=0x2F` at both `0x40498ED0` and
  `0x40499048` (`0x40498ECC`/`0x40499040 = E3A0202F`). Tests: high-temp, battery,
  card, `r5&8` → `0x405AE5F4` (stat `0x401316BC`), `r5&0x10` → `0x405AE61C` (bit
  clear in 0x2F, skipped; it also opens mode 0x10 read-only at `0x405AE63C`),
  model check, then parser `0x405AE6E4` (opens `H:\FW_TEMP.DAT` with mode 0x10 at
  `0x405AE724`, reads 0x20 header + 0x1EFF bytes via `0x4013F598`, parses
  `FFSD_BRN:KC36D10` / version, writes only RAM globals `0x413E1440..`), then the
  numeric compare (`0x404861F8..0x4048622C`; OK returns 0, OlderVer returns 1 and
  sets Err=5/eStage=8).
- **Handler stores in the interval (E5):** only RAM state writes —
  `0x40498F6C strb 0,[0x413B7828+0x926]`; `0x40498F74 strb 2,[ctx+1] (eStage=2)`;
  `0x40498F80 [S+8]=0`; state 2: `0x40499064` `+0x926=0`, `0x40499068 eStage=3`,
  `0x40499084 [S+8]=0`; state 3 pre-commit: `0x404990BC/0x404990C0 eStage=4` then
  draw. No staging write outside `H:\FW_TEMP.DAT` (the only earlier write was the
  state-1 copy `0x401316B8(D:→H:)` at `0x40498E98`; the interval contains no copy).
- **UI dispatch accuracy:** the UI draw helper `0x402A4458` calls variadic
  "sys cfg" dispatcher `0x400BBF50` with **sel=0x16** (`0x402A4470 E3A00016`);
  sel 0x16 handler `0x400BC404` calls only `0x40003ED4`/`0x40003F74` (FPU
  enable/restore: CPACR/FPEXC + VFP save, no storage). Other sel handlers in
  `0x400BBF50` (e.g. `0x405EF86C`, `0x405F94D0`, `0x401EED9C`) are **not**
  executed for sel=0x16; the script resolves this explicitly (E6/E7) because the
  naive all-branch CFG closure would over-approximate them.
- **First commit-class call:** `0x404990E0 bl 0x40485D00` (`Setup_FwUpgradeProcess`
  wrapper), reached only from state-3 OK handler (`eStage=3`, `[S+8]==1`). Inside
  `0x40485D00` the engine builder `0x405ADE18` is reached at `0x40485E70` (plus
  the parameter save/UI teardown; that is the install path, outside the interval).

**Verdict: CONFIRMED — the verify-pass → confirm-screen interval is UI/state-only;
no pre-confirm erase, no staging write outside `H:\FW_TEMP.DAT`, no partial-commit
call.**

---

## 6. Script check index and mutants

Default run: 41/41 PASS (groups A facts, B state map, C Q1, D Q2, E Q3, F scoped
negatives). `--self-test`: 49/49 PASS — the 8 in-memory byte mutants all fail the
intended check:

| Mutant | Mutation | Caught by |
|---|---|---|
| M1 | inject `BL 0x405ADE18` at `0x4058FA40` (CancelDrawer) | `D1-cancel-no-forbidden` (+ D2, D7) |
| M2 | retarget `0x40498CF8` (`MSG cancel` call) from `0x40123C30` to `0x405AEDAC` | `D1-cancel-no-forbidden` (+ A3, B12, C4) |
| M3 | drawer stage-6 table entry `0x4047B614` `0x4047B650 → 0x4047B620` | `B10-drawer-table` |
| M4 | `H:\FW_TEMP.DAT` pool `0x40499334` → `0x40BAC716` (D:) | `B4-state1-preverify` (+ B8, D5, F2) |
| M5 | pass-path stage immediate `0x40498F70` `mov r3,#2 → #5` | `B5-state1-pass` |
| M6 | cancel cleanup call `0x40498D0C` `0x4047E928 → 0x40452664` | `D1-cancel-no-forbidden` (+ D2) |
| M7 | state-3 install boundary `0x404990E0` `0x40485D00 → 0x405ADE18` | `B8-state3` (+ A2, A3, D6) |
| M8 | back-key branch `0x40498DA8` retarget to `0x40498DE8` (stage-1 close) | `C6-stage1-vs-stage23-branch` (+ A3, B11) |

---

## 7. Blind spots and scoped negatives

1. **Neither write-free proof is whole-program.** They are over the static call
   closure of the executed roots plus the any-cond/Thumb/BLX-imm whole-slice direct
   branch scan for named forbidden targets. Computed/indirect calls are covered only
   where resolved explicitly (`[S+0x20]→0x4047B580`, `0x404C04D4` eMenu 0xA table →
   `0x4058E314`, `0x400BBF50` sel 0x16 → `0x400BC404`); the broad closure still
   contains 137 indirect sites in UI/render/lodepng/libc helpers (function-pointer
   tables and `blx reg` in `0x400070D8`, `0x4000718C`, `0x402Axxxx`, `0x402Dxxxx`,
   `0x4032xxxx`, etc.) that were not each resolved. No static evidence points at a
   storage writer among them; the only indirect not fully resolved at the app level
   is `0x404AB454 → 0x404A982C` (`blx r0` of the TupKey slot `+0x44` "key leave"
   callback, gated by byte `[0x413D319C+1]`); observed slot writers store UI-refresh
   thunks (`0x4044B668` = OSD refresh, `0x404A9738`), not storage writers.
2. **Outer dispatcher / handler caller.** The function that invokes the item
   handler (`0x40498A3C`) and its return-value handling were not traced; the
   census starts at the handler entry and the event post `0x4006F330`.
3. **Event `0xF0000007` sender not located** in the APP (it is an immediate
   comparison at `0x40498AB0` and in `SetupMenuBasicHandler 0x40496C44`; both
   route it identically to `0xF1000036`). All causal transitions in this report
   use `0xF1000036`/`0xF1000035`/`0xF6000033` whose senders are located.
4. **Pre-verify helpers not fully audited:** `0x404721AC` (View_RamDiskCreate /
   `sp5kDiskMountDirect`, pre-copy wait) was followed only for the watchlist
   (no forbidden hit) — disk-mount code is outside this census. `0x40486468`
   (APP_BusyWindow) read-only PNG closure was checked. `0x40583FC0`/Linux verify
   side is outside the APP slice (carried T-405/T-428/T-429).
5. **Broad CFG over-approximation.** `0x4047B580`'s switch expands all seven
   drawers in the conservative closure (though only idx4 `0x4058F9FC` executes at
   eStage=6); no forbidden target appears in any drawer closure. The variadic
   `0x400BBF50` was special-cased to its executed sel=0x16; other sel callers were
   confirmed absent from the cancel/interval closures (E7).
6. **Linux / other cores / UPD / PA-0 not re-censused.** No new extraction; the
   Linux rootfs is outside this APP-only census. The physical load address is
   UNKNOWN (PROVISIONAL VA model).
7. **B:\USER_RES is storage.** The stage-1 divergence writes B:\USER_RES
   parameter files (FAT16 volume in the firmware image layout, T-041), not the SD
   card; its condition ("dirty" checksum via `0x401275C0`) is runtime-state
   dependent and was not evaluated. It is excluded from the post-verify cancel
   path by the executed branch at `0x40498DA8`.

---

## 8. Alternative interpretation considered

**"The confirm screen could mean the initial eStage=1 Creator screen rather than
the post-verify screen."** If "CANCEL on the confirm screen" were pressed at
eStage=1 (before OK runs verify), the executed cancel path is `0x40479A34` →
`0x40498D78` → `0x40498DE8 bl 0x40452664` → `0x40451084` → OpenPara/SetupPara/
PlaybackPara/ViewModePara save functions → conditional `vfsWrite` to
`B:\USER_RES\*.BIN`. That path is **not** provably write-free. The task/directive
explicitly places the cancel "after verify-pass + version-pass", which in the
executed state machine is eStage=2 (reached by verify+version passing in state 1)
and eStage=3 (by OK at stage 2); both route to `0x40498DF0` →
`0xF6000033` → `0x40498CD8` → eStage=6 (the write-free path proven above). The
procedure must therefore distinguish the two screens; the divergence is reported
for the owner/lead decision rather than silently resolved.

---

## 9. Single best next experiment

**Static only (no camera):** resolve the outer item-handler dispatcher that calls
`0x40498A3C` via the item descriptor's `+0x24` function pointer (find the reader
of descriptor field `+0x24` / `0x413B874C` and how return r0=1 is interpreted), and
resolve the event sender of `0xF0000007`; this tightens "returns to / state machine
goes" beyond the handler boundary. If the lead additionally wants a *live* check,
it is bench-verified navigation only (Tier 3 owner go, not requested by this
task): confirm the eStage=2 screen is displayed after OK on the verify-pass run
and that pressing Cancel there produces the CancelDrawer without install.

*Offline, read-only. Report defects in my own new report/script only; the lead
owns canonical Linear integration and cross-record reconciliation (including the
T-409 `0x4013F598` read/write label correction noted in §4.1).*
