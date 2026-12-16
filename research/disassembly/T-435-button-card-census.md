# T-435 — corrected button-card census (update path key/USB handling)

**Task:** T-435 (delegated by the research lead; Linear team `XHF`). **Role:** `disassembly-analyst`.
**Date:** 2026-12-15/16. **Mode:** offline, read-only, static, Tier 0. No firmware execution,
no new extraction, no camera/USB/flash work, no build, no Linear/Notion writes, no firmware
bytes committed. `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` was opened
read-only (hash-verified via `xhalf.load_slice("app")`); the stock container
`firmware/original/2.00/FPUPDATE.DAT` was read read-only (SHA-256 re-verified in-run) solely
to decode the volume-A language table in memory; nothing was written out.

**The corrected premise (owner, 2026-12-15):** in the three prior priming sittings he pressed
NO buttons after the update warning; with the warning still on screen he plugged in the
cable; the camera went into USB mode; after the session he powered off as the screen said.
The camera never powered off between priming and cable; no dismiss/back-out step existed.
The refusal-state DETACH is unobserved.

## 0. DETACH VERDICT (the gating question) — read this first

**Question:** cable out while the camera is in the USB-PTP mode entered from the
update-refusal screen state — what happens on the APP side, and does anything on the Linux
side restart Linux, drop page/fragment caches, or remount in a way that could evict the
swapped key (R40 page-cache copy / R60 SquashFS fragment-cache copy)?

**Verdict: PROVISIONAL (benign) — the owner's "at least PROVISIONAL with a benign outcome"
bar is MET; STOP is NOT required for the detach question.** Stated as the required basis:

| Claim | Grade | Basis |
|---|---|---|
| Detach event is the P-low edge of the USB plug-in bit, posted as key `0x70` + `0x45` (`0xF0000070` + `0xF0000000|0x45` = **`0xF0000045`**) | **CONFIRMED** | P read at `0x40123900` (`ldrb r2,[r2,#0x17a]`, `ubfx bit0`); on P==0 `0x40123924 mov r0,#0x70` / `0x4012392C bl 0x40123170` and `0x40123930 mov r0,#0x45` / `0x40123934 bl 0x40123170`; poster `0x40123218 orr r0,r4,#0xf0000000` → `0x4006F330` at `0x40123228`. |
| With USB active, the UI mode word `gsUI+0x1008 = 0x8000` selects the DPS/USB group handler `0x404D665C` and `0xF0000045` routes to the detach arm `0x404D68BC` | **CONFIRMED** | Router `0x404DB31C` reads `gsUI+0x1008 & 0xf000`; `0x8000` branch `0x404DB3C0 b 0x404D665C`; handler head `0x404D6678 ldr r3,=0xF0000045` (`E59F3914`; pool `0xF0000045`) / `0x404D6680 beq 0x404D68BC`. Mode `0x8000` was set at attach by `0x405C9C38` (`strh 0x8000` into `gsUI+0x1008`, `0x405C9C2C mov r1,#0x8000`). |
| Detach arm executes `0x404D68BC` → gate `0x40123BF8` must be 0 → `0x4038D764(0)` (`usbModeSet(0)`) → `LeaveUIDpsGroup 0x405C92C8` → `0x40124B74(1)` → `0x40123C30(1)` → state-based landing (`0x404D695C` onward) | **CONFIRMED** | Raw words/call targets asserted (script checks E1–E7); `0x40123BF8` reads bit5 of `[0x40E7A2A4+0x8e8]` (the poller clears that bit on P==0, so the gate passes); logs `--> MSG_USB_OUT` (`0x40BB9A9E`) and `IsUsbPlugIn()` at `0x404D68C4..E8`. |
| Landing decision uses the saved previous UI mode `[0x413CA9F8+0xb62]` = `[0x413CB55A]` (saved at attach by `0x405C9C30`; the attach path's `0x404D5B9C` zeroed `gsUI+0x1008` at `0x404D5D5C` before `0x405C9C18` saved it → **saved mode = 0**), then `[[0x40D6D014]+8]` (boot-info pointer `0x40E6BC84`, field `+8` = boot-key mask, T-207) | **CONFIRMED** (code bytes/values asserted: slot `0x40D6D014` = `0x40E6BC84`); **runtime value UNKNOWN** | `0x404D6960 movw r3,#0xb62; ldrh r3,[r2,r3]` where `r2=0x413CA9F8` → `0x413CB55A`; `0x404D6968 ands #0xf000`; `0x404D6970 ldr r3,=[0x40D6D014]`; `0x404D6978 ldr r3,[r3,#8]`; `0x404D697C cmp r3,#2`. |
| Landing: saved-mode 0 and boot-key mask ≠ 2 → **`EnterUIViewGroup 0x404250A4`** (mode `0x2000`, live-view/shooting group); boot-key mask == 2 → **`EnterUIPlaybackGroup 0x405768E0`** (mode `0x1006`, playback group); saved-mode `0x1000` would also go to playback; any other saved nibble → `EnterUIViewGroup` | **CONFIRMED (code branches); on-device outcome PROVISIONAL** | `0x404D6980 bne 0x404D69A8` → `0x404D69B0 b 0x404250A4`; `0x404D69A4 b 0x405768E0`; `0x404D69B4 cmp r3,#0x1000` → `0x404D69BC bl 0x401FE6BC` → `0x404D6984`; mode stores: `0x40425620/28`, `0x4042576C/74` (`mov r1,#0x2000`; `strh r1,[r2,r3]`) and `0x40576930/38` (`movw r1,#0x1006`; `strh`). |
| **It does NOT reboot, does NOT force a power-off, and does NOT return to the refusal/setup screen.** | **CONFIRMED (static executed path)** | The detach arm's direct calls are only log/`0x40123BF8`/`usbModeSet`/`LeaveUIDpsGroup`/`0x40124B74`/`0x402061E0`/`0x40123C30`/`0x401FE6BC`/`EnterUIPlaybackGroup`/`EnterUIViewGroup`; none is a reboot/power-off/engine call. `LeaveUIDpsGroup` calls only `0x40536FAC`, `0x405339E4`, `0x405365FC` (MountStoreMemory), `0x4053573C` (DCF count), `0x4042CA70` (ViewOsdMainConnectUsb OSD), `0x4015C318(0,8)` (media-ctrl uninit flag), OSD/log helpers. Direct-call target sets of the detach arm, `LeaveUIDpsGroup`, `EnterUIViewGroup`, `EnterUIPlaybackGroup` contain none of the T-431 forbidden write-class targets (script E8/E9). The refusal screen belonged to SetupMenu mode `0x3000`; attach already left that mode via `0x404D5B9C`, and detach lands in mode `0x2000`/`0x1006`. |
| **Swapped-key survival (the thing that matters):** detach does not touch the Linux core's page/fragment caches. No Linux restart, no `/etc` remount, no cache drop, no root-filesystem operation is invoked by the APP detach path. | **PROVISIONAL (benign)** | APP-side direct executed path above; the USB PTP stack is ThreadX/APP-side (`usbModeSet`, `Ptp_Init`, SIDC/PIMA — T-163/T-166/T-214); Linux has no device-mode USB detach daemon in `etc/preinit` (starts `systemipcd`, `AbilityWiFi`, BT init, `ampmount` for C/B/H; no gadget/PTP/reboot/`drop_caches` there). `etc/hotplug.d/usb/10-event2ioc` forwards host-side USB add/remove to `/dev/amc` (ThreadX) only; it is not a device-mode detach handler. `drop_caches` exists in the rootfs only inside the dormant binary `usr/sbin/algd` (no script/init references algd; not launched by preinit/rc.d — script F4/F5). Linux cache-eviction mechanics remain exactly T-429's (page-cache reclaim; 3 distinct other SquashFS fragment loads; unmount/superblock teardown; power-off): **none is triggered by this detach path**. Live corroboration: normal-state detach → shooting screen, RAM marker intact (T-348); T-427 sitting live-proved attach from the refusal state and the caches resident (4 candidates in 2 chunks). **The only missing live datum: refusal-state detach itself was never observed.** |

**Basis for the PROVISIONAL label (honest residuals):**
1. The refusal-state detach is live-unobserved; the code path is the same DPS group handler
   and post-detach landing as the normal USB-mode detach (T-348 observed the normal case:
   unplug → shooting screen, RAM persists, no restart). The refusal screen's state lives in
   the SetupMenu mode `0x3000` that was already left at attach; the detach handler does not
   reference the VersionUp item/context.
2. The boot-info `+8` (`ulPwrOnButton`) runtime value is not captured; if it equals 2 the
   landing is the Playback group (`0x1006`) instead of UIView (`0x2000`). Both branches are
   the code's benign branches (no reboot/power-off, RAM/caches untouched); only the screen
   differs. The 2026-12-15 camera boot did normal detach to shooting (T-348) → this unit's
   normal mask is not 2, so a fresh normal power-on should land in UIView; if a playback
   screen appears instead, it is still the mapped branch, but the card should stop/report
   rather than improvise if anything else appears.
3. Linux background activity between detach and verify can still evict R40/R60 by T-429's
   existing mechanisms (reclaim / other fragment loads); the design's bounded window covers
   this and the owner's placement of the verify immediately after detach is unchanged. The
   detach path itself adds no eviction mechanism.
4. The transitive UI-framework closures of `EnterUIViewGroup` were **not** over-claimed:
   broad UI framework code is huge and includes generic paths; the census asserts the direct
   executed call targets and specific executed branches, not every reachable UI subroutine
   (same blind-spot class as T-431 £7).

**Fallback rule application (owner):** the detach does **not** reboot and does **not** force
a power-off in the mapped code; the swap is not lost by the detach itself. If on the sitting
the camera reboots, powers off, or shows anything other than the shooting (or the mapped
playback) screen → **STOP; report; the sitting is INCONCLUSIVE; nothing was written.**

---

## 1. Provenance, script, method

| Input | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` — 14,910,464 B (`0xE38400`); SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`; `xhalf.load_slice("app")` verified |
| Stock container | `firmware/original/2.00/FPUPDATE.DAT` — 165,795,434 B; SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`; read-only; volume A FAT16 at `0xA3D20` (T-041) parsed in memory for `RO_RES\TXT\ENG.txt` / `offset_ENG.txt` |
| Mapping | `VA = 0x40000000 + slice_offset` (**PROVISIONAL**; physical load address UNKNOWN). All ranges end-exclusive `[start,end)`. |
| Task script | `scripts/disassembly/t435_button_census.py` — SHA-256 `669890996ce6200f8aceb18e357a49fd0165dbf41f82cb8112be48dac1cc8155` |
| Run | `.venv/bin/python3 scripts/disassembly/t435_button_census.py` → **54 checks, 0 failures, exit 0**; `--self-test` → 7/7 in-memory mutants caught (`0 baseline failures; 0 mutant failures`) |
| Tooling | Python 3.14; `xhalf` for slice load; own raw-word / branch-target / MOV-immediate decoders; Capstone 5.0.7 used only for orientation, not for assertions |

**Method:** (i) hash-verify slice/container; (ii) assert every cited raw word and recomputed
branch target; (iii) walk the raw P-poller, UI router, SetupMenu group and DPS group arms;
(iv) decode the FailDrawer/CancelDrawer/Init/VerMsg message IDs and resolve their exact
English text from volume A's `ENG.txt` offset table; (v) assert the detach landing branches
and the direct-call write-class audits; (vi) read the existing unpacked Linux rootfs for
file-level detach-handler evidence; (vii) mutate the decisive bytes in memory (7 mutants) and
confirm the intended checks fail.

---

## 2. Target 1 — predicted wording of the priming refusal screen

**Chain (all asserted):** the menu verify (`0x40583FC0` at `0x40498EA8`, copy first at
`0x40498E98`) fails (`r7 != 0`, `r7 != 2`) → `0x40498F00` logs `BrokenFW!` (log string
`0x40BAC764`; **`BrokenFW!` is a log label, not screen text**) → sets `Err=4`, `eStage=8`,
`ePreStg=1` (T-431 §2.2; script D7) → posts `0xF6000032` → handler `0x40498B74`
(`MSG_UI_SETUP_UPGRADE_FW_FAIL`); for `ePreStg=1, Err=4` takes the `0x40498BE0` branch
(background/OSD prep + log + `0x4015AC58(0xFA)` + redraw via `[S+0x20]`), then returns.

**Screen drawer:** current screen descriptor `S=0x413B874C` (item descriptor; T-431 §2.1),
drawer dispatcher `0x4047B580` → Jump table (`0x4047B604..0x4047B61C`) maps **eStage=8**
to `0x4058F254` (`SetupMenuVerUpFailDrawer`). Inside `0x4058F254` the sub-switch at
`0x4058F294..0x4058F2A0` is on **Err (`[ctx+2]`)**, not eStage: jump table `0x4058F2A8`
(7 entries); Err=4 → target `0x4058F5E4`.

- **Err=4 (BrokenFW / verify fail — the owner-signed candidate's expected priming state)**:
  target `0x4058F5E4` sets the three message IDs **`0x422','0x421','0x420`**
  (`0x4058F718 movw r3,#0x422`; `0x4058F720 movw r3,#0x421`; `0x4058F72C mov r3,#0x420`)
  and calls **`0x404AF560(1, 3, [sp+0x10]=[0x420,0x421,0x422], 0)`** at `0x4058F9E0`.
  `0x404AF560` (`ErrorOsdDrawWarnScr`) draws the warning PNG
  `A:\RO_RES\PNG\ICON_MAIN\ICO_MAIN_FWUP_WARNING_B.PNG` via `0x401FF348` at `0x404AF6B0`
  (string pool `0x404AF774=0x40B97C03`) and the three text lines via `0x401FA20C` at
  `0x404AF738`.
  - **Message text (volume A `ENG.txt` / `offset_ENG.txt`, read-only decode):**
    - `0x420` = **`FIRMWARE FILE IS CORRUPTED`**
    - `0x421` = **`TURN OFF THE CAMERA`**
    - `0x422` = (blank line)
  - **Predicted screen:** the FWUP warning icon + two lines **“FIRMWARE FILE IS CORRUPTED”**
    / **“TURN OFF THE CAMERA”** (the second line is the ending the owner remembers as
    “turn off the camera”; this exact pair is also what the live X115 refusal showed —
    T-404). No “BrokenFW!” text is drawn; it is only logged. The dialog’s OK/Cancel/Return
    keys are inert in this state: state body at eStage=8 returns 1 (`0x40498E30` /
    `0x404992E0`), direction keys return 1 (`0x40498D1C`/`0x40498D48` guard eStage ∈
    {4,5,6,8}), back-key handler `0x40498D78` takes the `ePreStg=1, Err∈{4,5,6}` early
    return 1 branch. The camera stays on this screen until power-off or a group-level event
    (cable attach).
  - **Companion wording:** `0x40498BE0` only preps/clears the OSD and calls the LED helper
    `0x4015AC58(0xFA)`; there is no other text on this path.

- **Err=5 (OlderVer — the stock same-version warning the owner saw in prior sittings):**
  Err=5 → target `0x4058F734`; codes **`[0x423,0x424,0x425]`** (`0x4058F868/0x4058F870/
  0x4058F87C`) → English **“LATEST FIRMWARE”** / **“ALREADY INSTALLED.”** /
  **“TURN OFF THE CAMERA.”** This reconciles the owner's recollection (the OlderVer screen
  ended in “turn off the camera”); the BrokenFW screen he will now see says
  “FIRMWARE FILE IS CORRUPTED / TURN OFF THE CAMERA”. Their message IDs differ; both use
  the same warning icon and the same heap of inert dialog keys at eStage=8.

(T-431's wording note stands: the eStage=2 screen formats only major/minor bytes.)

---

## 3. Target 2 — USB attach from the refusal state

**Event source:** the P poller's attach branch (`0x40123348`): bit5 set → posts key `0x70`
then key `0x44` (`0x40123364/0x4012336C`, both `bl 0x40123170`; `0x40123170` builds
`0xF0000000|key` at `0x40123218` and posts via `0x4006F330` at `0x40123228`). P is read at
`0x40123900/04` (`byte[0x1000517A]` bit0). The detach side is the mirror (key `0x70`/`0x45`,
§0).

**UI dispatch (live-proven path identity):**
1. Mode = **`0x3000`** (SetupMenu group; `SetupMenuVersionUp` item live). Router
   `0x404DB31C` high-nibble table → tail `0x404DB3B0 b 0x404D7054` (`ProcessUISetupGroup`;
   entry shim loads `r3=0xF000007A`, pool `0x404D7D84`).
2. Setup handler head maps **`0xF0000044` → `0x404D72CC`** (USB-in arm), `0xF0000045` →
   `0x404D7564` (USB-out arm; not taken while mode is `0x8000`), `0xF0000046/47` →
   card-IN/OUT `0x404D7678/0x404D7A58` (script C3/C4).
3. USB-in arm `0x404D72CC`: logs `IS_USB_IN[%d]`; checks `[0x413CA9F8+0xb68]==1` (WiFi AP
   working) → break; if mode==`0x3000` and current screen descriptor is one of the 12
   listed SetupMenu descriptors (`0x413B7E78, … 0x413B78E4`) → logs `UsbIn StartupMenu
   break` and returns. **`0x413B874C` (the version-up item) is NOT in the 12-entry list**
   (script C5), so the attach proceeds.
4. After the `0x40123D44` (P) check and `0x401247C0` battery/USB-state check: the branch
   selected by `[gsUI+0x101d]` (`movw r4,#0x101d` at `0x404D73E0`):
   - `0x101D == 0` → `0x404D7544`: `0x405CBB84(1)` (loads USBSTR.TXT) + `0x4038D6D0(4)`
     (`usb_mode_setter(4)`) + `usbModeSet(1)`; **no DPS UI enter**.
   - `0x101D != 0` and `0x401247C0()` in {3,4} with `[[0x40D6541C]+0x10e]&~2 == 0` →
     **`0x404D74D0`**: `0x401FE6BC()` → **`0x404D5B9C`** → `0x40124EEC(0)` → clears
     `[0x40E7A294]` → loads `r0 = [gsUI+0x1008]` at `0x404D7514` → tail
     **`0x405C9C18(r0)`** at `0x404D7520` (script C6).
   The **live T-427 sitting** connected the host and exercised the PTP vendor ops
   (`0x1027`, EnablePTPAP file on the card). Vendor ops are registered only by `Ptp_Init`
   `0x405CA428`, whose only callers are `0x405C9040` (inside `EnterUIDpsGroup 0x405C8F64`)
   and the card-IN arm (T-214). Therefore on this camera the live path is the second branch
   → **`0x405C9C18` → `EnterUIDpsGroup`**; that is the path identity the code gives and the
   T-427 sitting confirms. (The `0x101D` runtime value itself is not captured; the inference
   rests on the live vendor-op success.)
5. **`0x405C9C18`** saves `r0` into **`0x413D3C90` and `0x413CB55A`** (`0x405C9C24/30`),
   sets **`gsUI+0x1008 = 0x8000`** (`0x405C9C2C mov r1,#0x8000`; `0x405C9C38 strh`), logs
   `USB IN Creat ...`, and tail-calls **`0x405C8F64 EnterUIDpsGroup`** (`0x405C9C44`).
   Because `0x404D5B9C` (mode-leave) zeroed `gsUI+0x1008` at `0x404D5D5C` (`[0x40E65950
   at pool 0x404D5D68]`; `strh r5=0`), the value saved at `0x413D3C90`/`0x413CB55A` is
   **0** — which is why detach lands in the `saved==0` branch of §0.
6. `0x405C8F64 EnterUIDpsGroup` sets up the DPS/PTP UI: card-mount gate
   (`0x404E82A8/0x404E8A00/0x404E8A6C`), `0x405219CC` → `0x4015C52C` opens
   `D:\EnablePTPAP.txt` read-only (open mode 0x10, size, close; T-214), `0x405CA428 Ptp_Init`
   at `0x405C9040` (registers `0x1021..0x1027` if flag set, plus unconditional groups),
   `0x405CBC18` DPS_DCFInit, `0x4015C318(1,8)` media-ctrl init, `0x4038DDB0`/`0x405E6868`
   LUN/group setup, `0x40123D44` P read, `0x4038D764`/`0x4038D6D0` USB mode setters. Does it
   disturb the cache priming? **No cache/rootfs operation is in this path**: its direct
   calls contain none of the T-431 forbidden write-class targets (script H2); it reads only
   the card-side `EnablePTPAP.txt` and the resource `USBSTR.TXT`; it does not read/remount
   `/etc` or issue a Linux IPC/restart. The **one write-class note** is at step 4's leave
   `0x404D5B9C` → `LeaveUISetupGroup 0x4049A8E4` → `0x40127D00 SetupPara update` (conditional
   `B:\USER_RES\UISETUPO.BIN` write if the checksum is dirty; owner pre-accepted; §5). The
   T-416/T-429 cache facts + T-427 live result (both key copies still resident: 4 candidates
   in R40/R60 chunks `[0x7CE00000,0x7D000000)` and `[0x7F600000,0x7F800000)`) remain the
   existing evidence; the code shows the attach path neither evicts nor rewrites the caches.

---

## 4. Target 3 — host legs

No code mapping needed; the driver's domain. The live T-427/T-422/T-424 host legs used the
same `0x1007/0x1008` + `0x1027` vehicle path (script-side), and the attach path above is the
one that brings up the USB SIDC/PTP responder those legs talked to.

---

## 5. Target 4 — detach mapping (full)

Already graded in §0; the executed path with addresses:

```
P-low (byte[0x1000517A]&1 == 0)
  -> 0x40123900..0x40123934 (poller: key 0x70, key 0x45 via 0x40123170)
  -> 0x40123218 orr r0,r4,#0xf0000000 -> 0x40123228 b 0x4006F330   [msg 0xF0000070, 0xF0000045]
  -> router 0x404DB31C: gsUI+0x1008 = 0x8000 -> 0x404DB3C0 b 0x404D665C (DPS handler)
  -> 0x404D6678 ldr r3,=0xF0000045; 0x404D6680 beq 0x404D68BC
  -> 0x404D68BC log MSG_USB_OUT; 0x404D68CC [0x40E7A294]=0
  -> 0x404D68D0 bl 0x40123BF8 (bit5 of [0x40E7A2A4+0x8e8]; must be 0)
  -> 0x404D68EC usbModeSet(0) (bl 0x4038D764 at 0x404D68F0)
  -> 0x404D68F4 bl 0x405C92C8 LeaveUIDpsGroup        [RAM/OSD/USB/DCF only]
  -> 0x404D68F8 bl 0x40124B74(1); 0x404D6900..0x404D690C clear [0x40E7AB74+8/+c]
  -> optional 0x402061E0(1,0xa) if [0x40DF22B4]&0xf0==0x10 && gsUI+0x101a==0 && gsUI+0x102d==0
  -> 0x404D6954 bl 0x40123C30(1)
  -> 0x404D695C [0x413CA9F8+0xb62] = [0x413CB55A] & 0xf000
       == 0x1000 : 0x401FE6BC -> 0x404D6984 [playback branch]
       == 0      : 0x404D6970 [[0x40D6D014]+8] == 2 ? 0x404D6984 : 0x404D69A8
       other     : 0x404D69A8 -> 0x404250A4 EnterUIViewGroup
  0x404D6984: h=*(0x40E0F514); r0 = [h+0x888] ? 8 : 0 -> 0x404D69A4 b 0x405768E0 EnterUIPlaybackGroup
  0x404D69A8/0x404D69B0: 0x404250A4 EnterUIViewGroup
       EnterUIViewGroup  0x404250A4 -> mode 0x2000 (0x40425620/24/28, 0x4042576C/70/74)
       EnterUIPlaybackGroup 0x405768E0 -> mode 0x1006 (0x40576930/34/38)
```

**For the update-refusal attach state (saved mode = 0):** the expected landing is
**EnterUIViewGroup / mode 0x2000 (live-view/shooting screen)**; playback only if the
boot-key mask `[0x40E6BC84+8] == 2`. Neither returns to the refusal screen, neither
reboots/powers off. Direct-call forbidden/write-class audit and Linux rootfs findings are in
§0. **The script does not claim a deeper transitive UI closure** (same over-approximation
caveat as T-431); the executed direct path and branches are asserted.

---

## 6. Target 5 — from the detach landing to the verify terminus

### 6.1 Key-code table (firmware table at `0x40E0E270`, 16-byte entries; script B1/B2)

| Key name | press msg | release msg |
|---|---|---|
| `MSG_KEY_SNAP1` | `0xF0000002` | `0xF0000022` |
| `MSG_KEY_SNAP2` | `0xF0000001` | `0xF0000021` |
| `MSG_KEY_UP` | **`0xF0000003`** | `0xF0000023` |
| `MSG_KEY_DOWN` | **`0xF0000004`** | `0xF0000024` |
| `MSG_KEY_LEFT` | `0xF0000005` | `0xF0000025` |
| `MSG_KEY_RIGHT` | `0xF0000006` | `0xF0000026` |
| `MSG_KEY_SWITCH_FLASH_RELEASE` | `0xF0000034` | — |
| `MSG_KEY_SWITCH_FLASH` | `0xF0000014` | — |
| `MSG_KEY_TELE` | `0xF000000A` | `0xF000002A` |
| `MSG_KEY_WIDE` | `0xF000000B` | `0xF000002B` |
| `MSG_KEY_PLAYBACK` | `0xF000000F` | `0xF000002F` |
| `MSG_KEY_VIDEO` | `0xF000000E` | `0xF000002E` |
| `MSG_KEY_DEL` | `0xF000000D` | `0xF000002D` |
| `MSG_KEY_L1` | `0xF000000C` | `0xF000002C` |
| `MSG_KEY_POWER_OFF` | `0xF00000A1` | `0xF00000A1` |
| `MSG_KEY_ACTIVE` | `0xF0000070` | — |
| `MSG_KEY_OK` | `0xF00000E6` | — |
| `MSG_KEY_LEAVE` | `0xF00000E5` | — |

Note: the APP table binds **key names → message IDs**. The body's physical switch/lever
wiring to these names is a hardware/Silego property not in the APP slice; the on-screen
dialog controls are **TupKey** touch keys (`ui_TupKeyPosConfig`, positions set by the
Creator `0x40486608`; not physical buttons). Other firmware events used here:
`0xF1000036` = dialog OK callback / virtual SET event; `0xF1000035` = dialog Cancel/Return
callback; `0xF0000007` = virtual SET key event (posted by e.g. `0x404ABBA0 VirtualSetKeyEx`
and `0x4047C4D4 SetupMenuPowerOnDateTimeVirtualKeyCb_Set`).

### 6.2 Reaching the update item and eStage=1 → eStage=2

- SetupMenu mode is **`0x3000`**; entry `SetupMainMenu_Enter 0x404928F0` (`SetupMainMenu`
  log at 0x40BA8FF0) sets `gsUI+0x1008=0x3000` at `0x4049292C/34`; `0x40492258` builds the
  SetupMenu page descriptors; `0x40451438` performs the screen switch. The version-up item
  descriptor `0x413B874C` is initialized by `SetupMenuBasicInit` (`0x4048AD24..` with
  Creator `0x4048680C`, Drawer `0x4047B580`, Handler `0x40498A3C`; T-431 §2.1). The owner's
  established menu path reaches it (owner-stated stable path; the APP slice does not name
  body buttons).
- **eStage=1 initial screen** drawer `0x4058E380 InitDrawer` (format `": %X.%02X"` at
  `0x40BDD4E2`; message IDs `0x2b4` “FIRMWARE UPDATE OK?”, `0x2bd` “INSERT A BATTERY THAT
  IS FULLY CHARGED”, `0x2be` “IN CAMERA BODY.”; script G10). Press **OK**: the dialog's
  virtual OK key (created by Creator `0x40486608`; callbacks table `0x40486800/04/08` =
  Return `0x4047CDEC` / Cancel `0x40479A34` / OK `0x404799E0`) invokes `0x404799E0` →
  `[S+8]=1`, posts **`0xF1000036`** (`0x40479A10/pool 0x40479A30=0xF1000036`; `0x40479A20
  b 0x4006F330`). The handler state body `0x40498E08` (eStage=1) copies
  `D:\FPUPDATE.DAT → H:\FW_TEMP.DAT` (`0x40498E98`), runs verify (`0x40498EA8 →
  0x40583FC0`), then the version gate (`0x40498ED0 → 0x40485F08`); pass → `0x40498F6C/74`
  clears `+0x926`, sets **`eStage=2`**, redraws `[S+0x20]`. (T-431 CONFIRMED; script G8.)
- **eStage=2 cue screen** (`VerMsgDrawer 0x4058E69C`): draws message `0x2b4`
  (“FIRMWARE UPDATE OK?”) at `0x4058E89C` and message `0x28` (“VERSION”) at `0x4058E8B8`
  (`0x401FA20C`), and the formatted version line `": %X.%02X -> %X.%02X"` (format string
  `0x40BDD503`; draw via `0x402D842C` at `0x4058E964/70`). With running `CurrVer=(2,0)` and
  candidate `NewVer=(2,0)` it displays **`2.00 -> 2.00`** — the O-SEEN cue. (The candidate
  container version 2.00.07 > 2.00.06 is what passes the version gate; only major/minor are
  formatted.)

### 6.3 CANCEL at eStage=2, and the CancelDrawer

- **CANCEL control:** the on-screen **Cancel** virtual key (second TupKey; callback
  **`0x40479A34`**) or the **Return** virtual key (first TupKey; callback `0x4047CDEC`):
  both set `[S+8]=0` / post **`0xF1000035`** (`0x40479A64 ldr r0,=0xF1000035`; pool
  `0x40479A88`; `0x40479A78 b 0x4006F330`; Return pool `0x4047CE38`; `0x4047CE2C`). The
  virtual-key dialog was created once at eStage=1 and persists through eStage 2/3 (T-431).
- Handler route: `0x40498AC8/ACC` (`0xF1000035`) → back-key handler `0x40498D78`; with
  `ePreStg=0` and `eStage=2` (≠1) → `0x40498DF0` → `eStage−4` not ≤2 → `0x40498E00` posts
  `0xF6000033` → `0x40498CD8 MSG_UI_SETUP_UPGRADE_CANCEL`: `0x40123C30(0)`, clears
  `[0x40E7AB74+8/+c]`, **`0x4047E928`** (clears the touch-key table/dialog keys),
  **eStage=6** (`0x40498D10/14`), redraw → drawer table eStage=6 → **`CancelDrawer
  0x4058F9FC`**. Write class: **T-431's write-free proof for the eStage 2/3 cancel stands**
  — no engine/NAND/RTC/file-write target, only read-only resource loads; staged
  `H:\FW_TEMP.DAT` left unchanged/undeleted. (Script G2/G8/G9.)
- **CancelDrawer text (codes `0x2f,0x30,0x31,0x32` from pool `0x40BDC4E8`; script G1):**
  **“FIRMWARE UPDATE” / “HAS BEEN CANCELED.” / “TURN OFF THE CAMERA.”** / blank line, plus
  the FWUP warning icon (`0x4058FB14/pool` → `ICO_MAIN_FWUP_WARNING_B.PNG`; `0x4058FB18 bl
  0x401FF348`). The screen itself tells the owner to turn off the camera.
- **Leaving the menu after the CancelDrawer — exact code state:** at eStage=6 the dialog
  keys were cleared (`0x4047E928`) and the item handler returns 1/no-op for OK, Cancel/
  Return/back (`0x40498D78` eStage∈{4,5,6} early return), direction keys (`0x40498D1C/48`
  guard), and state body (`0x40498E30` default); the dialog/key events do **not** invoke the
  stage-1 menu-close path (`0x40452664`). So there is **no dialog control that exits at
  eStage=6**; the designed exit is power-off (the displayed instruction).
  - *If the menu is left via a generic mode-leave* (`0x404D5B9C` mode 0x3000 branch → 
    `LeaveUISetupGroup 0x4049A8E4`, called e.g. by group-level transitions incl. USB attach):
    `0x4049A8E4` runs `SetupMainMenu_Leave 0x40492CF0` (clears Err if set; OSD redraw),
    `0x405AD5F8` (clears `0x40E06590` OSD struct; RAM), `0x404D2334` (timer), and
    **`0x40127D00(psSetup)`** (`0x4049A920`). `0x40127D00`: checksum compare `0x401275C0`;
    if dirty → logs `SetupPara update due to dirty!!` and calls **`0x4015B928("B:\\USER_RES\\
    UISETUPO.BIN", …, 0x120, psSetup)`** at `0x40127D84` (on failure `0x4015B92C`), then
    `0x40127644(0)` (`0x40127DC0`); if equal → `SetupPara no update due to same.` and no
    write. **Write class: conditional B:\USER_RES\UISETUPO.BIN update (dirty checksum only),
    the same writer family the owner pre-accepted for the stage-1 chain.** This exact leave
    path already ran at the USB attach step (§3 step 4) when entering DPS mode.
  - *`LeaveUISetupGroupTo 0x4049A94C`* (the PLAY/dial-mode-change route reached from
    0x404D57A0 for mode 0x3000) calls only `0x40492CF0` + `0x405AD5F8` and **does not** call
    `0x40127D00` (script G4/G5) — RAM/OSD only. At eStage=6 the PLAY key is handled by the
    item handler (`0x404992C0` posts `0xF2000080`, returns 1), so that global route is not
    reached from the CancelDrawer.
  - *The stage-1 back path* `0x40498DE8 → 0x40452664 → 0x40451084 → 0x40127D00/OpenPara/
    ViewModePara/PlaybackPara` (T-431 §4.4 divergence) is reachable only at eStage=1 (before
    verify); it is **not** the eStage=2/3 cancel path or the eStage=6 state.
- **Power off:** the CancelDrawer says TURN OFF THE CAMERA; powering off clears RAM/caches
  (T-429/T-430: next boot stock key from NAND; swap is volatile); T-431 confirms no engine
  or pending work remains after the cancel path.

---

## 7. Fallbacks with stated outcomes (owner rule)

| Step | Expected mapped cue | Fallback / outcome if not |
|---|---|---|
| Priming screen after OK at eStage=1 (owner-signed candidate, RSA fail) | `FIRMWARE FILE IS CORRUPTED` / `TURN OFF THE CAMERA` + FWUP warning icon; keys inert; camera stays on | Any other screen/text (e.g., version screen / OlderVer / Copy Failed / any prompt) → **STOP**, report; do not plug in; nothing written. (OlderVer = wrong file/version; pass screen = anomaly.) |
| Cable attach with warning showing | enters USB DPS/PTP mode; host legs run; caches remain (T-427 live) | No USB mode / unexpected dialog / reboot / power-off → **STOP**; sitting INCONCLUSIVE; nothing written. |
| Cable detach | returns to shooting (live-view group) screen; RAM/key intact; no reboot/power-off; occasional mapped alternative = playback group if boot-key mask==2 | Reboot, forced power-off, refusal screen, or any other screen → **STOP**; swap lost if reboot/power-cut; sitting INCONCLUSIVE; nothing written. |
| Menu to update item, OK at eStage=1 | eStage=2 version screen `2.00 -> 2.00` (with `FIRMWARE UPDATE OK?` / `VERSION` draws) | `BrokenFW` / `FIRMWARE FILE IS CORRUPTED` here → **STOP**, no install, power cycle (O-BROKENFW); any other dialog → **STOP**. |
| CANCEL at eStage=2 | `CancelDrawer`: `FIRMWARE UPDATE` / `HAS BEEN CANCELED.` / `TURN OFF THE CAMERA.`; dialog keys cleared; staged file left; write-free | Any other screen/state or install progress → **STOP**; do not press OK; report; follow O-VIOL do-not-power-off if engine somehow fired (T-430 §8). |
| Leaving menu after CancelDrawer | no dialog exit; power off per screen text. If a generic mode-leave occurs: conditional B:\USER_RES\UISETUPO.BIN write (dirty); LeaveUISetupGroupTo path: RAM/OSD only | Unexpected write/erasure prompt or non-cancel screen → **STOP**, power off, report; nothing written to flash. |
| Host legs (R0..DOUBLEREAD) | driver domain; refusal map in plan | any refusal/abort/restore failure → STOP per plan. |

---

## 8. UNKNOWNs, blind spots, alternative interpretations

1. **Refusal-state detach live-unobserved** — the §0 verdict is PROVISIONAL benign; the
   code path is the same DPS handler that normal USB detach uses (T-348 live).
2. **`[[0x40D6D014]+8]` (boot-key mask) runtime value** — if `2`, detach lands in Playback
   group, not UIView; both benign. **`[gsUI+0x101d]` runtime value** — inferred set on this
   camera from live vendor-op success (Ptp_Init registration); if it were 0, attach would
   take `0x404D7544` and not enter the DPS UI (the T-427 PTP vendor-op evidence argues
   against that branch).
3. **Physical controls ↔ firmware key names** — the APP table gives names→message IDs; the
   body's switch/lever wiring is a hardware/Silego property not in the APP slice. The
   version-up dialog's OK/Cancel/Return are on-screen TupKey touch keys (positions/icons set
   by Creator `0x40486608`), not physical buttons. The owner's "path is stable across
   entries" is the operational menu navigation; the firmware-level transitions are mapped
   above.
4. **Language:** message IDs are fixed; the exact displayed text depends on the camera's
   language file. Decoded here from volume A `ENG.txt` / `offset_ENG.txt` (English). Other
   languages carry the same IDs with their own translations.
5. **Linux-side `algd` binary** contains `/proc/sys/vm/drop_caches`; it is dormant (no
   preinit/rc.d/script references it; no `algd` invocation anywhere in rootfs text) and the
   detach path makes no IPC call to it. If a future live session ever saw `algd` running, a
   cache drop would be a Linux-side risk to re-check; no evidence links it to USB detach.
6. **Transitive UI closure** of `EnterUIViewGroup`/`LeaveUIDpsGroup` is broad UI framework
   code; the census asserts direct targets/branches and does not claim exhaustive proof
   that no UI framework subroutine ever writes storage (the same scoping as T-431).
7. **T-431 correction carried:** the FailDrawer inner switch is on **Err** (`ctx+2`), not
   eStage; the outer drawer dispatcher selects the FailDrawer by eStage=8. The BrokenFW
   display text is `FIRMWARE FILE IS CORRUPTED` / `TURN OFF THE CAMERA` (message IDs
   0x420/0x421); `BrokenFW!` is a log-only string. The OlderVer (Err=5) display is
   `LATEST FIRMWARE` / `ALREADY INSTALLED.` / `TURN OFF THE CAMERA.` (0x423/0x424/0x425).
8. **Write-class note carried to the card:** USB attach from SetupMenu runs
   `0x404D5B9C → LeaveUISetupGroup → 0x40127D00` (conditional B:\USER_RES\UISETUPO.BIN
   update if dirty; pre-accepted). The post-CancelDrawer generic leave path has the same
   conditional write; the CancelDrawer's own dialog keys do nothing and its text says turn
   off. The stage-1 back path's para-save chain (`0x40452664 → 0x40451084 → …`) is only at
   eStage=1; after cancel it is not reached.
9. **Script coverage:** 54 checks + 7 mutants; every cited word/branch asserted; mutant
   gate includes address/base slot `0x40D6D014` and branch-table/target mutants. Coverage
   is still not a proof of behaviour outside the asserted paths.

---

## 9. Single best next experiment

If a live refusal-state detach confirmation is wanted before the dry-run go (owner Tier-3,
not requested here): the smallest is a bench observation in an already-proven class — after
a priming-style attach, unplug once and record whether the screen is the shooting (or
playback) screen and whether the camera stays on; no payload needs to be armed for the
screen/reboot check. The static answer already meets the owner's PROVISIONAL-benign bar;
the card should use the cue table above and the STOP fallbacks.
