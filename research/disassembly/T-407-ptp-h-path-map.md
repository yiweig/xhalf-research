# T-407 — the PTP/IP `H:\` send lane: capability yes, liveness is a runtime fact

**Task:** T-407 (Linear `XHF-645`; follows T-404 `a1c77e2`, T-405 `c9a561e`/`736519b`,
T-406 `ff2351e`). **Role:** `disassembly-analyst`. **Date:** 2026-12-13.
**Mode:** offline, read-only, in-slice. No camera, no live work, no build, no
new extraction; the `.brn` route untouched.

**Verdict (graded): reachable, not stopped by the update, but the service's
liveness during a given update is a runtime state — statically indeterminable.**
The vendor PTP/IP opcode **0x9040** takes a host-supplied firmware filename,
**hardcodes the destination to `H:\<name>`** (the StorageID is only logged) and
opens/creates it; the only caller of that dispatcher is the **PTP/IP (WiFi)
receive path**, not USB/PIMA. The update flow calls **none** of the PTP/IP/WiFi
stop functions, so it does not shut the lane down — but whether the WiFi AP and a
PTP/IP session are up at that moment is a runtime fact. The end-to-end window
question is therefore a live-round question (owner decision), not a static one.

---

## 1. The dispatcher and the 0x9040 case

`Customer_Opration_Handle` (`0x4057AE4C`, `push {r4-r11,lr}`) switches on the
request opcode:

| VA | Word | Instruction |
|---|---|---|
| `0x4057AE54` | `E3093051` | `movw r3,#0x9051` (one vendor op) |
| `0x4057AE88` | `E309302B` | `movw r3,#0x902B` |
| `0x4057AE94` | `E2833015` | `add r3,r3,#0x15` → **0x9040** |
| `0x4057AE98/9C` | `E1500003 / 1A000FE4` | `cmp r0,r3 ; bne` (not 0x9040 → default) |
| `0x4057AEA0` | `EA000ECE` | `b 0x4057E9E0` (the firmware-send case) |

The case (`0x4057E9E0`) parses a send-info dataset: StorageID, ObjectFormat,
ProtectionStatus, ObjectCompressedSize, FileNameLength, FileName
(`"PTPReqPtr->RequestStruc.Parameter"`, `"== FwFileName=[%s] size=%d =="`).

---

## 2. The selection logic — the destination is hardcoded `H:`

| Step | Evidence | Meaning |
|---|---|---|
| Filename source | `0x4057EB14/18` `ldr r3,[sb,#0x10] / cmp r3,#0`; `0x4057EB1C 05D91058` `ldrbeq r1,[sb,#0x58]` | name length at dataset `+0x58`, bytes at `+0x59` (UTF-16LE) |
| Conversion | `0x4057EB48 E552C002` `ldrb ip,[r2,#-2]`; `0x4057EB68 E2822002` `add r2,r2,#2` | UTF-16 → byte string |
| Cap | `0x4057EB64 E3530028` `cmp r3,#0x28` | **≤ 40 bytes**, no extension/path filter visible |
| **Destination** | `0x4057EC64` loads `0x40BDA6DF` = **`"H:\%s"`** | **drive H: is hardcoded**; the StorageID (`0x4057EA6C`, log-only) does not select a drive |
| Probe | `0x4057ECB0` loads `0x40BDA6E5` = `"H:\FW_DUMMY.TMP"`; `0x4057ED7C` deletes it | write/space probe on H: |
| Open/create | `0x4057ECD4 E3000202` `movw r0,#0x202`; `0x4057ECD8` `bl 0x405E6A18` | opens/creates `H:\<name>` (VFS mode 0x202) |

So a host that reaches op 0x9040 can name the file **`FW_TEMP.DAT`** (12 bytes,
within the cap) and the camera opens `H:\FW_TEMP.DAT` — the same path the SD
update stages. No storage selection, no extension check, no name blacklist was
found in the case.

---

## 3. Reachability — PTP/IP over WiFi only

| Fact | Evidence |
|---|---|
| The dispatcher's **only** BL caller | `0x40582A04 EBFFE110 bl 0x4057AE4C` (raw BL scan over the whole slice) |
| The caller's function | `0x405802A0` = `Hce_PTP_RecvPacket_Process` (log tag `0x40BD9042`) — the PTP/IP packet receive path |
| Session gate | `0x405802C0/C8` `ldrb r3,[0x413DA514] ; cmp r3,#1`; `0x405802D8` tracks the PTPIP card-in/out flag |
| USB/PIMA lane | no caller in the `0x402Exxxx` PIMA range; the USB card-store is `D:`-scoped (project record) and does not reach the vendor dispatcher |
| Other vendor ops in the same path | 0x902b, 0x9041, 0x9042, 0x9051, 0x9052, 0x9054, 0x9056 (case table in the same dispatcher) |

The lane is therefore the **WiFi PTP/IP** lane (the phone-app transport), not the
USB card-store lane the live T-404 session used.

---

## 4. Liveness — the update flow does not stop the lane

The update handlers' full BL call sets (T-406 method) contain **none** of:

| Stop function | Address | Role |
|---|---|---|
| `HcePTP_PTPIPDeInitial` | `0x405B9A70` | PTP/IP core deinit |
| WiFi-interface deinit | `0x404C9DF4` | stops the WiFi/PTP interface |
| `TurnOff WifiAp` | `0x40583C18` | logs `"TurnOff WifiAp [%d]"`, calls the deinit |
| `HceWiFi_PTPIP_DeInit` | `0x4061931C` | PTPIP responder deinit |
| PTPIP WiFi core | `0x405FB430` | IPC-driven init/deinit handler |

The AP-off path is **event-driven**, not update-driven: `TurnOff WifiAp`'s
callers are WiFi event/command handlers (`MSG_UI_WIFI_APCMD_DEVICE_LOST`,
`MSG_UI_WIFI_APCMD_CLOSE_SESSION`, and a WiFi command dispatcher at
`0x40671F40`) plus a power path, not the Boot/SetupMenu/post-confirm handlers. The PTP/IP receive path does not check the UI function
mode before dispatching (the `FuncMode` value is only logged in the case).

**Consequence:** the update flow leaves the lane as it found it. If the WiFi AP
and a PTP/IP session are up when the user starts the update, the lane stays up
through the staging/confirm/post-confirm phases; if WiFi is off, there is no
lane. That precondition is a runtime state — the named missing fact — not a
static property.

---

## 5. Other `H:\` paths (census)

| Path | Evidence | Reachability |
|---|---|---|
| Bare-metal staging copy | 13 refs to `H:\FW_TEMP.DAT`, all in the update flow (`0x4048A648`, `0x40498E8C..`, `0x405AE04C..`) | on-camera, not host |
| PTP/IP firmware send | §2–§4 | **host-reachable (WiFi), conditional on session** |
| USB/PIMA card-store | D:-scoped; no vendor-dispatcher caller | not this lane |
| Linux `/media/diskh` | `/etc/preinit` mounts it `direct_rw`; the verify daemon reads | internal; the update path's disk control cuts it at write time (T-406) |
| Other `H:\` strings | `H:\COMP_IMG.JPG`, `H:\%s.gz`, `H:\%s`, `H:\FW_DUMMY.TMP` | internal feature paths, not update staging |

---

## 6. Per-link grades and the graded verdict

| Link | Grade |
|---|---|
| 0x9040 = host firmware-send, filename cap 0x28, no filter | **CONFIRMED** |
| Destination drive hardcoded `H:` (StorageID log-only) | **CONFIRMED** |
| The lane is PTP/IP (WiFi) only; USB/PIMA does not reach it | **CONFIRMED (BL-only scope)** |
| The update flow does not call any PTP/IP/WiFi stop function | **CONFIRMED (negative in the update call sets)** |
| The lane is live during a given update | **STATICALLY INDETERMINABLE** — runtime WiFi AP + session state |
| End-to-end: host-reachable window to `H:\FW_TEMP.DAT` | **conditional, not statically decidable** |

**Graded verdict: reachable-and-not-stopped-by-the-update; liveness is a runtime
precondition.** It is *not* "not reachable" (the capability is confirmed) and
*not* "reachable-but-not-live-during-the-window" (no stop exists in the update
flow). It becomes "host-reachable-and-live" exactly when the camera's WiFi AP and
a PTP/IP session are up — a state the offline evidence cannot pin to the update
window. The live-round question (owner-gated): with WiFi on and a session
connected, enter the update flow and observe whether the session survives to the
confirm screen.

---

## 7. Reproduction and mutants

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
.venv/bin/python3 scripts/disassembly/t407_ptp_h_path.py            # 34 checks, exit 0
.venv/bin/python3 scripts/disassembly/t407_ptp_h_path.py --self-test # 41 checks (7 mutants)
```

Script SHA-256 `1baa4fe32fd916399821eb366169f824c04155c076c79589a9bceba2d1d8d91b`;
default stdout `3a33de00…06e040`, self-test `21e5a06d…cb6a7c`; deterministic.
Mutants caught: opcode base `0x902b→0x902c`, `add 0x15→0x14`, name cap
`0x28→0x29`, format literal `H:\%s` base +1, probe literal base +1, and the
0x9040/0x9041 case-target split. (`tests/` denied → `scripts/disassembly/t407_*`.)

---

## 8. Single best next experiment

Trace the UI mode-change path into the WiFi/PTP/IP layer: whether entering the
firmware-update UI posts `MSG_UI_WIFI_APCMD_CLOSE_SESSION` / `DEVICE_LOST` or
otherwise reaches `TurnOff WifiAp` (0x40583C18) / the PTPIP deinit. That is
offline and bounded, and it would convert the runtime precondition into a static
answer. If it shows no coupling, the remaining question is the live-round
observation above (owner decision).

---

## 9. Blind spots

1. Computed/indirect dispatch: the vendor case's data-write follow-up ops
   (0x905x) are not fully mapped; only the info step that opens `H:\<name>` is.
2. The PTP/IP session state during the update UI is a runtime fact.
3. The USB/PIMA lane's vendor-op support is scoped by BL-only evidence.
4. The Linux side is read only for the mount configuration; no daemon behaviour.
5. Static analysis only; nothing was executed.

*Offline, read-only. Report defects; do not fix. The lead owns canonical grades
and the Linear record.*
