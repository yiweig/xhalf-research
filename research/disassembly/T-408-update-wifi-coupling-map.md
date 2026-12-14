# T-408 — does the update UI couple into the WiFi/PTPIP session? No static coupling

**Task:** T-408 (Linear `XHF-646`; follows T-404 `a1c77e2`, T-405 `c9a561e`/`736519b`,
T-406 `ff2351e`, T-407 `d3f581e`). **Role:** `disassembly-analyst`.
**Date:** 2026-12-13. **Mode:** offline, read-only, in-slice. No camera, live
work, build or new extraction; the `.brn` route untouched.

**Verdict: not coupled.** Entering the firmware-update UI — staging, confirm
screen, post-confirm engine — posts **no** WiFi message, calls **no**
WiFi/PTPIP stop/deinit/event function, and makes **zero** references to the
session-state base `[0x413DA514]`. The WiFi close/device-lost messages come from
the PTP/IP connection layer on actual connection events. The update does not kill
the session; the lane's liveness remains the runtime WiFi-AP/session state. The
only residual coupling is runtime (task scheduling, WiFi-core policy, disk
contention) — **PROVISIONAL/UNKNOWN**, not statically decidable.

---

## 1. The update handlers' posts (census)

| Handler | Post site | Field / id | WiFi-range? |
|---|---|---|---|
| Boot handler `0x4048A2F0` | `0x4048A378 EBFDD8A4 bl 0x40400610` with `0x4048A374 E59F0328` → `0x58510000` | waits for a UI event; the helper posts `0xF0000000` at `0x40400628 E3A0020F` | no |
| SetupMenu handler `0x40498A40` | `0x404992B0 EBEF581E bl 0x4006F330`; `0x404992CC E59F0094` → `0xF2000080` | UI queue posts `0xF6000032` / `0xF2000080` | no |
| Post-confirm `0x405AEDAC` | `0x405AEDD0 E3A0360F` (`0xF00000`), `0x405AEDD8 E3A00002`, `0x405AEDDC EBEC362B bl 0x400BC690` | driver dispatch, command 2 (storage/update control) | no |

None of these is a `0xFC0001xx` WiFi message, and none targets the WiFi/PTPIP
task.

---

## 2. The WiFi/PTPIP message set and its dispatcher

`0x404DB500` (the WiFi/PTPIP UI-event dispatcher) switches on `0xFC0000xx/1xx`
ids. The session-relevant cases:

| Message | Case target | Evidence |
|---|---|---|
| `0xFC000102` (smartphone connection) | `0x404DDB3C` | `0x404DB674 3A000930 blo` |
| `0xFC000103` (close session) | `0x404DDB80` | `0x404DB668 E59F2E78` (`=0xFC000103`), `0x404DB670 0A000942 beq` |
| `0xFC000104` (device lost) | `0x404DDB88` | `0x404DB678 E2822001` / `0x404DB680 0A000940 beq` |
| `0xFC000105` | `0x404DD804` | `0x404DB690 EA00085B` |

---

## 3. Reaching analysis for the stop functions

`TurnOff WifiAp` (`0x40583C18`, logs `"TurnOff WifiAp [%d]"`) and the PTPIP
deinits are **not reachable from the update handlers**:

| Stop function | Callers |
|---|---|
| `TurnOff WifiAp 0x40583C18` | `0x404DDBE8` (WiFi event case, `DEVICE_LOST`), `0x40524058` (power path), `0x40671F40` (WiFi command dispatcher) — none is an update handler |
| `HcePTP_PTPIPDeInitial 0x405B9A70` | `0x404C9E10` (WiFi-interface deinit `0x404C9DF4`) |
| `HceWiFi_PTPIP_DeInit 0x4061931C` | `0x405FB494` (PTPIP WiFi-core IPC 0x5000 handler) |

The update handlers' complete BL sets (Boot `0x4048A2F0..0x4048A694`, SetupMenu
`0x40498A40..0x404992EC`, post-confirm `0x405AEDAC..0x405AEE58`) contain none of
`{0x405B9A70, 0x404C9DF4, 0x40583C18, 0x4061931C, 0x405FB430, 0x405B72F8,
0x405B740C, 0x405802A0, 0x4057AE4C}`.

The WiFi messages are posted by the connection layer on real events:
`0x405B73A8 E59F004C` (`0xFC000104`) on `REMOTE_WIFI_PTPIP_CONNECTION_END` /
`DEVICE_LOST`, and `0x40580534 E59F0CB8` (`0xFC000102`) in the OpenSession
handler (`0x405804B4`, after `0x405804C8 bl 0x4057EE50` = SetPTPSessionOn).

---

## 4. The session-state gate `[0x413DA514]`

* **Reader:** the PTP/IP receive path gates on byte 0 == 1
  (`0x405802C0 E5D63000 ldrb r3,[r6]`; `0x405802C8 E3530001 cmp r3,#1`).
* **Writers:** in the connection layer — the connection-selection event stores 1
  into a pointed-to word (`0x405B738C E5953010 ldr r3,[r5,#0x10]`;
  `0x405B7394 E5832000 str r2,[r3]`), and OpenSession calls SetPTPSessionOn.
* **Update path:** the session base is referenced **127** times in the slice, and
  **zero** of those references lie in the update ranges (Boot, SetupMenu,
  post-confirm). No update-path code sets or clears the gate.

---

## 5. Indirect coupling (runtime only, PROVISIONAL/UNKNOWN)

No held-code call/message/write couples the update to the WiFi task. The
remaining possibilities are runtime, not static:

1. **Scheduling/queue effects** — the PTP/IP receive task vs the UI/update task
   priorities and the 165 MB staging copy; no static priority dependency is
   visible.
2. **WiFi-core policy** — the WiFi core (a separate processor) could close the
   session on its own event (the `0xFC000104` posts come from remote `0xF8xx`
   events); whether the camera's UI mode influences that policy is not in the
   held APP code.
3. **Disk contention** — the PTP/IP lane writes `H:\<name>` while the update
   engine unmounts/raw-writes the disk (`"Must unmount disk%d first"`, T-406);
   a concurrent send could fail or block. This is a race interaction, not a
   designed stop.

These are named as PROVISIONAL/UNKNOWN; none is a confirmed coupling.

---

## 6. Grades and the graded verdict

| Link | Grade |
|---|---|
| Update handlers post no `0xFC0001xx` WiFi message | **CONFIRMED** (post census) |
| Update handlers call no WiFi/PTPIP stop/event/receive function | **CONFIRMED** (BL census in the three ranges) |
| Update path never references/writes `[0x413DA514]` | **CONFIRMED** (LDR census, 0 in-range) |
| WiFi close/device-lost messages are connection-layer events | **CONFIRMED** (`0x405B73A8`, `0x40580534`) |
| Any indirect runtime coupling | **PROVISIONAL/UNKNOWN** (named above) |

**Verdict: not coupled (static).** The update UI does not kill the WiFi/PTPIP
session, so option B is **not** closed by a static stop. The lane's liveness
during a given update remains the runtime WiFi-AP + session state — a single
live-round observation the owner could authorize, not a static analysis result.

---

## 7. Reproduction and mutants

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
.venv/bin/python3 scripts/disassembly/t408_update_wifi_coupling.py            # 30 checks, exit 0
.venv/bin/python3 scripts/disassembly/t408_update_wifi_coupling.py --self-test # 35 checks (5 mutants)
```

Script SHA-256 `de4be46f85262d08dce56c97edf55908f21865353deee8fb752390b5f9b05e24`;
default stdout `107d522d…906582`, self-test `2b351833…1e000f`; deterministic.
Mutants caught: WiFi case-id `0xFC000103→0xFC000104` (routes close-session to
device-lost), update post-id `0xF6000032→0xFC000103` (enters the WiFi range),
AP-off call target `0x40583C18→0x40583C1C`, session base `0x413DA514→0x413DA518`.
(`tests/` denied → `scripts/disassembly/t408_*`.)

---

## 8. Single best next experiment

The static coupling is exhausted. The next input is the **live-round
observation** (owner-gated): with the camera's WiFi AP on and a PTP/IP session
connected, enter the firmware-update flow and observe whether the session
survives to the confirm screen (no payload, no write). If it survives, the lane
is live during the window and the owner's option B has its runtime precondition
confirmed; if it drops, the drop's trigger (WiFi core policy) is the next
offline/ROM question. A secondary offline step would be the WiFi core's
UI-mode policy on the Linux/wifi side, but that needs a new component review.

---

## 9. Blind spots

1. Computed/indirect calls and the message *consumers* outside the held APP are
   not modelled; the censuses are BL/pool-word based.
2. The WiFi core's own policy is outside the APP.
3. Task prioritisation and the staging-copy scheduling are runtime facts.
4. The exact byte-0 writer of `[0x413DA514]` is in the connection layer (the
   connection-selection store and SetPTPSessionOn are the strongest candidates);
   the update path does not touch it either way.
5. Static analysis only; nothing was executed.

*Offline, read-only. Report defects; do not fix. The lead owns canonical grades
and the Linear record.*
