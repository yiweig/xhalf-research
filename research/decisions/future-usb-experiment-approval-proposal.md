# Future USB experiment — approval proposal (Gate 2: passive enumeration capture)

**Task:** T-097 (documentation only). **Date:** 2026-11-14.
**Companion:** `research/decisions/ram-execution-route-selection.md` (route decision; Gate 2 is defined
there). This file is a **separate, separately approvable plan** for the best candidate experiment. It
performs no analysis, contacts no device, and builds nothing.

> **AUTHORIZATION.** No part of this document is authorized. It is a proposal for the owner to accept,
> narrow, defer or reject. Nothing here may be executed on the strength of the route memo, of a
> previous approval for a different task, or of an approval for a different step in this document.
> Each numbered step below would need its own explicit approval with the stated scope and STOP
> conditions.

---

## 0. Exact purpose (one paragraph, with the falsifiable claim it tests)

Determine **which USB personality the camera presents on a cable connection, and what endpoint set that
personality exposes**, using only standard host enumeration and receive-only capture — no vendor
request, no Fujifilm software on the host, no filesystem mount. The purpose is to test one
decision-relevant claim and nothing else:

> **Claim U-R (from T-092 §3, PROVISIONAL):** attaching a cable can put the device into USB personality
> index 0 (mode 4, `SP5K_USB_MODE_APITEST`, the personality that hosts the vendor `0xFD` loader)
> **without** any user action other than the connection.

T-095 §2.2 weakened the supporting evidence: after its xref correction, the only non-calibration
mode-4 site with a **verified direct caller** is the UI mode-`0x7000` entry `0x405C88C4` (caller
`0x404D5C78`, mode word `&0xF000 == 0x7000`); the cable-conditional site inside `UIMode_CameraStart`
`0x40517B1C` has an **UNKNOWN** condition bit and, since the correction, **no resolved invoker**. So
U-R currently rests on one PROVISIONAL branch and one unresolved dispatcher.

A capture can **falsify** U-R (device presents mass-storage/PTP/HID on plain attach, repeatably) or
**raise** it (a vendor-class interface appears). It cannot confirm the loader is reachable in a usable
sequence, and it says nothing about execution. That asymmetry is the whole justification for the
experiment: it is cheap, it is bounded, and its negative result is as useful as a positive one.

**What this experiment is not.** It is not a step toward transmitting the `0xFD` family. It does not
test byte ingress, endpoint *binding* (which endpoint the device's receive routine drains), ordering, or
executability. It cannot advance H12 or H13.

---

## 1. Prerequisites — all must hold before any cable is connected

| # | Prerequisite | Why it is a prerequisite | State today |
|---|---|---|---|
| **P1** | **Endpoint-binding static resolution attempted first** (Gate 1 in the route memo): `0x401E06CC` callback registration, `0x401DFE4C`/`0x401DFE88` core init, `USBUVC15.BIN`/`USBHIDE.TXT` descriptor blobs — with a written result | Without it, an enumerated endpoint list cannot be interpreted: we would not know whether an observed endpoint is the one the receive routine drains, or whether the vendor personality is even expected to expose bulk OUT. The capture would then produce a data dump, not a test | **Not done.** Offline, zero device risk |
| **P2** | A written statement of which personality the mode→index map predicts for each UI state under test (`FF 03 01 02 00 01 04` at `0x40B74837`; only mode 4 → index 0) | Otherwise "we saw vendor class" is an observation without a prediction, and cannot be scored | Available from T-092/T-095; needs writing down for the operator |
| **P3** | A capture host that can be shown to issue **no vendor request**: no Fujifilm/FRM/ISP utility installed, no vendor driver, no service that polls the device | The dominant hazard of this experiment is not the cable, it is host software. A sibling host tool that issues `0xFD/0x04F7` exists in the record (T-067); it must not be on the machine | Owner to confirm; verifiable by capturing the host's own traffic first |
| **P4** | **Filesystem automount disabled and verified** | If the device presents a mass-storage personality, a desktop OS may mount the volume and write metadata (`.Trashes`, index files, resource forks, journal replay) — a **persistent write to the card**, i.e. exactly the class of side effect this programme is trying to avoid | Owner/operator to verify before connection |
| **P5** | The operator can observe the camera's display and physical state during the test, and record them | The personality under test may be a function of the camera's UI mode; without the display state the result is uninterpretable | Operator present |
| **P6** | Owner chooses the passivity option (§2.2) and the starting UI state (§2.3) explicitly | These change what the experiment means | **Owner decision required** |

**P1 is not optional and not reorderable.** If P1 returns the decisive negative ("the binding is set
outside the package"), this experiment's endpoint half becomes uninterpretable in advance; only the
personality half survives, and the owner should decide whether that alone is worth the cable.

---

## 2. Scope of interaction

### 2.1 What "passive" can and cannot mean here

**There is no electrically inert USB observation.** A cable supplies VBUS (the camera powers/charges and
its USB PHY wakes), presents a data peer (the device sees connect and reset signalling), and the host
stack issues **standard** requests (`GET_DESCRIPTOR`, `SET_ADDRESS`, `SET_CONFIGURATION`, possibly
`GET_STATUS`/string descriptors). Those are device-visible events that change device state. A capture
therefore cannot be described as "passive" in the sense the UART tap plan uses the word.

The honest label is **`receive-only host behaviour`**: we do not transmit any vendor request, and we do
not write to any storage the device exposes. That is a property of *our host software*, verifiable in
the capture, not a property of the electrical connection.

**Consequences to state plainly, and not to paper over:**
- The connection **powers and charges** the camera. This is normal use and has no known firmware effect.
- The connection **may change the camera's UI mode** — that is a hypothesis under test (`0x405C88C4`,
  `UIMode_CameraStart`), not an accident.
- The connection causes the camera to **respond** to standard requests. Bytes leave the device. That is
  the measurement.
- Any claim of the form "we only listened" is false and must not appear in the report.

### 2.2 Owner decision A — passivity option (the memo does not choose)

| Option | What it means | Risk | What it can answer |
|---|---|---|---|
| **A1 — Cable attach, receive-only host** (recommended *if* the owner accepts a non-inert connection) | Connect the camera to a prepared capture host; record all bus traffic; issue nothing beyond what the OS stack does; disconnect. | Device-visible state change; charging; possible UI mode change; standard requests answered. No storage write if P4 holds. | Which personality appears on attach, and its endpoint set. Falsifies or raises U-R. |
| **A2 — Defer until an earlier-stage artifact exists** | Do not connect. Pursue NAND/BootROM/first-stage acquisition instead. | None to the device; availability unknown. | Nothing about USB; potentially everything about selection. |
| **A3 — "True" passivity** | Not available. | — | — |

**No option is authorized by this document.** If the owner's risk threshold excludes energising the
device's USB interface for a non-decisive question, A2 is a legitimate answer and this proposal should
be archived rather than argued with.

### 2.3 Owner decision B — starting UI state (changes the meaning of the result)

| Option | Start state | Interpretation of a vendor-class result | Interpretation of a mass-storage result |
|---|---|---|---|
| **B1 — Quiescent** (camera in its normal shooting or playback state, screen on, no USB menu) | Tests the *default* behaviour, i.e. U-R as stated ("attaching a cable"). | Strong support for U-R: the personality is chosen on attach without user action. | Falsifies U-R for the default path; the cable-conditional branch in `UIMode_CameraStart` is not taken in this state. |
| **B2 — Deliberate USB/PC-connection screen** (the camera's own menu action, as a user would) | Tests the *UI-selected* personality, which is the path `0x405C88C4` (mode word `0x7000` → mode 4). | Expected by the map; corroborates that the UI path reaches personality 4, and that a vendor interface is what a user would see. | Contradicts the hypothesis that the `0x7000` UI entry selects index 0 — a genuinely informative contradiction. |

B1 answers the question as posed in the route memo. B2 answers the question that actually gates the
loader. **B1 and B2 are different experiments**; running both is two connections, and the owner should
approve them as two steps.

### 2.4 Explicitly out of scope

- Any vendor request (`0xFD`, `0x4F1`–`0x4F7`, `0x70`, `0x76`, `0x78`, `0x84`, or any other).
- Any firmware-update or service action in the camera's own UI.
- Entering calibration/test/`ClbtMode` or any debug path (see §5.2).
- Writing to the card, formatting, or letting the host "repair"/index a mounted volume.
- Any payload file, any trigger file, any modified image.
- Any second device, any teardown, any probe, any logic analyser.
- Any conclusion about execution, ingress or recovery.

---

## 3. Procedure sketch (descriptive only — this is not an authorization)

1. Prepare the capture host; install no vendor software; disable automount; verify P3/P4 by capturing
   the host's own bus with nothing attached.
2. Record the camera's state before connection: powered off/on, screen contents, battery indication.
3. Start the capture.
4. Connect the cable once. **Do not touch the camera's UI during the capture** (for B1) or perform only
   the single pre-agreed menu action (for B2).
5. Wait a bounded interval (short — seconds to a minute, enough for enumeration and any re-enumeration).
6. Disconnect. Stop the capture.
7. Record the camera's state after: screen, behaviour, whether it returns to its prior mode.
8. Preserve the raw capture unmodified with timestamps and host build details; annotate offline.

No step here is to be performed until the owner approves it, and step 4 in particular is a device
state change that the owner is approving, not a formality.

---

## 4. Observations and how each is scored

| # | Observation | Scored as | Meaning |
|---|---|---|---|
| O1 | Device enumerates at all; VID/PID recorded | **Measurement** (basic liveness) | The port is live, the host stack works. If **no enumeration**, see F1. |
| O2 | Full configuration descriptor: interface class/subclass/protocol, endpoint addresses and directions, `wMaxPacketSize`, `bmAttributes`, string descriptors | **Measurement** | The endpoint inventory. Only interpretable against P1. |
| O3 | Observed personality vs the mode→index prediction (P2) | **PASS** = vendor class appears in the predicted state; **FAIL** = a different class appears, repeatably | This is the test of U-R. For a *successful* enumeration, repeat it twice under identical conditions before scoring; if enumeration fails, see F1 and do not iterate. |
| O4 | Any vendor-class interface **and** a bulk OUT endpoint | **PASS (strong)** — corroborates both U-R and the existence of a bulk OUT path in the presented personality | Does **not** establish binding; that is P1's job. |
| O5 | Stability: re-enumeration, disconnects, repeated descriptor reads | **Measurement** | A device that re-enumerates repeatedly is a robustness hazard for any later step; record, do not "fix". |
| O6 | Camera display / behaviour change during the capture | **Measurement** | Evidence for which UI mode the connection triggers. |
| O7 | Any **unexpected** traffic — a vendor request we did not intend | **STOP** (§7, S1) | Something on the host is not under control. Abort and report. |
| O8 | Any host prompt to mount, format or "scan" a volume | **STOP** (§7, S2) | Automount was not actually disabled. |

**F1 — no enumeration.** Ambiguous by construction: cable, port, host stack, host power, camera
power state, or a device that does not enumerate in that state. Do not interpret as "no USB
personality". Resolve at most once with a known-good cable/port and then stop; do not iterate.
**F2 — enumerates as mass storage on B1.** Falsifies U-R for the default path. That is a **useful
negative** and should be written up as such, not retried until it changes.

---

## 5. Persistent-state hazard analysis

### 5.1 Mode 4 must not be triggered *by us*, and must not be *exercised*

Two distinct things, easy to conflate:

- **Mode 4 being selected** (personality index 0) is **not** a persistent write on the non-calibration
  paths. T-095 §2.2 (depth-1, plus depth-2 over-approximation) found **zero** save-helper calls for
  the four tasked sites: `usbt` (`0x4031D498`), `usbms` (prologue `0x4031D54C`), `UIMode_CameraStart`
  (`0x40517B1C`) and UI `0x7000` (`0x405C88C4`). If a cable attach selects mode 4, the expected
  persistent effect is **none**.
- **Exercising the loader family** is a different matter, and is forbidden here. `0x4F7` (and the
  `0x4F1` tail) program the handoff and leave the state byte at 6 with no reset; `0x4F3` bulk-receives
  `len` bytes and zero-fills `0x3E00` at `0x3F000200`; `0x70` allocates; the members `0x4F2`,
  `0x4F4`–`0x4F6` were not characterised for side effects in the sources. The eventual stub path
  contains the `dst == 0x40000000` special case, whose **stock** block writes
  `0x10001300 := 0x12345678` (APP `0x40000228`) — the very word the updater's DRAM-restore decision
  reads, subject to the derived "which bytes sit at `0x40000200`" condition in the route memo §A8.
  **No vendor request is sent in this experiment**, which is what keeps this entire class out of reach.

**Residual within §5.1:** if the device selects mode 4 on attach, it sits in a personality whose
receive path is armed by any subsequent `bit7==0 && wLength≠0` request. Since we send none, nothing
arms. This is a property of our host behaviour, and P3 is what makes it checkable.

### 5.2 Calibration paths excluded

The calibration entry `0x405DD4F0` contains an **unconditional** `A:\RO_RES\COLDDATA.BIN` save in its
initializer (`0x405DAA2C → 0x40518C10 → 0x40125E4C`, Finding #39 lineage; T-095 §2.2 corrects the depth
to ≥ 3, not depth-1). `clbt usb <n>` has six direct save-helper calls in its own body
(`0x40522BA8`), and one `Deb_System` sibling case writes COLDDATA. None is reached by USB enumeration:
they are console commands and service/tool UI entries, and no step here enters either. **This experiment must not enter any
calibration, test, `ClbtMode`, or service screen, and must not use the debug console.** No console is
required by any step above.

### 5.3 Media (card) writes via host automount

The only plausible persistent channel in a receive-only capture is **not firmware**: it is the host
writing filesystem metadata to a mounted volume if the camera presents mass storage. P4 exists for this
reason. A card write is not a firmware write, but it is a persistent, owner-visible change and is
excluded by this proposal's scope.

### 5.4 What is *not* a hazard here

- Charging / VBUS: normal operation; no known persistent effect.
- Standard descriptor requests: the device answers; no storage primitive is involved.
- The connection selecting a personality: bounded to zero save-helper calls as above, for the
  non-calibration sites.

### 5.5 What remains unknown and is therefore residual risk

Whether `0x10005104` / `0x10000020` / `0x10000021` / the gate word are written by **any** path reachable
from a connection. The record shows they are written by the stub special case, which is not reachable
here. Survival of SoC register state across reset is **UNKNOWN** in any case (T-094 §7), so the
statement "this experiment writes nothing persistent" is a **bounded negative**, not a proof.

---

## 6. Residual device risks (accepted if the owner approves A1)

1. **Connection transients** — ESD, connector wear, a cable that is electrically out of spec. Mitigated
   by using the camera's own cable/port and a known-good host.
2. **Unexpected device behaviour** on a personality we have not observed — a hang, a blank screen, a
   failure to return to the previous mode. Recovery would be an ordinary power cycle; that expectation
   is an **assumption** about an earlier stage (not evidenced), and the owner should know that.
3. **Automount / host-side write** — mitigated by P4, detected by O8.
4. **Host software issuing a vendor request** — mitigated by P3, detected by O7.
5. **Interpretation risk** — the largest one. A single connection with an uncontrolled prior UI state
   produces an anecdote. Repeatability and a pre-declared prediction (P2) are the only things that make
   it evidence.

---

## 7. STOP conditions (each is an immediate abort, not a retry)

- **S1.** Any vendor request appears in the capture that we did not intend → a host component is not
  under control. Stop, disconnect, preserve the capture, report.
- **S2.** The host offers to mount, format, scan or "repair" a volume → automount was not disabled.
  Decline, disconnect, fix P4, and treat the run as void.
- **S3.** The camera enters any firmware-update, calibration, service or debug screen, or shows a
  progress/erase indicator → disconnect and report; do not interact with the UI to "back out".
- **S4.** The camera does not return to its prior mode after disconnect, or shows unexpected behaviour
  → stop the programme, do not reconnect, report before any further step.
- **S5.** The operator cannot see the display, or the pre-connection state was not recorded → the run
  is uninterpretable; do not start.
- **S6.** Any temptation to "just try" a vendor request to see whether the personality is active → the
  experiment ends there. That is Gate 3/Gate 4 territory, which the route memo assesses as **not
  available** (no non-mutating vendor operation exists in this family).

---

## 8. What a capture could and could not establish

**Could establish (if positive):** that the camera presents a vendor-class interface in a specific UI
state, with a specific endpoint set — i.e. that personality 4 is real, observable, and reachable
without any vendor command.

**Could establish (if negative):** that plain cable attach does **not** select personality 4 — firing
the route memo's switch trigger 3 and moving the decision toward earlier-stage artifact acquisition.

**Could not establish, under any outcome:** that the host's bulk bytes reach the channel `0x40056798`
drains (that is P1, static); that the received bytes are executed; that the destination is
instruction-coherent; that any RAM-only run is reversible; anything about a pre-main stage, recovery or
H13.

---

## 9. Statement of non-authorization (repeated deliberately)

This document authorizes **nothing**. It does not authorize connecting a cable, powering the camera,
running a capture, installing or removing host software, changing camera settings, or reading or
writing any media. Each of those is a separate owner decision with its own scope. The prerequisites in
§1 include an **offline** item (P1) that needs no approval beyond the existing read-only research
rules; everything after P1 does.

---

## 10. Provenance and limits

Facts quoted: T-092 (`f3687e0`) §2/§3 for the personality map, mode-4 sites and the type-3 connect
handler; T-094 (`a807948`) §7 for the special-case writes; T-095 (working tree) §2.2, §2.4, §4.2 for
the depth-1/depth-2 write census, the endpoint negative, and the `0xB34` gap; T-067/T-068 for the
sibling host artifact. No byte was re-read and no tool was run for this proposal. Grades: the
"no persistent write on non-calibration mode-4 paths" statement is CONFIRMED (scoped: depth-1 direct
calls, depth-2 over-approximation for four sites); the "attach may select mode 4" statement is
PROVISIONAL; "survival of SoC register state across reset" is UNKNOWN.
