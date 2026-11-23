# H12 live-session log (the operational record)

**Approvals:** the owner approved the hardware session 2026-11-23 ("connect the
camera and try things"), then asked the lead to drive it live over the cable.
Scope: the runbook's Phases 0–3 (passive / reversible / restorable RTC writes);
NO firmware flashing, NO system-file writes; Phase 4 (payload transfer) needs its
own go. The owner's machine: this Mac; the lead drives all software.

## Live results so far (all recorded against the validated map)

1. **Phase 0A CONFIRMED.** Camera (Model string "X-HF1", FUJIFILM, PTP serial
   `5935…4a5F`, bcdDevice 0x200) boots normally; cable-in → enumerates as
   `04cb:030a` "USB PTP", ONE interface (class 6), 3 endpoints.
2. **Personality gate CONFIRMED.** The EUC class request (`SET_CUR`, wValue
   0x1C00, wIndex 0x0503, data `[3, 0x20, 0, 0, "sys 4", 0]`) sent in the PTP
   personality: accepted at HW level, never answered (timeout), then string
   descriptors degrade → the request sits queued-unserviced (matches the map:
   the queue posts, no handler in this personality). A USB reset (`dev.reset()`)
   clears the wedge.
3. **A complete PTP channel works** (claim interface 0; command/data/response
   containers; GetDeviceInfo OK). **OperationsSupported (26):** standard
   0x1001–0x101b + vendor `0x9601, 0x9602, 0x9614, 0x9812, 0x9801–0x9803,
   0x9805`. **`0x9040` is NOT offered on USB** (matches the map: the
   AMPFS-write opcode is the NETWORK edge's).
4. **Phase 0B (cable-at-power-on): the camera came UP as USB PTP** (not dark —
   a divergence from the simplest map reading). The ops set is IDENTICAL to the
   normal boot; PTP storage: ONE store `0x10001` ("External Memory", the SD).
   Screen shows the usual "USB" black screen. Open question recorded: which
   boot arm actually ran (the early-gate cable-sample nuance vs a live attach
   path F65 missed). The owner reports everything else on the camera is normal.
5. **The WiFi edge.** The camera's connections menu offers pairing (no manual
   WiFi toggle — matches the map's UI-gated AP-start). With the FUJIFILM X app
   on the owner's phone: the camera's AP comes up as **`FUJIFILM-X-HF1-0976`**
   (rssi -31), password `5+TTJRA80x7uO25uZ8BA`. The phone joins it.
   - The Mac CANNOT join while the phone is connected (`-3913 tmpErr` on both
     the networksetup and the CoreWLAN `associate` paths).
   - The moment the phone's WiFi drops, **the camera tears the AP down** —
     the network is single-client and app-connection-gated (a live confirmation
     of the map's pairing-driven AP lifecycle).
   - While the Mac (wrongly) sat on the home XFINITY net, the scan of
     10.0.0.1 was the home router (not the camera) — corrected; no camera
     network was ever scanned from inside.

## The current plan (in progress): the Mac becomes the app

The camera's network side is a one-client private channel for its app. To reach
it, the Mac must perform the app's half of the pairing: **the Bluetooth
handshake** → receive the WiFi credentials → join the camera's AP → talk to the
network services (where the `0x9040` file-write lane lives).

Tooling ready: **`.venv/`** in the repo root (uv-created; `bleak` + `pyusb`
installed; bleak verified working — BLE scan sees household devices). Next
steps: (1) the owner puts the camera into pairing mode ("searching");
(2) BLE scan → find the camera's advertisement; (3) connect + dump the GATT
services/characteristics; (4) reconstruct the app's pairing write; (5) the
camera brings the AP up with the Mac as client.

## Artifacts & state

- Runbook: `research/runbooks/h12-first-hardware-session.md`; tool:
  `tools/h12/euc-send.py` (with the claim-free send path; **its post-`9cbf1f1`
  patches are committed with this log**).
- USB watcher running (pid recorded in the log dir): log at
  `/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/h12-session/usb-watch.log`.
- The home network: XFINITY, gateway 10.0.0.1 (NOT the camera). The camera's
  AP would hand out its own subnet (unobserved from inside so far).
- Pending owner action: **put the camera into pairing mode.**
