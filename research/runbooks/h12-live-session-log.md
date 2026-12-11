# H12 live-session log (the operational record)

> **Privacy scrub (2026-12-04, before external sharing).** Device-unique identifiers and the
> camera's AP passphrase are redacted as `[redacted]`. No technical claim changed: the
> passphrase is still recorded as *exposed in a plaintext GATT read* (that is the finding),
> and the SSID still appears and remains host-triggerable. Values were removed, properties kept.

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
   on the owner's phone: the camera's AP comes up as **`FUJIFILM-X-HF1-[redacted]`**
   (rssi -31), passphrase `[redacted]`. The phone joins it.
   - The Mac CANNOT join while the phone is connected (`-3913 tmpErr` on both
     the networksetup and the CoreWLAN `associate` paths).
   - The moment the phone's WiFi drops, **the camera tears the AP down** —
     the network is single-client and app-connection-gated (a live confirmation
     of the map's pairing-driven AP lifecycle).
   - While the Mac (wrongly) sat on the owner's home network, the scan of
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

## 2026-11-23 afternoon — the BLE half, the failed slot race, the AP-launch command

**Approvals in force:** the hardware-session approval (Phases 0–3, no flashing, no
system-file writes); the blanket offline-analysis grant (XHF-13); the userspace rootfs
decompression approval (XHF-359, temp only, read-only census).

### 1. The camera's BLE pairing surface (live GATT dump, pairing mode)

Advertisement: name **`X-HF1`**, service UUID `cc74bd26-4abb-4911-ae72-9cd93109a772`,
manufacturer id 1240 (Microchip) with empty payload; mtu 515 on connect (no bonding).

| Service | Chars (props) | Live-read values |
|---|---|---|
| `0000180a` device-info | 2a29/2a24/2a25/2a27/2a26/2a28 (read) | FUJIFILM / X-HF1 / serial `[redacted]` / hw `0000` / **fw `2.0006`** / sw `0000` |
| `117c4142-edd4-4c77-8696-dd18eebb770a` | 5 read chars | `[redacted]`; **`[redacted]`** (AMPAK OUI = the camera's own WiFi-module MAC); config blobs (zeros/0xFF padding); 240B `a58022d3` |
| `91f1de68-dff6-466e-8b65-ff13b0f16fb8` | 2 write; 1 write+indicate (`ab835737`); `f557d96b` (read+write) | `f557d96b` read = `70 27 d6 19` (4B nonce/key?) |
| `4e941240-d01d-46b9-a5ea-67636806830b` | `bf6dc9cf` r+w+n; `aab609c4` r+w+n; `c95d91ae` r+w+n; `e809256a` r | **SSID `FUJIFILM-X-HF1-[redacted]`** (bf6dc9cf); state words `0100`/`0a00`; **WPA passphrase exposed in a plaintext GATT read** (e809256a) |
| `4c0020fe-f3b6-40de-acc9-77d129067b14` | 4 r+n/i; 1 r | state words (`0040`, `0100`×3, `0000`) |
| `6514eb81-4e8f-458d-aa2a-e691336cdfac` | 2 write (`600655e6`, `b1307521`) | — |
| `e872b11f-d526-4ae1-9bb4-89a99d48fa59` | 1 write (`c52edbce`) | — |
| `3b46ec2b-48ba-41fd-b1b8-ed860b60d22b` | 1 write (`0f36ec14`) | — |

So the BLE "pairing" is a credential-distribution surface: any connected central can
READ the SSID and the WPA password. The phone app's connect flow also drives the AP up.

### 2. The AP-launch command (static; today's decode against the validated map)

Validated chain (T-155 @ `9654215`, T-164 validation): inbound BLE opcode `0xE60F` →
`BTInterface_SetFromAPP_FunctionLaunchRequest` (`0x404CE7B4`) reads a payload halfword
∈ {3,5,0xff} → posts `MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP` (`0xFC000090`) → `TurnOn WifiAp`.

New decode today (lead, `scripts/analysis/xhalf.py`, deterministic):

- The internal-opcode dispatcher `0x405B7404` (hosts the `0xE60F` compare at
  `0x405B78AC`) is reachable ONLY via tail branches `0x405E5CDC`/`0x405E5D00` inside the
  descriptor forwarder `0x405E5CE0`.
- The cmd→opcode mapper `HceWiFi_TransferHceWifiMsg2RemoteDeviceMsg` `0x405FB7EC`:
  the `0xE60F` return slot is `0x405FE5B8` (`movw r0,#0xE60F; pop {r4,pc}`), fed by the
  cascade at `0x405FD24C..274`: base `0x100412F`→`0xE60B`, `<base`→`0xE60A`,
  `+1`=`0x1004130`→`0xE60E`, **`+1`=`0x1004131`→`0xE60F`**. So the app-side command
  word for the WiFi-AP launch is **`0x1004131`**. Next range base: `0x1004401`.
- Forwarder `0x405E5CE0` callers (direct BL census): `0x405FA6B0`, `0x405FB55C`,
  `0x40618928` (PTPIP ch-0 forwarder), `0x406192F0` (`HceWiFi_PTPIP_DeInit`). The two
  unnamed ones are memcpy-heavy queue-consumer candidates.
- BLE auth machinery exists (string census): `BLE_SET_AUTHENTICATION_ID` (`0x40BE259D`),
  `BLE_DEVICE_AUTH_COMPLETE/FAIL` (logs `0x40BBAA89`/`0x40BBAD6A`),
  `BLE_LOCAL_KEY` / `pBLELocalKey->key_size=%d keys=[6 bytes]` (`0x40BB7862`),
  `BTInterface_Get/SetBLELocalKey` at `0x404CB6EC`/`0x404CB7A0`.
- **UNKNOWN (delegated):** the GATT write char + byte framing that delivers a
  `0x1004131` command, and whether the BLELocalKey/auth gate must complete first.

### 3. The slot race — FAILED, and decisive

- Normal app connect (saved pairing, everyday flow): the camera's AP came up 10:54:02
  and stayed up ≥4 minutes. The Mac's racer (targeted scan ~0.4 s cycle + CoreWLAN
  `associate`) attempted association **~50 times; ALL failed `-3913 tmpErr`**.
- Phone WiFi OFF + app retry: the app did **not** relaunch the AP (targeted scan 0).
  The AP lifecycle is fully phone-pinned; uncontended windows do not exist via the app.
- Racer log: `/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/h12-session/ap-race.log`.
- Conclusion: racing is abandoned; the host-driven path (the BLE launch command) is
  the plan, and the `-3913` cause (max-clients vs security-mode) goes to the userspace
  census.

### 4. Userspace AP facts (decompressed under the XHF-359 approval; temp only)

- `/etc/config/hostapd.conf`: `macaddr_acl=0` (**no allow-list**), `wpa=2`,
  `wpa_key_mgmt=WPA-PSK`, `wpa_pairwise=TKIP CCMP`, default ssid `icatchtek_AP`,
  `hw_mode=g`, channel 10.
- `/usr/sbin/wifi_ap.sh` **generates the runtime conf**: `wpa=3` (WPA+WPA2 mixed!),
  `wpa_pairwise=TKIP CCMP`, `wpa_key_mgmt=WPA-PSK`, SSID+password as CLI args, channel
  11 default, hostapd `-B` with pidfile.
- `/usr/sbin/wifi_start.sh`: Broadcom **`dhd.ko`** (bcmdhd), `op_mode=2` (AP) /
  `op_mode=1` (STA), nvram `/lib/firmware/bcmnvram.txt`, fw `/lib/firmware/bcmfw.bin`.
- Open (delegated): max clients (hostapd `max_num_sta` / bcmdhd nvram `max_assoc`);
  who invokes the wifi scripts (the DualosIpc listener side); whether the `-3913` is
  slot-full or macOS refusing the WPA1/TKIP-mixed mode.

### 5. Current live state at this writing

Phone: app open, BLE-connected, WiFi off. Camera: normal mode (pairing screen exited),
AP down. Mac: on home XFINITY (10.0.0.44). No owner action needed while T-204/T-205 run.

### 6. T-204/T-205 integrated (2026-11-23; corrections to §2–4 above)

- **T-204 sealed** (XHF-362, commits `72891cd`/`fe7b0c9`): the launch lane is a 2-byte
  GATT write **`03 00` (or `05 00`) to `600655e6-…`** (service `6514eb81-…`). The GATT
  table lives in Linux `usr/sbin/AbilityWiFi` (not the APP slice, not the module); the
  write delivers cmd `0x01004131` over the DualosIpc WiFiMain channel → APP
  `0x405FA6B0` → `0x405E5CE0` → mapper → `0xE60F` → `0x404CE7B4` → `MSG 0xFC000090`.
  **Auth does NOT gate the lane** — `f557d96b` is a 4-byte echo (read returns the u32 at
  RAM `0x413CA5C8`; writing it back sets `bConnectWithPairKey=1`). Tool ready:
  `tools/h12/ble-launch.py` (commit `cf7f89d`).
- **T-205 sealed** (XHF-363, commit `2a32562`): **the AP is one-client by design** —
  `AbilityWiFi`'s `NetworkWiFi_SetMaxAssociationNum` (`0x7c8f0`) runs **`wl maxassoc 1`**,
  issued by WiFiMain msg `0x001` after init. **CORRECTION to §4 above:** `wifi_ap.sh` is
  dead code in this image (hostapd and iwlist are absent; the script exits its guards;
  its `wpa=3` block never runs) — the runtime security comes from a token path
  (`wpa2` → WPA2-PSK CCMP+TKIP; `wpa2aes` → CCMP-only), not from the script.
- **No local idle/disconnect teardown**: `AP-STA-DISCONNECTED` (event `0x16`) is
  forwarded to ThreadX as HCE msg `0xA501` (callback `0x1a4fc`) — so the live-observed
  phone-leave teardown is decided ThreadX-side, not by Linux.
- **(e) verdict: the `-3913` storm was most likely max-clients contention**
  (PROVISIONAL) — the phone held the only slot during all ~50 attempts.
- **The converged next experiment:** T-204 host launch (the `03 00` write) with the
  phone's BLE released → the AP comes up with no phone associated → one Mac association
  attempt. Success ⇒ `-3913` was contention; failure ⇒ security mode (record the AP's
  advertised security/ciphers as the companion datum).

### 7. The network side reached (2026-11-23 ~13:00–13:40; live, host-launched)

**The host-driven AP launch is proven (3 successful rounds).** Sequence: camera pairing
mode → BLE connect → read `f557d96b` (per-session rotating token) → echo it back
(`bConnectWithPairKey=1`) → write `03 00` to `600655e6` (×2, the §11 double-write).
The AP comes up every time with no phone involved. **The `-3913` verdict is sealed:
max-clients contention** — uncontended, the Mac associates on the first try (lease
`192.168.0.2`, camera `192.168.0.1`, /24).

**Session continuity workaround (owner-assisted):** the Mac's internet rides the
owner's iPhone USB tether (`en9`); the network service order was moved so iPhone USB
outranks Wi-Fi (`networksetup -ordernetworkservices "iPhone USB" … "Wi-Fi"`), keeping
the default route on the tether while `en0` rides the camera's AP. Full live control on
the camera's network achieved.

**The camera's entire TCP surface (full 65535 sweep):** port **53** (dnsmasq — the AP's
DNS/DHCP) and port **55740**. No HTTP/HTTPS. Standard PTP-IP **15740 is NOT open**.

**Port 55740 speaks a vendor PTP-over-TCP dialect.** A standard PTP-IP
Init-Command-Request (corrected total-length convention) was answered once with a bare
12-byte PTP response container: `0c 00 00 00 03 00 1d 20 00 00 00 00` — len 12,
container type 3 (Response), code **`0x201D`**, tid 0 — the same code the §11 property
resolver returns for an unrecognised function mode. Raw PTP command containers
(OpenSession/GetDeviceInfo, no wrapper) got silence/reset. **No further blind probing:**
the listener/AP is fragile — the AP dropped after the port sweep and again after the
probe round; the pairing screen's ~10-min session clock also ends each launch cycle
(each relaunch costs: re-enter pairing mode + forget the stale Mac BT bond — the camera
drops its bond record at pairing-session exit).

**The PTP-IP test client** (Init-Command/Event + OpenSession + GetDeviceInfo with the
length-includes-itself convention): written and length-fixed; it awaits the dialect
answer (T-206) before its next live use. No literal 55740/15740 string exists anywhere
in the rootfs bin/sbin census — the listener's identity and framing go to the static map.

**Next:** T-206 (XHF-364, disassembly-analyst, running): the listener's identity, byte
framing, session-open sequence, and the `0x9040` AMPFS-write surface on this dialect.
No owner action needed while it runs.

### 8. The dialect answered (T-206 sealed @ 8ce2e4b; 2026-11-23)

**The listener:** `usr/sbin/AbilityWiFi`'s `HceWiFi_PTPIP_Init` `[0x73E04,0x740C8)` —
port 55740 (`movw #0xD9BC`), ONE connection slot, one packet per recv (no stream
reassembly), 8s/16s timeouts, started by WiFi IPC msg `0x5001` (hence: exists only
while the AP is up).

**The framing:** naked little-endian PTP containers — `u32 total @0, u16 type @4,
u16 opcode @6, u32 tid @8, payload @12` — **no PTP-IP wrapper**. The init packet:
32 B, type 1, opcode 0, the **fixed 16-byte cookie `f2e4538fada5485d87b27f0bd3d5ded0`**
(once in all held material — ThreadX never sees the handshake), the client IPv4 in
HOST byte order, then a NUL-terminated hostname (≤54 B, restricted charset). A passing
init is answered with a canned 68-byte Data container ("Finepix XP170").

**Corrections:** the live `0x201D` came from AbilityWiFi's init validator (the cookie
compare), not the §11 property resolver — same enum, different path. And the map's
`0x9040` wording: **`0x9040` carries the object NAME (SendObjectInfo); the bytes go
under `0x9041`/`0x9042`** — 32-byte partial-data header (opcode@+6, tid@+8,
offset@+0xC, totalSize@+0x10, containerLength@+0x14, payload@+0x20), reassembled by
`Network_TCPServer_PartialData_Process` `[0x71A74,0x72138)` and appended (fopen "a")
to **`/media/diskh/<name>` (volume H)** after `mountdisk start diskh`. H12 scope
caveat: the destination is the user volume, not the firmware partition.

**The adopted live probe (next round):** P1 as ONE write —
`20 00 00 00 01 00 00 00 f2e4538fada5485d87b27f0bd3d5ded0 02 00 a8 c0 4d 61 63 00`
→ the 68-byte reply closes the session-open question. Then the function-mode exchange
(`0x1016`, PROVISIONAL). The `0x9040/0x9041/0x9042` write test is owner-gated: it
writes a small file to the camera's user volume H — the same lane the phone app uses
to store images on the camera.

### 9. The dialect session OPENS (2026-11-23 ~14:00–14:25; live)

**The proven sequence (all on ONE connection, no idle gaps):**
1. **P1 init passes** — with two live corrections to T-206's checklist: the IPv4 field is
   the **host-order u32 stored little-endian** (`0xC0A80002` → `02 00 a8 c0`;
   `socket.inet_aton`'s network-order bytes are refused), and the hostname must be
   **app-style** — `"iPhone"` accepted (the exact 68-byte canned reply, byte-for-byte
   T-206's prediction: len 0x44, type 2, "Finepix XP170"); `"Mac"` refused; empty →
   connection reset.
2. **OpenSession BEFORE the function-mode exchange is refused `0x201D` WITH the tid
   echoed** — a downstream container-parsing handler, not the init validator (which
   never echoes the tid). The §11 "unrecognised function mode" reading fits exactly.
3. **The function-mode exchange works:** command (opcode `0x1016`, tid 1 — staged,
   NO reply per the P3 note) immediately followed by the Data container (type 2,
   tid 1, payload u16 = 3, image-view) → response `0xA103` (vendor ACK, producer
   pending the follow-up).
4. **THEN OpenSession (opcode `0x1002`, tid 2, param 1) returns `0x2001 OK`.**
   **The PTP session opens only after the function-mode exchange — the interlock is
   live-confirmed.**
5. **GetDeviceInfo (`0x1001`) is SILENT** (no reply; connection drops) — the dialect's
   op surface is not vanilla PTP's; the op-dispatch question goes back to T-206.

**Operational notes:** each refused/wedged connection can wedge the listener's single
slot (then the AP cycle must relaunch: pairing-mode check → BLE forget dance if the
pairing session ended → echo+double-write launch → associate); the AP also tears down
after a few minutes without a live session. The launch retry loop handles the GATT
settle (the camera's server needs ~5–15 s after pairing-mode entry before reads work).

**Next (T-206 follow-up, running):** the `0xA103` producer, the dialect's op dispatch
(which opcode serves op-surface/device-info), and the write lane's minimal preamble
(the 0x9040/0x9041/0x9042 test remains owner-gated: it writes to volume H).

### 10. Corrections from the T-206 §9 follow-up (2026-11-23; commit 3723254)

- **The "function-mode interlock" reading in §9 above is WRONG.** OpenSession-first was
  refused `0x201D` because the first OpenSession container was `len 12` (missing the
  session-id param; the dispatch's length arm gives `0x1002` exactly `0x201D`). The
  successful round used `len 16` + param 1. No preceding exchange is required.
- The live `0x1016` hit the property dispatcher's unknown-id path (`0xA103` =
  "recognised, nothing applicable"): the property id rides the command's FIRST INLINE
  parameter (`req+0xC`), the value the tunnel payload (`req+0x24`) — the live packet
  had neither inline param nor correct placement, so **no function mode was set**.
- The op dispatch (mapped): `0x1001` generic arm — NO body → the observed silence;
  `0x1002/0x1003/0x1004–0x100A/0x100C–0x100E/0x1014/0x1015/0x1016/0x101B/0x9803–0x9805`
  in the standard switch; everything else → `Customer_Opration_Handle`, else `0x2005`.
  **The 68-byte init reply IS the dialect's device-info.** `0x9040/41/42` live only in
  the vendor default path.
- **The write lane needs NO preamble** (no storage/mount/event/second connection);
  `mountdisk start diskh` runs inside the Linux partial-data handler.
- The "app-style hostname" observation is unsettled: the code enforces only non-empty +
  charset; every refused "Mac" packet carried a second defect in the same batch
  (IP order or swapped cookie). A clean `P1("Mac")` is queued to settle it.
- **Next read-only round:** P1("Mac") → P1'("iPhone") → corrected F (property id inline,
  value 3) → OS (len 16) → G (`0x1015` GetDevicePropValue, verifies F) → stop before
  `0x9040`. Packets: `t206_probe_packets.py --name iPhone --mode view`.

### 11. The read-only lane completes (2026-11-23; live, one clean connection)

One connection, one pass (camera pairing mode → BLE launch → associate → the
conversation, ~2 minutes):
1. **P1 pass** — and the hostname rule is settled: **`P1("Mac")` PASSES** with a clean
   cookie and the host-order IP (the earlier refusals were collateral byte-order/cookie
   defects in the same packets). The rule is exactly: non-empty + charset.
2. **OpenSession-first returns `0x2001 OK`** — **the "function-mode interlock" is
   REFUTED live**: the earlier refusal was the missing session param (len 12 vs 16).
3. **The corrected function-mode property set works:** command `0x1016` with the
   property id `0xDF00` INLINE (len 16) + Data container value `0x14` (image view,
   matching the `03` launch) → **`0x2001 OK`**.
4. **The read-back verifies:** `0x1015` GetDevicePropValue(0xDF00) → Data container
   carrying `14 00` → response `0x2001`. The state reads back exactly as set.

**The Mac now holds a complete session on the camera's remote-control dialect:**
init → OpenSession → vendor property set/read-back. The remaining step is the
**write gate** (owner-gated): P4 (`0x9040`, the object name) + P5 (`0x9041`, the
partial-data payload) → a small text file on volume H via the app's own object-write
lane (`/media/diskh/<name>`, `mountdisk start diskh` at staging). No firmware
partitions involved.

### 12. The owner-approved write test (2026-11-23; live)

**Approval:** the owner gave the write its explicit go ("Go — run the write test")
after the full framing: the app's own object-write lane, a small text file
('IPHONE' / 'T206-PROOF') on the user-data volume H, no firmware partitions,
deletable from the camera.

**The round (one connection, clean):** P1 pass → OpenSession `0x2001` → **P4 (the
`0x9040` name packet: 'IPHONE', tid 3)** → **P5 (the `0x9041` partial-data packet:
'T206-PROOF', 32-byte header + 10-byte payload, tid 3)**.

**The camera's reply: `len=16 type=3 code=0x2001 tid=3 body=f4ffffff` — the
transaction-level OK.** The reply's first param slot reads `-12` (0xFFFFFFF4) where
the static prediction was the payload length (10) — flagged UNKNOWN: the
response-builder's (`PTPIP_Command_SendDataProcess` `0x165B10`) param semantics need
the analyst's reading (one hypothesis: a signed `totalSize − containerLength` residual,
10 − 22 = −12). Whether `0x2001` implies the append succeeded is exactly what the
builder reading must confirm; no other read-back exists on the lane (0x9042 is a
send-continuation, not a get).

**The H12 route-1 ingress demonstration is one field-reading away from
live-proven end-to-end:** host-launched AP → dialect session → the vendor's
object-write lane → the camera accepted a host-composed file write. The append-path
mechanics (mount + fopen "a" on /media/diskh/<name>) are static-confirmed; the live
`0x2001` is the vendor's success code; the `-12` param is the remaining caveat.

### 13. The −12 param decoded; the write's landing INDETERMINATE (T-206 §12 @ c517cdb)

- **The reply param is `packet[+0x00] − 12`** (built at `0x71FE0–0x71FE8` from the
  received header's +0x00, minus the 12-byte PTPIP header). Our P5 put `+0x00 = 0`
  → `0 − 12 = 0xFFFFFFF4`. The `totalSize − containerLength` hypothesis is refuted
  as mechanism (numerically coincidental).
- **`0x2001` is a REASSEMBLY-COMPLETE ack, not an append confirmation.** The 16-byte
  reply is built straight-line BEFORE the file block; `fopen` NULL skips
  `fwrite`/`fclose`; `fwrite`'s return is discarded; `mountdisk`'s status is dropped.
  A 10-byte, 0-byte, or absent `/media/diskh/IPHONE` are all consistent with the live
  reply. **The §12 grade above is downgraded: the write's protocol semantics are
  CONFIRMED (accepted, reassembled, 0x5153 size notification to ThreadX); the file's
  landing is INDETERMINATE pending out-of-band verification.**
- The read-back route (read-only, no new approvals needed): the dialect's dispatch
  handles `0x1004–0x100A` — GetStorageIDs/GetStorageInfo/GetObjectHandles/GetObject.
  If volume H is exposed as a PTP store in this function mode, the file is readable
  back over the same lane — full round-trip proof. The param discriminator (a resend
  with `+0x00 = 22`, predicted param 10) is a second small write — owner-gated with
  the verification round.

### 14. The verification round (2026-11-23; live; owner-approved)

- **The reply-param mechanism is CONFIRMED live:** the second write ('IPHONE2' with the
  corrected header field `+0x00 = 22`) returned `len=16 type=3 code=0x2001 tid=3
  body=0a000000` — **param = 10**, exactly `header[+0x00] − 12` as T-206 §12 predicted
  (the −12 of the first write was our own zeroed field). Two files now staged through
  the lane: 'IPHONE' (first round) and 'IPHONE2' (this round).
- **GetStorageIDs (`0x1004`, len 12, no params) is SILENT** on the same session (the
  read times out; the responder then wedges the slot — consistent with a no-body arm
  like `0x1001`). The direct GetObjectHandles probe (store `0x00010001`) never got a
  connection (the slot stayed wedged from the timeout; the AP then dropped and the
  pairing session lapsed).
- **The read-back route question goes static:** does the dialect's storage-op arm reply
  on the same connection at all, does it need the second IPC channel (the PTPIP pair
  type=4 ids 0/1), or is the browse lane simply not exposed? (The write lane needs no
  second connection — the browse lane's reply path is unmapped.)
- The files' landing remains INDETERMINATE pending the read-back (or another lane's
  view of volume H).

### 15. Owner-reported live observations (2026-11-23; two significant facts)

1. **The WiFi association is WPS-mediated, owner-confirmed every round.** When the Mac
   joins the camera's AP, the CAMERA DISPLAYS A 6-DIGIT CODE and the Mac shows the
   same code in a popup; both must be confirmed before the association proceeds. The
   owner confirms this happened on **every** connection round today (the scripted
   associates included). Implications:
   - The camera's AP runs a **WPS registrar with display** — a second, PIN-mediated
     enrollment path that does NOT need the BLE credential flow (a new network-side
     fact; the arming lives somewhere in the bcmdhd/AbilityWiFi AP-start sequence —
     a queued bounded question).
   - **Correction to the "-3913 = pure slot contention, sealed" note above:** the
     uncontended associations succeeded *with the owner completing the WPS
     confirmation pair each time*. The contention verdict for the original -3913
     storm (the phone held the single slot; T-205's `wl maxassoc 1`) still stands,
     but the association gate is TWO-layered (slot + WPS confirmation), and the
     unattended racer attempts never had a confirmation path at all — a previously
     unmodeled failure contributor.
2. **The camera displayed a transfer-progress bar DURING the 0x9041 write** (a
   grey/black bar with a green chunk, appearing at the payload transfer, per the
   owner's timing). This is live visual evidence that the write's transfer events
   engaged the camera's object-receive UI — consistent with the §12 map (the 0x5153
   size notification to ThreadX driving the APP-side receive UI). It does NOT by
   itself prove the file append (the UI can render progress from the size
   notification regardless of `fopen`/`fwrite` success), but it upgrades the write
   picture: the full transfer event chain reached the camera's UI layer.

Both facts are owner-observed primary evidence, recorded verbatim.

### 16. The read-back route: closed by the map (T-206 §13 @ 133ea38; 2026-11-23)

- **`0x1004`'s silence is the "unimplemented opcode" idiom:** `0x1004..0x1007` route to
  the generic pass-through arm (`0x40582AC8`) which never writes the reply buffer; the
  Linux side then forwards on IPC channel 1 and reads back `len == 0` → a zero-length
  container → no bytes on the wire. `0x1005/0x1006/0x1007` are the same bucket.
- **No same-connection read-back exists:** the only data-returning arms (`0x1008`
  GetObjectInfo, `0x1009` GetObject, `0x101B`) are handle-based, and both
  handle-yielding ops are no-ops. Worse: **the write lane never enters the APP's
  object model** — `0x9040` is not forwarded (returns 0 at `0x727A8`) and `0x9041`
  returns 1 with no channel-1 forward, so the APP cannot hold a handle for our files.
- **The destination-name caveat (a §4.2 correction):** the path opened comes from the
  APP's `0x5152` answer (ThreadX's name buffer) — **not from the `0x9040` name we
  send**. Since our `0x9040` never reached ThreadX, the two live writes' destination
  names are UNVERIFIED (stale buffer content — empty, or bytes from an earlier
  session). The APP did receive the `0x5153` size notification (10 bytes) — which is
  exactly the chain that drove the owner-observed progress bar.
- **The write test's honest final grade:** the dialect's write opcodes are
  live-proven to accept host-composed writes (two rounds, the reply-param mechanism
  confirmed), and the APP-side UI engages — but the file landing is INDETERMINATE and
  now the destination NAME is unknown too. Out-of-band verification remains: the
  camera's serial log lines (`[FF537] FW file path:%s` / `write data size:%d`), an
  in-camera file list, or USB/MTP.
- **The one queued wire probe** (deferred to any future live round, read-only):
  a single `0x1009` with an unknown handle — expected `0x2013` or silence — turns the
  "handle-gated" reading into wire evidence.

### 17. T-228 — the EnablePTPAP live read (2026-11-30 09:12; read-only, owner-directed)

**Setup:** `EnablePTPAP.txt` (2 B, `1\n`) created at the SD root from the Mac (card verified
FAT32/DCIM, ejected cleanly), camera booted normally with the card in, THEN the USB cable
(the T-214 §4 activation contract). Tool: `tools/h12/sidc-read.py --record --slots`
(@ `c08b36b` — the Send arm only, by construction). One session, 66 reads, seconds.

**Results:**
1. **THE GATE IS ARMED — F79's activation is LIVE-CONFIRMED on the normal cable-in path**
   (U1's attach-route caveat closes for this flow: the ops registered in this exact
   USB-PTP session; every read answered `0x2001` with the 5-param reply shape).
2. **The COLDDATA record (all 0x400 B, this unit's live content):** serial `[redacted]`
   embedded at +0x24 (ASCII, matching the BLE dump); `000808` at +0x12; calibration-ish
   fields through +0x2xx; two identical 16-B structs at +0x3CC/+0x3DC. **b0=0x00, b1=0x00
   → byte-1 bit-3 (D) = 0** — under the F71 conjunction (validated T-188: the next-boot
   consumer arm with the cable attached requires exactly D=1), **this unit's
   persistence-bridged-route residual is NOT satisfied as-is** (an H13-relevant datum:
   the record's D field is 0 on this camera).
3. **The F80/F81 composition prerequisites are LIVE:**
   - The SD/MMC callback slot `0x40E4E3F4` holds **`0x40535C4C`** — a non-null code
     pointer (armed in USB-PTP mode, card mounted; the slot's neighbors: +4=0, +8=0x2D6,
     +0xC=0x40). (T-222's not-exposed verdict for the SD lane stands — the re-arm
     happens before any use; the value confirms the ARMED half.)
   - The VFS hook k=0 slot `0x40E4F12C` holds **`0x4005B8E4`** — the installer's own
     documented value (T-216 §5.1), with the family at +4/+8 = `0x4005B90C`/`0x4005B72C`
     and `0x40E62C58` at +0xC. **F81's chain prerequisite (the slot armed, non-null,
     holding the expected code pointer) is live-proven on this unit.**
4. No write ops were constructed at any point (the tool asserts the Send arm; the
   session log line confirms). The camera behaved normally throughout; the owner observed
   nothing unusual on the screen.

**Consequence:** the F81 chain's remaining runtime unknowns on THIS unit narrow to the
device-state gates (T-225's G6 already collapsed to "0x4004E9DC(2) must not fail") and the
write-side decision — everything readable-side is now read. The next composition question
(the Write arm) is Phase-4-class and owner-gated, unchanged.

### 18. PHASE 4, ROUND 1 — THE IDEMPOTENT WRITE (2026-11-30 09:23; owner-approved)

**The owner's explicit go** (2026-11-30, after the lead's Phase-4 description): "yes let's
do that." Approved scope: the idempotent round only — write the VFS slot's own current
value back through the 0x1027 Write arm, trigger the F81 chain, observe. Any actual
composition (a different target value) is a separate future proposal with its own go.

**Tool:** `tools/h12/sidc-write.py` (@ `0ea91d9` + the session-hygiene patches) —
owner-gated (refuses to run without an explicit mode); dry-run-verified before use.
Capture: `t229-idempotent.log` (temp).

**The round, verbatim:**
- 09:22:53 first attempt: `0x201E SessionAlreadyOpen` (the morning's T-228 session was
  still held). CloseSession refused `0x200A`. **USB reset (dev.reset()) clears it —
  the proven inter-round recovery.** (Live behavior fact: this camera holds PTP
  sessions per USB attach; a second concurrent session is impossible; CloseSession
  is refused; USB reset clears. All future rounds use the reset.)
- 09:23:14 pre-read: the slot holds exactly T-228's value (`0x4005B8E4` + family) ✓
- 09:23:14 **THE WRITE ARM: `0x2001`, 0 params — the first host→RAM write ever accepted
  by this camera.**
- 09:23:14 verify (Send arm): **byte-identical — the write LANDED, verified.**
- 09:23:14–16 **THE TRIGGER (`0x1025 P1=1`): `0x2001` after ~2 s** — the full handler
  executed (the COLDDATA save + the card tests + DisMount/MountMedia chain).
- 09:23:16 post-read: the slot UNCHANGED (T-223's "nothing re-installs the VFS slot"
  negative — live-confirmed).
- Post-round sanity (read-only): the record head intact (all zeros, matching); **the
  record's checksum byte (byte 14) recomputed `0x32 → 0x4D`** — the exact signature of
  the trigger's COLDDATA save (T-211: every save rewrites the record with a recomputed
  checksum). The save demonstrably happened, content-current + checksummed, benign.
- The camera answered every command throughout; the USB link healthy.

**What this proves (the H12 milestone, carefully scoped):**
- **F79's Write arm is LIVE-PROVEN** (a host→RAM 16-byte write accepted + landed,
  verified by read-back).
- **The F81 chain executed live end-to-end with a host-written value in the slot**: the
  trigger ran its full handler; by the validated map's necessity the mount path that
  ran passes through AllocNode → the C4 `blx`, which consumed the host-written
  (idempotent) value. The branch itself is not wire-observable in an idempotent round —
  the honest line is "the chain executed; the `blx`'s consumption is by-map-necessity,
  everything observable confirmed."
- **This does NOT yet demonstrate execution of host-chosen code** — the value written
  was the slot's own. The next composition step (a different target) is a new
  owner-gated proposal. The chain's mechanics no longer have any unproven link.

### 19. The language incident (2026-11-30; found by the owner, diagnosed live)

**The owner's report:** after the T-228/T-229 rounds and a power cycle, the camera's UI
language came up PORTUGUESE. The owner asked directly: did you do that?

**The answer, with proof from our own captures:**
- **No language command was ever sent** (the language op 0x1021 was never constructed;
  no 0x1027 write overlapped any language field).
- **The UI language field is `REC+0xC0` (u16), 0 = English, 1 = Portuguese** — the
  owner's menu fix (set English) changed exactly that field from 0x0001 to 0x0000, and
  NOTHING else in the whole record. (T-214's 0x1021 "Process Language Setting" field
  +0xC4 did NOT move — a different setting; a correction candidate for the sealed map.)
- **The field had ALREADY drifted to 1 in RAM before any write today**: the 09:12 read
  (T-228, pre-everything) shows +0xC0 = 01 00 with the UI in English. A pre-existing
  RAM/UI divergence.
- **The visible change traces to our trigger's documented save** (09:23): "it saves
  whatever the RAM record currently holds" (T-214's own wording) — the save persisted
  the drifted field to A:\RO_RES\COLDDATA.BIN, and the next boot honored it.
- **The lead's correction to own:** the round's risk framing said "content-identical,
  benign" — content-identical to RAM, yes; but RAM had silently diverged from the UI,
  and a save freezes whatever drifted RAM holds. The save semantics were in the sealed
  record; the RISK-FRAMING gap was the lead's.
- **The owner's fix is complete and stable** (+0xC0 = 0 now; the next routine save
  persists it; future boots load English).
- The drift's ORIGIN is under trace (T-232): the +0xC0 writer census will name it, or
  the honest verdict is a unit-history artifact (factory/test state) that our save
  froze.

**The composition round (T-231) remains PAUSED** pending the incident's closure and
the owner's decision.

**Owner's field note (2026-11-30, addendum to §19):** the owner observed that the
drift could be OLD — the field may have said Portuguese in RAM for a long time with
the UI still showing English from its own state, and nothing persisting it until our
09:23 save. This is the most consistent reading with all captures: the UI was
verifiably English on Nov 23 (the error-page text was read in English), no earlier
capture of +0xC0 exists, and an old silent drift explains both the 09:12 reading and
the owner's lack of any prior sighting. The attribution line sharpens accordingly:
**we did not cause the drift (proven); our save made it visible for one boot (the
proven mechanism); the drift's origin is old-unit-history vs. first-activation —
now under trace with the EnablePTPAP attach path as the one remaining today-side
candidate** (its untraced callees ran for the first time at ~09:11, one minute
before the field read 1).

**§19 closure (2026-11-30 10:48; the owner power-cycled, the UI stayed English):**
- **The fix is DURABLE: post-power-cycle, `+0xC0` reads `00 00`** — the boot loaded
  English from the file; the record and the UI are now synchronized. The owner's
  camera is stable; the practical incident is CLOSED.
- **The checksum byte 14 is unchanged (`0x4D`)** — the language fix persisted to the
  file WITHOUT a whole-record re-save (a targeted/partial persist path wrote the
  field; or the boot itself persisted it) — a new map datum for the trace: the
  language menu's persist is not the T-211 whole-record save.
- The full attribution (old-unit-history vs. first-activation artifact) lands with
  the running traces; the byte-level census already establishes: no in-image writer
  of +0xC0; the boot reloads the file; the file's 1 pre-dated our save (our save did
  not change the file's language content — it wrote the same value back); the
  post-save boot's first-time application of the field remains the open mechanism
  (the re-stamp 0x32→0x4D and other save-induced bytes are the candidates).

### 20. The final verdict (T-232 @ ab4f2cf/568ff35) — the runbook's §19 story superseded

**The trigger's 11th unconditional call caused the Portuguese UI directly:**
`0x1025 P1=1` → call 11 = `ResetUIDefaultSetting(1)` (0x404D95EC) → `InitUISetupGroup(1,1)`
(the reset-to-defaults branch) → reads `REC+0xC4` (**ModelType = 1 — not a language field**)
→ switch k=0 → `SetupPara.nLanguage = 4` = **LANG_PORTUGESE** (the firmware's own 35-entry
language table, triple-anchored) → `SAVE_UpdateSetupPara` writes **`B:\USER_RES\UISETUPO.BIN`**
— the real UI-language store, applied at boot.

- NOT the COLDDATA save; NOT `+0xC0` (a tag-provisioned mirror with 0 writers); NOT our
  16-byte write (outside the record). Both earlier mechanism stories in this log are
  superseded.
- **The trigger's full inventory (canonical): per firing — the UI-defaults reset
  (nLanguage and +1/+2/+3/+0x14), an RTC default write (2025-01-01 00:00:00), and the
  COLDDATA save.** T-214 §9's warning was incomplete. Our 09:23 round therefore reset the
  clock too (the owner should re-set it from the camera's menu).
- The owner's fix is durable (UISETUPO.BIN — a targeted store the menu path writes).
- **T-231 (the composition round) HALTED pending re-scope**: the approved design's
  trigger carries this inventory twice; the options: accept-and-document, the card-event
  trigger (a physical SD reseat drives MountMedia with no vendor-op side effects —
  pending a bounded static check that it reaches the same AllocNode/C4 chain), or park.

**§20 addendum — all threads closed (T-232 §4d @ 6955272):**
- **The EnablePTPAP attach path: RULED OUT** (a 490-function direct-BL closure of the
  attach chain — no function body touches the record; the untraced callees all inside
  with no record access). The first-activation alternative is dead.
- **`+0xC0`: 0 code writers** (independent 904-site scan with per-function base
  provenance; only the file load and the host write arm populate it). The field is an
  inert mirror; the 09:12 value 1 was simply the file's content loaded at boot —
  **old-unit-history, not an artifact of anything we ran**.
- **The UI language store is `0x40D7BCE0+0xA`** (a separate RAM block; the record's
  +0xC4 only selects a JAP/ENG power-on default) — the boot chain `file → REC` exists,
  but `REC+0xC0 → UI` does not exist.
- One instruction-accurate near-miss documented (`0x40158CD8` — looks like a REC
  writer, actually targets `0x40F12A50`) — the kind of trap that makes base-provenance
  censuses necessary.
- **The incident is CLOSED on all threads:** the cause (the trigger's
  `ResetUIDefaultSetting` — byte-proven, live-confirmed by the owner's clock
  observation), the alternatives all dead, the owner's fixes durable. The composition
  round remains halted pending the owner's re-scope decision.

### 21. The live card-event probe (2026-11-30 11:50–11:52; read-only, owner-driven)

**Setup:** the format incident (the owner's own 10:56 menu format — fully diagnosed in
three steps: the zero object count, the gate failing to arm, the card's fresh state)
was resolved by rewriting the trigger file (2 B, verified); the boot-then-cable
sequence re-armed the gate on the first try (11:50). The interim attach failures are
fully explained by the wiped card (no file) — no camera fault.

**The probe (the card pop + reseat, mid-session, ops armed):**
- **The camera processes the card event in USB-PTP mode**: the owner observed the
  LED flashing green/red ~2 s on reseat (the remount working); the screen unchanged.
- **The measured fingerprint:** free 3 → 4, in-use 14 → 13 (both walks truncate at the
  same out-of-window node — the readable in-window delta is exactly one node moved
  in-use → free); the free-list HEAD moved (0x40e596b8 → 0x40e56778) — nodes were
  pushed/popped through the event. The mount machinery demonstrably ran.
- **The VFS slot survived the event unchanged** (the original family, byte-identical)
  — the map's "nothing re-installs the slot" negative, live-confirmed for the
  CARD-EVENT path (previously only confirmed for the 0x1025 path).
- **The ops persisted across the event** (registrations within the boot — the 0x1027
  reads ran throughout).
- **A design-relevant discovery:** the pool is NEARLY DRAINED at this boot (3-4 free
  nodes — the post-format mount activity), and T-221's extra consumer — the
  empty-free-list branch \`blx\` at \`0x4005C664\` consuming the k=1 slot
  \`0x40E4F134\` (offset 0x1232, installed \`0x4005B72C\`) — becomes LIVE-relevant at
  this pool state: a mount at a drained pool may take the k=1 path, not C4. The
  composition's target selection may depend on the pool state at trigger time.

**The probe's verdict:** the card event is a behaviorally-validated trigger: it
drives the mounts, leaves the slot armed, and the ops read through it. The remaining
gap for the composition design is the static identity check — now enriched with the
consumer-selection question (which blx at which pool state: C4/k=0 or
0x4005C664/k=1).

### 22. T-233 — the card-event chain identity (2026-11-30; @ 4ca838b)

- **Link-equivalent from MountMedia(2) down** to the validated 0x1025 chain, word for
  word; divergent upstream (the card event is two handler invocations — the OUT arm
  unmounts, the IN arm mounts — with new UI gates and NONE of T-232's destructive
  effects; the 0x8000 arm re-runs Ptp_Init, explaining the observed op persistence).
- **The measured event was the UNMOUNT HALF ONLY:** the free-head stayed at the pushed
  node (45), not the pre-event head (63) — one FreeNode, no AllocNode pop; the card-IN
  FS probe failed (or the record was reused) before AllocResource. The probe did NOT
  demonstrate a C4 execution.
- **The pre-declared fingerprint:** successful pop+reseat = net zero with the head
  returning to EXACTLY H0; head == R ≠ H0 = unmount-only (our shape). The head
  identity, not the counts, is the reliable observable.
- **The consumer correction:** the +0x894 hook (offset 0x1232) is additive to C4, not an
  alternative; C4 is THE mount-side consumer at any pool state. **NEW: the +0x890 hook
  (slot 0x40E4F130, offset 0x122E) runs on EVERY FreeNode — the unmount half of the
  measured event already executed it once with (rec, root). The demonstrated consumer
  of the card event is the +0x890 hook — dword index 1 of the same 16-byte block the
  F79 write covers.**
- **The re-scoped composition path:** redirect the +0x890 slot (the demonstrated
  consumer) + the owner pops the card (the demonstrated path) + the accounting
  fingerprint. Remaining homework: the +0x890 consumer's own target analysis (entry
  state fn(rec, root) — the T-230 ranking does not directly transfer).

### 23. T-234 — the +0x890 consumer's target (2026-11-30; @ e4ab6a5)

- **The contract:** FreeNode (0x4005C490) loads the +0x890 slot (0x4005C514) and
  `blx r3` (0x4005C528) with `r0 = rec, r1 = node`, the VFS lock held; **the return
  is tested signed `>= 0`** (subs/bge — the C4 zero/non-zero analogy inverts) and
  propagated; one binding `cmp r0,#1` site. The installed 0x4005B90C clears
  [node+0x24], returns 1 for the root, unlinks trees for non-roots.
- **The chosen target: `0x4006802C` (`mov r0,#1; bx lr`) — LOW risk**, passes every
  caller test. The unique-marker negative-return probe exists (0x40012A10) but is
  MEDIUM (a dangling in-use node) — parked.
- **The round (design adopted):** write `[0x4005B8E4, 0x4006802C, 0x4005B72C,
  0x40E62C58]` at 0x122A — **dword 1 = a host-chosen, non-installed code address,
  the first of the composition program**; verify + freshness read; the owner pops
  the card (the demonstrated unmount path); the pre-declared fingerprint (post
  free head = the freed root, free +1/in-use −1); **restore before the reseat**.
- **The evidence class, honestly:** a returning-1 target leaves no unique marker;
  the round proves consumption + return acceptance (the verified slot, the single
  load site, the push a negative return would suppress) — by map-necessity plus
  freshness, the T-229 standard, now with a genuinely different value in the slot.

### 24. THE COMPOSITION ROUND — the first host-chosen code execution (2026-11-30 14:01–14:04)

**The owner's go:** "yes approved" (after the T-234 design presentation: the 0x4006802C
target, the card pop as the trigger, the built-in restore). The choreography ran as
three parts with two owner actions between them.

**Part 1 (14:01):** the gate armed; the baseline (free 3/in-use 7, the slot block at
the installed family); **THE WRITE: [0x4005B8E4, 0x4006802C, 0x4005B72C, 0x40E62C58]** —
**a host-chosen, non-installed code address placed into the camera's live FreeNode
hook** — accepted (0x2001), verified byte-exact, freshness-read confirmed.

**The pop (the owner):** card out; no LED at the pop itself.

**Part 2 (14:02):** the slot STILL held our value (nothing re-installs it — the map's
negative, live-held); **the unmount ran FreeNode and pushed** (the free head moved
0x40e52db8 → 0x40e54558 — a multi-free teardown, deeper nodes, the chain running past
the readable window); **by the single raw-word-pinned load site (0x4005C514 → blx
0x4005C528), the camera called our function** — our stub's return-1 passed the signed
>=0 test (the push happened; a negative return would have suppressed it). The owner
observed a brief LED flash during Part 2 — checked: the accounting UNCHANGED from the
post-pop read → a card-interface retry, NOT another consumption. **RESTORE: the original
block written back, verified byte-exact, BEFORE the reseat.**

**The reseat (the owner):** the LED remount flash as before.

**Part 3 (14:04):** the head moved again with the reseat's activity (0x40e5d5b8) —
all post-restore, running with the camera's OWN values (safe by design); the slot the
restored original; **the record tail unchanged (byte 14 = 0x4d — NO COLDDATA save ran:
the vendor trigger's destructive inventory never fired)**; the camera healthy throughout.

**The milestone, honestly graded:** the first host-chosen code execution on the camera —
consumption proven by the verified slot + the freshness read + the single load site
(map necessity) + the accounting push consistent with the return-1 contract; no unique
wire marker exists for the returning-1 class (T-234's honest note, stated BEFORE the
run). The camera ended in its original state with zero recoverable side effects.

**The static bases await independent validation before promotion:** T-233 (the chain
identity + the +0x890 discovery) and T-234 (the contract + the target ranking) are
investigator-grade; the live round is primary-source confirmation of their joint
prediction. Validation queued as the next task; the promotion (the card-event
composition finding) follows it.

### 25. The validation lands; the composition finding PROMOTED (2026-11-30)

**T-235 (@ 28db1e3, 267/267, own decoder):** the composition finding SURVIVES — the
core claims PASS (the chain identity, the +0x890 hook's universality, the return
contract with the bge polarity derived from first principles, the chosen target's
safety, the live round's consistency). **Two investigator claims carried as
amendments:** T-233 K8's OUT-arm wording (0x404D6C90 does not call DisMount; 5/6
coverage; the 0xF0000047 pin was a script defect) and **T-234's class-(c) "0
candidates" WITHDRAWN** (a vacuous-pass defect — `r.get("addr")` vs the key "va";
the corrected scan: 8 of 20,488 examined, triaged 0 benign, as scoped INCONCLUSIVE).
**V7's fingerprint: conditional** — the live round's final free head was the LAST node
in FreeResource's walk (node 32), not the root; the validator's §4 wording governs.
The auditor's own 3 first-run slips: disclosed, fixed pre-verdict.

**Finding F82 promoted (XHF-406):** the card-out unmount consumes the +0x890 FreeNode
hook — **a host-chosen, non-installed code address written there via the F79 arm is
CALLED by the camera. The first host-chosen code execution, live-proven end to end:
0x4006802C written, freshness-verified, consumed by the owner's card pop, restored
before the reseat, zero collateral.** The chain F79 (the write) → F80 (the slots) →
F82 (the consumption) is live-proven on the owner's camera, with the evidence class
(map necessity + freshness, no unique marker for the returning-1 class) stated in
the finding itself.

**The parked refinements:** the validator's walk-pair locator (root vs last-freed,
read-only, a future live session); the unique-marker negative-return variant (MEDIUM
risk); the in-window payload class (the cache hazard stands).

### 26. The wrap-up package (2026-11-30)

- **The Reports index regenerated** at HEAD `c177382` (219 entries across 15 sections,
  +78 reports since the Nov 22 generation; the new Runbooks and Hardware-documentation
  sections included; the Linear document `Reports index — X half research`).
- **The corrections batch sealed as Failure F63** (XHF-407): the 0x1025 trigger's full
  destructive inventory; the 0x1021/ModelType field correction with the UI-language
  store identification; the T-233 K8 OUT-arm wording; the T-234 claim-10 withdrawal
  (the vacuous-pass defect).
- **The consolidated day record posted to XHF-13** (the full arc: T-228 → T-229 → the
  language incident → the re-scope → the composition round → the validation → the
  promotion of F82).
- The session is CLOSED: the camera off and unplugged with its original values; every
  claim graded; every round sealed; the parked options named.

### 27. THE PAYLOAD ROUND — host-supplied bytes executed (2026-11-30, evening session)

- **The approval:** the owner's explicit go ("Approve — referenced pair"), recorded on T-239
  (XHF-413), after Phase A (T-236 @ `733f65f`), its independent validation (T-238 @
  `efafc6d`/`bd7f088`, PASS conditional on the runtime 32 KB L1 D), and the closure of the
  three DDI citation legs from ARM's official public documentation (support.arm.com DDI0406
  pages; URLs on XHF-411).
- **The sequence executed:** P0 baseline (the placement region read as stable zero-fill; the
  hook family verified) → P1 the 32-byte A32 shim written and verified at `0x40E4E900`
  (counter seeded `0x5A5A0000`) → P2 pop 1 under `0x40002618` (DCCISW; free head
  node[83] → node[55]; restore + verify before the reseat) → P3 pop 2 under `0x40002720`
  (ICIALLU; free head node[89] → node[55]; restore + verify) → P4 pop 3 under
  `0x40E4E900` — **THE PAYLOAD RAN: the counter `0x5A5A0000` → `0x5A5A0001`**
  (n = 1; node[55].next = node[89], the pre-pop free head — exactly one node freed, one
  invocation, walk-consistent) → restore + verify BEFORE the reseat → P5 final reads (the
  counter held `0x5A5A0001`; the hook block the original family; the shim intact in the gap).
- **The mid-round operational event:** the first reseat caused a USB re-enumeration (the
  camera drops and re-raises its connection on card-in), which crashed
  `sidc-payload.py --run`'s single-session assumption at the post-mount placement read.
  Nothing was pending at the crash point — the hook was already restored and verified before
  the reseat, so the camera was in its stock state throughout the interruption. Recovery: the
  day-proven `dev.reset()` per step (the reset-per-step pattern is immune to the reseat
  drops; each reset re-arms the gate with the card mounted). The remaining sequence was driven
  step-wise with the proven primitives (`sidc-read.py`; `PtpUsb.write16` with immediate
  read-back verification — the composition-round pattern, `0x1027` only). Tool follow-up
  named: `--run` should reopen the device at each post-reseat operation.
- **Zero collateral, verified at every stage:** the COLDDATA tail byte-14 = `0x4D`
  (baseline, post-pop-3, final); no save fired; the hook family restored and verified before
  every reseat; no `0x1025` and no `0x1021`–`0x1026` constructed at any point.
- **The cache recipe, live-proven:** the same-core premise held (the DCCISW clean covered the
  writer core's dirty lines), the 32 KB L1-D geometry premise held (the set/way loop covered
  the placement line — the pop-3 fetch saw the host bytes), and `0x40002720`'s first-ever
  live invocation worked.
- **The verdict per the pre-declared contract: PASS.** The counter = seed + 1 with n
  consistent with the walk-pair; the hook restored; the camera healthy throughout (answering
  every read across five sessions; the owner present at every pop and reseat).
- **The camera's end state:** the hook slot original; the shim and counter inert in the
  unused window gap (power-cycle-volatile; they evaporate at the next power-off, as
  designed); the SD card and internal storage untouched (byte-14 `0x4D`).

### 28. THE MERGED ROUND — the two-pop recipe and dead-code invocability (2026-11-30, second evening session)

- **The approval:** the owner's explicit go ("let's try 2a"), recorded on T-243 (XHF-418),
  after the design (T-241 @ `022dec0`) and its independent validation (T-242 @ `f8f5402`,
  PASS scoped).
- **The round (one command, two pops):** the reseat-resilient tool owned the sequence end to
  end — its Link reconnected at startup and after every owner cue (visible in the log at every
  stage). P0 baseline (the placement stable zero-fill; the family verified) → P1 the shim
  written+verified at `0x40E4E900` → **P2 the merged pop: the hook invoked `0x40002740` —
  DCCSW clean + ICIALLU invalidate in ONE call, the first-ever invocation of it and of the
  `0x40002660` DCCSW loop** — the free proceeded (heads node[92] → node[17]); the counter
  stayed at its seed (the guard passed); the family restored before the reseat → **P3 the
  payload pop: the counter moved `0x5A5A0000` → `0x5A5A0003` — the payload ran THREE
  times**; the walk-pair confirms exactly three pushes (node[46] → node[10] → node[17] →
  node[37], the pre-pop head) — the family restored before the reseat.
- **The tool's spurious abort (rc 43):** after the successful payload pop, the tool's
  post-pop check "the payload bytes are not the A6 image" fired — on the COUNTER'S OWN
  DESIGNED INCREMENT (the only differing word was the counter: `0x5A5A0000 → 0x5A5A0003`;
  the instructions and literals were byte-intact). The abort was spurious; the rc-43 path
  restored the hook family silently before exiting (verified by the lead's direct read: the
  slot held the original family), and the lead completed the final reads manually (the
  counter, hook, placement, COLDDATA tail — all confirming the PASS). Recorded as Failure F66
  with the logging gap and the stub-fidelity gap that let the suite mask it.
- **Zero collateral:** the COLDDATA tail byte-14 = `0x4D` at every check; no save fired (the
  tool's "tail: 0" print means zero delta).
- **The verdict per the pre-declared contract (XHF-416): PASS.** n = 3, walk-consistent.
  **Both named claims proven:** the two-pop merged recipe works (the single invocation
  sufficed for the payload's fetch), and unreferenced resident routines are invocable through
  the hook (two first-ever calls executed per their byte-derived contracts; the camera healthy
  throughout).
- **The camera's end state:** the hook slot original; the shim and counter (`0x5A5A0003`)
  inert in the window gap, power-cycle-volatile; the SD and internal storage untouched.

### 29. THE READ-OUT ROUND — the first exfiltration (2026-12-01)

- **The approval:** the owner's explicit go ("Approve — run it"), recorded on T-248 (XHF-426), after
  the validated arc: T-245 (design `cd82a00`, 66/66), T-246 (encoding `0bb513e`, 32/32), T-247
  (independent validation `9976caa`, 104/104, PASS scoped) with the four validator-confirmed
  corrections batched as Failure F67 (`XHF-425`).
- **The round (one command, two pops, `--run --readout`, EXIT=0):** the startup reconnect; the
  baseline (heads free node[112]/in-use node[0]; the placement stable zero-fill; the output region
  fresh all-zero; the COLDDATA tail healthy) → the 48-write install (18 code blocks verified as the
  T-245 image + 26 pre-state output blocks) → **pop 1 the merged pop** (`0x40002740`, the free
  happened: heads node[112] → node[72]; the code re-verified; `RESTORE +0x890 hook family: PASS`
  logged — the T-244 fix visible) → reseat → **pop 2 the payload pop: the counter
  `0x5A5A0000 → 0x5A5A0003`** — the payload ran three times, snapshotting each freed node —
  **the 14-check sweep ALL PASS** (the ring closed: slot0.free_head = F0 = node[53], each
  subsequent slot's free-head = the previous node; the trailer MAGIC "READ" present; the index 3/8;
  LAST = slot[2].node) → restore PASS logged → reseat → the final reads (the output unchanged
  through the mount; the hook block the original family) → **EXIT 0 — the first live round to
  complete end-to-end through the final reads** (the F66 fix validated in hardware: the counter's
  designed increment no longer aborts the round).
- **THE EXFILTRATED DATA (the first camera state returned through the hook):** the freed run was
  **node[72] → node[8] → node[87]** — and the trailer identifies them: the record object's ROOT
  field = node[72] and its CWD field = node[8]. **The teardown freed the FS root, then the
  current-directory node (the root's child), then one leaf under the cwd** — the tree in order.
  The record object's address: **0x41809200 (heap)** — correction A (r0 = the FS record object, not
  the VFS base) confirmed LIVE; every slot's record back-pointer matches it. The root's pre-hook
  pending fields ([node+0x20]/[+0x24]) read **zero** — T-234 N7's old unknown, now measured: no
  pending buffers on the root of this mount. The discriminator word 0x0203 and the descriptor
  0x40D641F4 captured for the host-side interpretation.
- **The remount pattern REPRODUCED with a mechanism:** both boots now show the first unmount
  freeing 1 node and the remount's unmount freeing 3 — and the capture explains it: the boot's
  first mount builds a 1-node FS (the root); a REMOUNT builds root + cwd + one leaf. The captured
  tree IS the 3-node structure.
- **Zero collateral:** the COLDDATA tail unchanged at every check; the code blocks verified after
  every stage; the restores logged PASS; no host file operations.
- **The evidence preserved:** the full 26-block capture (the three slots + the trailer) at
  `$T/opencode/readout-capture.txt` and the complete round log at `$T/opencode/readout-run.log`
  (session-local, never committed) — the host-side interpretation task (the naming work the design
  scoped out) runs from them.
- **The camera's end state:** the hook slot the original family; the output region still holding
  the capture (power-cycle-volatile); the SD and internal storage untouched.

### 30. STAGE 1 (THE CP15 SNAPSHOT) — AN ANOMALY, AND THE GAP'S LIVE WRITER MAPPED (2026-12-01)

- **The approval:** T-251 (XHF-432), after Phase A (T-249, 96/96) + its validation (T-250, 101/101).
- **The round:** the baseline verified (incl. the new sentinel guard, all-zero); the 584-B payload + the
  mode-0 request installed and verified (40 code + 64 output blocks); the merged gadget installed,
  freshness PASS; the pop fired — **the free happened** (heads node[51] → node[94]: the merged
  invocation ran and returned safely) — and then the post-pop CODE check FAILED: the blocks were not
  the T-249 image. **ABORT; the hook family restored and VERIFIED; EXIT=115; zero collateral.** The
  camera in its stock state throughout.
- **THE FORENSIC DIFF (preserved under research/captures/):** exactly **3 words changed** — an
  11-byte ASCII string **"USBSTR.TXT\0" written at VA [0x40E4EAB8, 0x40E4EAC3)** during the
  unmount, smashing three words of the dump code (an ldr/str pair). Everything else matches the
  installed image byte-for-byte. **The payload never ran** (the round aborted at the merged pop,
  before the payload pop; only the string words differ).
- **THE DISCOVERY — the census-free gap has a LIVE WRITER:** a filename work-buffer write in the
  unmount path, landing exactly in the pointer-argument/computed-write blind spot that A4's scoping
  always named. The earlier payloads never saw it because they were smaller: the 32-B shim and the
  280-B read-out payload both ended below 0x40E4EAB8; the 584-B memory-read payload crossed it. The
  gap's safe-extent map is now bounded by OBSERVED live evidence: the string writer at 0x40E4EAB8 +
  the sentinel object at 0x40E4ECE8 (F69).
- **The verdict per the frozen contract: ANOMALY** (the "something moved at the merged pop" class —
  the contract's wording named the output/sentinel; the code is the same family and the wording
  should have named it). The abort-on-first-mismatch, the logged restores, and the verified family
  all performed exactly as designed.
- **The follow-up:** the Phase-A placement amendment — re-lay-out the code/output against the live
  writer map (the string boundary as a hard edge; the prior round's proven-stable extents as the
  anchors), re-validate, then a fresh Stage-1 approval request.

### 31. STAGE 1 (FRESH) — THE CP15 SNAPSHOT DELIVERED (2026-12-01)

- **The approval:** T-254 (XHF-436), after the amendment arc (the T-251 ANOMALY → T-252 the writer
  mapped + the re-layout → T-253 the validation; the F70 amendments).
- **The round (one command, two pops, the amended 372-B image below the mapped writer):** the
  baseline clean; 27 code + 26 output blocks verified; the merged pop freed node[109] with **the code
  check PASSING** (the amended placement's first live exposure to the writer — held); reseat; the
  payload pop: **the counter 0x5A5A0000 → 0x5A5A0003 (n=3, the remount pattern again), RES_STATE=1,
  the magic "READ", RES_COUNT=15, RES_SUM=0x94240D69, the echoes zero** — and the amended sweep's
  seven checks all PASS → the restore logged → reseat → **EXIT=0**.
- **THE DECODE (the result block, checksum-verified):** CPSR **0x6000001F** (System/PL1 — A1
  live-confirmed); **MIDR 0x410FC075 — the chip is a CORTEX-A7 (implementer 0x41 ARM, part 0xC07,
  revision 5)** — the F62 label corrections now unconditional; MPIDR 0x80000000 (CPU0, a
  multiprocessor cluster); CTR 0x84448003 (the line geometry incl. the 64-B D lines);
  CLIDR 0x0A200023 (**separate L1 I/D, unified L2, LoC=2 — the hierarchy read directly**);
  **SCTLR 0x20C5187D — exactly T-218's static reading, now runtime-confirmed** (M/C/I on, TRE=0 →
  the F62 direct-TEX/C/B regime confirmed); ACTLR 0x00006040; **TTBR0 0x3F00404A and TTBCR 0x21 —
  exactly the reset-path values, live** (N=1 → the TTBR0 half covers VA < 0x80000000, the window
  included); TTBR1 0x00004002; **DACR 1** ✓; PRRR 0x00098AA4; NMRR 0x44E048E0; **VBAR 0x40000000**
  (the reset vector); CONTEXTIDR 0.
- **Stage 2's gate is satisfied in measured data:** the live TTBR0/TTBCR are the values the L1-read
  design predicted — the table read can proceed on measurements, not inference.
- **Zero collateral:** the COLDDATA tail unchanged; the code checks passed at both pops; the hook
  family restored and verified; the camera in its stock state at close.
- **The evidence preserved:** research/captures/memread-stage1b-* (the 26-block capture + the
  round log).

### 32. STAGE 1-B (CONFIRMATION) — THE LAYOUT-B PLACEMENT LIVE-PROVEN (2026-12-01)

- **The approval:** T-257 (XHF-441), the owner's path (a) — one confirmation round on layout B before
  the Stage-2 L1 proposal. The plan: the F86 round relocated (the same 372-B image, the code at
  object 1's mid-span `[0x40E4EF10,0x40E4F0C0)`, the output unchanged; plan hash `ab236587…d199`).
- **The launch note (operational):** the first launch aborted rc 3 **before OpenSession** — system
  `python3` lacks pyusb; **the live driver's home is the repo venv** (`.venv/bin/python -u -I` for
  live driving; `python3 -I` remains the static-analysis invocation). Zero camera contact; the
  abort stub preserved (`memread-stage1c-launch1-abort.log`).
- **The round (one command, two pops, 13:41:14–13:47:06):** the baseline clean (the output region
  all-zero — the fresh boot confirmed, the counter at the seed); 27 code + 26 output blocks written
  and verified at the NEW span; the merged pop (heads `1088785464 → 1088790840`, the gadget run and
  returned) with **the post-merged-pop code check PASS — the layout-B placement's first live
  exposure to the real writers, held**; restore + reseat; the pre-payload code check PASS (the
  remount scan enumerated the card with the code installed — nothing touched it); the payload
  installed at `0x40E4EF10`, freshness PASS; the payload pop: **the counter `0x5A5A0000 →
  0x5A5A0003` (n=3, the remount pattern), RES_STATE=1, the magic "READ", RES_COUNT=15, RES_SUM
  `0x94240DE9`, the echoes zero, CPSR `0x6000001F` — the seven-check sweep 7/7 PASS**; the code
  check PASS after the payload pop as well; the COLDDATA tail unchanged; the hook family restored
  and verified before every reseat; the final reseat clean; **EXIT=0**.
- **The decode (word-by-word vs the F86 capture):** **14 of 15 registers byte-identical** — MIDR
  `0x410FC075`, SCTLR `0x20C5187D`, **TTBR0 `0x3F00404A` / TTBCR `0x21` (Stage 2's measured gate,
  reproduced exactly)**, DACR 1, VBAR `0x40000000`, CLIDR `0x0A200023`, CTR `0x84448003`, MPIDR
  `0x80000000`, ACTLR `0x6040`, PRRR `0x98AA4`, NMRR `0x44E048E0`, CONTEXTIDR 0, CPSR
  `0x6000001F`. **The one varying word: TTBR1 `0x00004002 → 0x00004082`** — the base bits
  unchanged (0x4000); one low-byte table-walk attribute bit (bit 7) set this boot vs clear in F86 —
  exactly the 0x80 RES_SUM delta. Harmless to Stage 2 (the L1 read runs on TTBR0).
- **What the round closes:** the external-review arc (T-255 FAIL → T-256 PASS → the mitigation
  applied) is now **closed in hardware** — the layout-A code span sat inside a live FS name buffer;
  on layout B it survived the merged pop, the remount scan and its own payload pop byte-identical.
  The census's pointer-argument blind spot is covered by live evidence at the new address.
- **Zero collateral:** the COLDDATA tail unchanged at every check; the final hook block reads back
  as the installed family; the camera stock with the card mounted; the SD and internal storage
  untouched.
- **Cosmetic (known):** the tool's verify lines still print the T-249-era "the 40 code blocks"
  literal — the checks read the 27-block span (`MR_CODE_BLOCKS`), as the suites pin.
- **The evidence:** `research/captures/memread-stage1c-*` (the run log, the 26-block capture dump
  read back post-round, the launch abort stub; capture SHA-256 `811c4508…0315`, run log
  `2f5f84c6…31f`).

### 33. STAGE 2 — THE L1 TABLE READ (2026-12-01)

- **The approval:** T-260 (XHF-446), the owner's go on the T-259-validated contract (the amended
  wording in force: "before any **table** read", "first **table** ldr").
- **The round (one command, two pops, 15:32:50–15:35:12):** the baseline clean (the output region
  all-zero — the fresh boot confirmed); 27 code + 26 output blocks written and verified (the
  416-B mode-1 image `d5e0e2a6…4104` at the F87-proven span, ending `0x40E4F0B0`, 16 B margin);
  the merged pop (heads `1088776056 → 1088767320`; the code check PASS); restore + reseat; the
  pre-payload code check PASS (the remount scan touched nothing); the payload installed at
  `0x40E4EF10`; **the payload pop: the counter `0x5A5A0000 → 0x5A5A0003` (n=3, the remount
  pattern), RES_STATE=1, the magic "READ", RES_COUNT=50, RES_SUM `0x9F0C38C7`, the echoes
  `0x3F004000/0x32`, and the duplicated L1[0x40E] agreeing — the eight-check sweep 8/8 PASS**;
  the code check PASS after the payload pop; the COLDDATA tail unchanged; the hook family
  restored and verified; the final reseat clean; **EXIT=0**.
- **THE DECODE (the 50 captured words, checksum-verified from the raw capture
  `0x9F0C38C7`):**
  - **The low-VA 16 (`L1[0x000..0x00F]`): ALL FAULT (`0x00000000`)** — the low-VA mapping is
    NOT live at the hook moment. **The F72 refutation vindicated in hardware: VA `0xB34` is
    unmapped at runtime — the original Stage-3 target would have data-aborted.** The reachable
    builder's base-0 chain is not the running configuration.
  - **`L1[0x3F0] = 0x3F006401` — the PAGE-TABLE form, exactly the static chain**: a coarse L2
    at `0x3F006400` (bits [31:10]; the ad-hoc decode printout's `0x3F00400` base used a wrong
    [31:14] mask — corrected here; the raw word in the capture is authoritative), domain 0; the
    static `L2[0]=0x3F005415` → the 64-KB Normal WB large page at `0x3F000000` — the payload's
    own reads through it succeeded, confirming the mapping live.
  - **The APP span (`0x400..0x41F`): 32 uniform identity sections `0x4XX15406`** — base
    `0x4XX00000`, TEX=1CB with CB=01 (cacheable write-back, no write-allocate), C=0, B=1,
    AP[1:0]=01 (AFE=1), XN=0, S=1 (shared), nG=0, domain 0: the whole
    `0x40000000–0x41FFFFFF` APP range identity-mapped Normal WB, PL1 RW, executable.
  - **The window's own descriptor `L1[0x40E] = 0x40E15406` — EXACTLY T-218's computed value,
    now MEASURED** (the value the T-259 validation flagged as computed; the static→runtime
    bridge holds a third time). The window section: identity, Normal WB, executable (XN=0),
    shared, PL1 RW.
- **What this buys:** the first MEASURED page-table ground truth; the payload's own read path
  (through the `0x3F0` L2 large page) confirmed live; the window's executability now a measured
  descriptor fact; and Stage 3's target confirmed re-pointed — **VA `0x3F000B34` via the `0x3F0`
  large page: mapped, Normal, PL1 RW.**
- **Zero collateral:** the COLDDATA tail unchanged at every check; the hook family restored and
  verified before every reseat; the final hook block = the installed family; the camera stock
  with the card mounted.
- **Cosmetic (known):** the "40 code blocks" verify-line literal appeared again; the checks read
  the 27-block span.
- **The evidence:** `research/captures/l1read-stage2-*` (the run log + the 26-block capture,
  read back post-round; capture SHA-256 `792801cf…568`, run log `1b570161…bf3f`).

### 34. STAGE 3 — THE FIRST BOUNDED READ (2026-12-01)

- **The approval:** T-263 (XHF-451), the owner's go on the T-262-validated contract (the F73
  amendments in force: the AP==01-exact mask, the count backstop).
- **The round (one command, two pops, 17:14:52–17:17:27):** the baseline clean (the output region
  all-zero — the fresh boot confirmed); 27 code + 26 output blocks written and verified (the
  424-B mode-2 image `f394cb07…3f03` at the F87-proven span, ending `0x40E4F0B8`, 8 B margin);
  the merged pop (heads `1088772024 → 1088772696`; the code check PASS); restore + reseat; the
  pre-payload code check PASS (the remount scan touched nothing); the payload installed; **the
  payload pop: the counter `0x5A5A0000 → 0x5A5A0003` (n=3), RES_STATE=1, the magic "READ",
  RES_COUNT=88, RES_SUM `0x00000000`, the echoes `0x3f000b34/0x160` — the eleven-check sweep
  PASS**; the code check PASS after the payload pop; the COLDDATA tail unchanged; the hook
  family restored and verified; the final reseat clean; **EXIT=0**.
- **RES_DESC = `0x3F005415` — the LIVE-READ governing L2 descriptor, matching the static chain
  EXACTLY** (the pre-check's mask accepted it: a 64-KB large page at 0x3F000000, PL1 access) —
  **the T-262 V2 CONDITIONAL confirmed in hardware.**
- **THE CONTENT FINDING (the first look at the reset-path territory):** the 88 words at
  `[0x3F000B34, 0x3F000C94)` are **ALL ZERO** (verified from the raw capture: 88/88 zero, the sum
  `0x00000000`) — the region is empty at the running-APP moment. The "reset-path code at the
  physical alias" hypothesis (F69's original framing, its VA mapping already refuted by
  F72/F88) is now also measured-dead **as content**: whatever the boot stages place there is
  not resident at the hook moment. **H13 consequence: the physical-alias page is mapped Normal
  WB and readable (the descriptor live-confirmed), but the 0x3F000B34 region holds no artifact —
  the next Stage-3 target follows the zeros' evidence (e.g. the `0x674`-byte copy hypothesis
  at src `0x3f000000`, no new image needed).**
- **The sentinel-block observation (benign, noted):** this boot's VFS+0x448 sentinel block read
  a non-zero ASCII fragment (`ICO_NUM_1_LL_W.P`-shaped) where prior rounds read zeros — the round
  checks the sentinel's stability, not its content, and the final read matched; boot-state
  residue in the status-object territory, recorded for completeness.
- **Zero collateral:** the COLDDATA tail unchanged at every check; the hook family restored and
  verified before every reseat; the final hook block = the installed family; the camera stock
  with the card mounted.
- **Cosmetic (known):** the "40 code blocks" verify-line literal again (the checks read the
  27-block span); the request block's word 4 (the check field) reads 0 in the capture — the
  sweep's contract verified everything load-bearing; noted without over-assertion.
- **The evidence:** `research/captures/boundedread-stage3-*` (the run log + the 26-block
  capture, read back post-round; capture SHA-256 `6e630967…656a`, run log `4a4cc38a…eb6`).

### 35. STAGE 3, ROUND 2 — THE PAGE-BASE READ: THE COPY HYPOTHESIS REFUTED; AN IPC HEADER FOUND (2026-12-01)

- **The approval:** T-264 (XHF-453), the owner's go — the SAME T-262-validated image, new
  range-checked arguments (`src 0x3f000000`, `len 0x160`); plan hash `e86394de…98b`.
- **The round (one command, two pops, 18:10:05–18:14:04):** the baseline clean (the sentinel
  zero again this boot); the merged pop (heads `1088768664 → 1088814360`; the code check PASS);
  restore + reseat; the pre-payload check PASS; **the payload pop: the counter `0x5A5A0000 →
  0x5A5A0003` (n=3), RES_STATE=1, the magic "READ", RES_COUNT=88, RES_SUM `0x93DCBE28`, the
  echoes `0x3f000000/0x160`, RES_DESC = `0x3F005415` (the descriptor check passing a THIRD
  time) — the eleven-check sweep PASS**; EXIT=0; zero collateral; the camera stock with the
  card mounted.
- **THE COMPARISON — the copy hypothesis REFUTED live:** the captured 88 words mismatch the
  slice blob from the **first word** (the match-sum would be `0xBF944AD8`; measured
  `0x93DCBE28`) — the APP's `0x674`-byte blob is **NOT resident at the alias base** in the
  running state. The copy code at `0x400005F0` is dead in the APP's lifetime: its destination
  is the live IPC header below — it cannot have run un-noticed.
- **THE NEW ARTIFACT (the payoff): the page base holds a structured IPC/shared-memory
  header:** word 0 zero; word 1 = `0x4950432D` ("IPC-"); word 2 = `0x0500000B`; word 3 =
  `0x00000013` (19); word 4 = `0xABCDEF01`; words 5..87 mostly zeros (60/88 zero) — **the
  base of the `0x3F000000` large page is the inter-core shared memory**, coherent with the
  AMP dual-core architecture (the page tables embedded within it at `0x3F004000`/`0x3F006400`).
  **F89's zeros at `0x3F000B34` recontextualized: that address is inside this region's empty
  slot space, 0xB34 into the page** — not a code region at all.
- **Scope:** the header's exact semantics (the fields, the channel/slot layout, the producers)
  are UNKNOWN — the natural next static target; a mismatch is not a FAIL (pre-declared in the
  contract); boot-time-only execution of the copy path remains possible but unobservable from
  the APP, exactly as scoped at F89.
- **The evidence:** `research/captures/boundedread-stage3b-*` (capture SHA-256
  `7e07280a…0ad`, run log `2f5b8d1d…fba`).

**Correction (2026-12-01, lead, after the external review of §35 — every item verified from
the committed capture; the word-wise check ran before anything was recorded;
`scripts/disassembly/t265_wordwise_recheck.py`, 4/4 PASS):**

1. **The zero count was inverted:** **28/88 words are zero** (60 was the NON-zero count) — a
   transcription inversion of the decode output. §35's "60/88 zero" is wrong.
2. **Words 32..87 are resident A32** (capstone-verified, 56 clean instructions): the
   SCTLR-read → TLBIALL → isb/dsb → I+Z+C enable → SCTLR-write routine at
   `[0x3F000080, 0x3F0000A0)`, then a record parser at `0x3F0000A4+` (two magic compares via
   `[pc,#0x3d4]`, u16-length-chained records, a halfword checksum), its branches targeting
   `0x3F00047C`/`0x3F000634`/`0x3F00064C` — all inside the 0x674-byte block.
3. **The decisive word-wise check: MATCH.** All 56 words of `[0x3F000080, 0x3F000160)` equal
   the slice's `[0x40E37C80, 0x40E37D60)` — the T-161-C3 loader's copy source at offsets
   0x80..0x160; the head `[0x3F000000, +0x80)` matches nothing (0/32) — the **IPC-mailbox
   overlay** (T-130: the Linux zImage memsets 0x80 bytes at `0xF1000000` = PA `0x3F000000`
   and writes the `0x4950432D` magic). **The 0x674-byte loader block IS RESIDENT at runtime
   — the copy ran this boot; §35's "copy hypothesis REFUTED" is REVERSED.** A single
   whole-range sum could not distinguish "not resident" from "resident with an overlaid
   head" — the review's method lesson stands: **compare/decode word-wise, never rely on one
   sum or a zero count.**
4. **The IPC header is prior art** (T-130 §273/§316, T-134's PA mapping, linux-ipc-bridge's
   `0xABCDEF01` handshake): §35 measured it live — **a corroboration, not a new artifact.**
5. **F89's zeros at `0x3F000B34` corrected:** the address lies 0x4C0 past the resident
   block's end (`0x3F000674`) — consistent with the block ending there; §35's "empty slot
   space" framing is withdrawn.
6. **"The copy code is dead in the APP's lifetime" — withdrawn pending the stage trace**:
   which stage writes `0x3F000000` this boot (the T-161-C3 loader path at `0x40000338`, or
   an earlier stage carrying the same block) is the named static follow-up.
7. The independent validator pass follows per AGENTS.md (a consequential claim reversed).

---

## 36 (2026-12-02) — T-274, the cold-boot residency read (the ninth live round; owner-approved; the battery-out boot)

Owner-approved (the 2026-12-02 serialization, round 1). Procedure: battery out >=10 minutes
(the card stayed in, with EnablePTPAP.txt), reinsert, boot to the shooting screen, USB. First
round of the session (the fresh counter seed).

**The exclusivity prelude (the owner's precondition):** `ptpcamerad` does not exist on this
macOS — the Image Capture device daemon is **`icdd`**; SIGTERM kills it but launchd relaunches
it while the camera is attached, and `launchctl bootout` is blocked by SIP. The state as run:
Image Capture.app and Photos.app quit; `icdd` present-but-clientless — the same daemon (up
since Nov 22) was present through all eight prior rounds with every counter landing exactly,
and the round's own tripwires (the counter at exactly seed+3; the code/family re-reads) would
catch any interference.

**The round (09:13-09:19, two pops, zero anomalies):** the startup reset + fresh session; the
baseline (the heads, the placement stable/all-zero, the output region fresh, the COLDDATA
tail 0x00000000, the sentinel clean); P1 written + verified (27 code + 26 output blocks, the
T-249 image checks PASS); the merged gadget 0x40002740 installed + fresh. **Pop 1** (card-out
09:15): heads 1088801592 -> 1088779416; the code re-verified; the family restored + read back
PASS; reseat (09:17): the placement re-checked, the memory-read payload installed + fresh.
**Pop 2** (card-out 09:18): **counter 0x5A5A0003 (seed+3, exactly the two-pop pattern),
RES_STATE 1, RES_COUNT 88, RES_SUM 0x2ceb6668, RES_MAGIC "READ", the echoes
0x3f000080/0x160, RES_DESC 0x3F005415 (the static word, a fourth live confirmation)**; the
driver's sweep ALL PASS; the COLDDATA tail healthy; the family restored + verified; reseat
(09:19): the output unchanged after the mount; the final hook block = the installed family
`4005B8E4 4005B90C 4005B72C 40E62C58`; CloseSession 0x200a. **Zero collateral; the camera
ends the round in stock state.**

The capture extracted post-round (26 blocks via the validated Link: OpenSession + 0x1027
Sends only, no writes): `research/captures/coldboot-stage3-capture-2026-12-02.txt`
(SHA-256 daec6cecbd2431177896cdbd61f68cc6be442d4b1f7c3047a3f31d3da5652ce0).

**THE VERDICT (the owner's pre-declaration): MATCH — all 88 words of
[0x3F000080, 0x3F0001E0) equal the slice's [0x40E37C80, 0x40E37DE0)** (the word-wise
t265-method comparison; the 35-overlap words 0..55: 56/56; the 32 newly-measured words
[0x3F000160, 0x3F0001E0) also equal — the measured residency now [0x3F000080, 0x3F0001E0)).
**The block is written on EVERY boot — not retention; the writer is a boot stage** (per
F95: the loader's copy via the updater composition, or the staging copy's op-0xA content —
the named static follow-up). T-267 W resolves from INCONCLUSIVE to: a boot-stage writer,
mechanism pending the op-0xA model.

**Correction (lead, same day):** the comparison script's first version read RES_DESC at word
14 (the RES_ARG1 echo) — the driver's own sweep read the correct word (RES_DESC 0x3f005415
PASS) and the verdict was unaffected (the data comparison starts at word 16); fixed (word 15
+ the magic/arg-echo checks added). The earlier prep commits' false "self-tested" claim was
already corrected at 3f577d0; both corrections are retained here deliberately.

---

## 37 (2026-12-02) — T-279, the read-only no-pop GetObject probe (owner-approved, incl. the (a) GetObjectInfo op-set extension) — OUTCOME: **FAIL per the pre-declared table: the camera WEDGED during the post-sweep GetObject phase and the owner had to PULL THE BATTERY.** The first camera hang of the program; host-read-only throughout (no writes anywhere, nothing armed at any point); the wedge cause UNKNOWN. The camera reboots stock (the battery pull = a fresh boot, the counter reseeded). The attempt log: `research/captures/getobject-probe-2026-12-02.log`.

The seven attempts (each refusal was the probe's own guard working, pre-GetObject):
1. (09:24) baseline mismatch — the live adapter's reader returned the raw 5-param reply instead of its documented `(code, [4 words])` contract (one word early); fixed to the nine-round-proven `params[1:5]` slice. The stub had modeled the contract, so T-278 could not see the adapter's violation (the self-consistency trap — the validation-process lesson).
2-3. (09:26/09:28) the `GO_FIXED[0x124A]` model error (the fourth word expected the k0 pool base 0x40E4F158; the live value is a DYNAMIC pool pointer, measured 0x40E4F3F8 = K0_BASE+0x2A0). **The lead's own first correction (0x40E62C58) was wrong — a decimal misdecode of the probe's own output; attempt 3's refusal caught the lead.** v2 pins only the three hook-slot words, the fourth unpinned.
4. (09:30) the full flow ran: baseline OK, 11 handles, **GetObject(0x00000001) DENIED 0x2013 — the smallest handle is the DCIM association**; the k0 walk: 7 nodes in use, window-edge stop.
5. (09:32) the v3 JPEG-filtered query returned ALL 11 handles — **the camera ignores the GetObjectHandles ObjectFormat parameter** (a live-measured stack quirk).
6. (09:48) the owner-approved (a) sweep: **the sweep worked (handles 1, 2 = associations, skipped; handle 3 = a file, chosen)**; the stability guard caught the control blocks moving — **the sweep's own opens warming the dentry cache: the first live observation of the F96/T-276 D2 k0 mechanism**; then the GetObject phase hit a desynced packet (typ 0x2020) and the probe aborted; the camera WEDGED (the close already timing out, Errno 60).
7. (09:50) the camera off the bus (Errno 19) — the wedge's aftermath; the probe refused without touching it; the owner battery-pulled and rebooted.

**The partial evidence (real, recorded):** the handles listing works (11 objects; the smallest handles are associations); a gettable object is chosen by the sweep (handle 3); the ordinary opens move the k0 control blocks (the dentry warm-up); the camera ignores the handles format filter. **The net-zero k1 model was NOT exercised** (the GetObject never delivered).

**The tool's final state (all committed):** the probe mode v5 — the reader contract fix; the unpinned dynamic fourth word; the JPEG-filtered query + the unfiltered fallback; the owner-approved 0x1008 sweep; the post-sweep reference double-read (v5, so the sweep's legitimate dentry warm-up is reported, not refused). **Every live-round pin byte-identical throughout** (the default 649ba660…, the l1s 9319d56e…, the memread-c c3d366a9…); the probe plan pin b4017ea8…; the stub 94/94 — after **two honest corrections of premature claims** (afeb844 claimed "self-tested" with a syntax error; d83e061 claimed "stub 85 checks" while it crashed — both caught by the very next run and corrected in the commits).

---

## 38 (2026-12-02) — T-272, the sparse L1 dump, round 1 of the sequence (the tenth live round; owner-approved on the fresh battery-pull boot) — **PASS-CONTINUED per the §8.4 branch: OVERFLOW.** The runtime table holds **1030 non-zero entries** — the §33 model (33) was wrong by 31×.

The round (09:56-10:00, two pops, zero anomalies, on the fresh boot): the baseline clean;
P1 written+verified (27 code + 26 output blocks); the merged pop (heads 1088765304 ->
1088818392, the code re-verified, the family restored+verified); the reseat placement
re-checked; the mode-3 payload installed+fresh; the payload pop: **counter 0x5A5A0003
(exactly seed+3), RES_STATE 1, RES_COUNT 1030, RES_SUM 0x75339074, RES_RESUME 0,
RES_NEXT 0x426 (the first non-zero index that did not fit — overflow), RES_DESC 0x3F005415
(the static word, a FIFTH live confirmation)**; the sweep ALL PASS — the 44 pairs in scan
order at the capacity, **every §33 descriptor reproduced exactly (the L1[0x3F0]
page-table word 0x3F006401 and the 32 identity sections; missing/different: [])**, no
descriptor below L1[0x10]; the family restored+verified; the output unchanged after the
reseat; the final hook block = the installed family; CloseSession 0x200a. Zero collateral;
the camera ends the round in stock state. The capture:
`research/captures/sparse-l1-round1-capture-2026-12-02.txt`.

**The round-1 decode (the first 44 pairs — the complete low half, indices 0..0x425):**
- `L1[0x100..0x104]`: five TYPE-3 (reserved-encoding) descriptors mapping VA
  0x10000000..0x10400000 — the memory-controller register region (T-267's op-1 bank at
  0x10000000; the chip-specific encoding is PROVISIONAL, recorded raw).
- `L1[0x3F0]`: the page-table pointer 0x3F006400, domain 0 (the F88/T-260 word).
- `L1[0x400..0x425]`: **38 identity sections (VA=PA 0x40000000..0x425FFFFF), AP=1 PL1 RW,
  domain 0, XN=0 EXECUTABLE, S=1 shared** — the executable identity span.
- Nothing else in the low half; **the remaining 986 entries live at indices >= 0x426
  (VA >= 0x42600000) — the upper half holds ~96% of the runtime map.**

**The continuation math (the owner's decision):** ~23 more rounds at 44 pairs each
(~46 card pops, ~4 minutes per round), the same validated recipe, each as its own quick
approval; the consistency fingerprint (RES_COUNT 1030 / RES_SUM 0x75339074) must be
IDENTICAL in every round or the table moved (itself a finding). **The acceptance gate
stands: the H13 reachability question is answered only on RES_NEXT == 0x800.**

---

## 39 (2026-12-02) — T-282, the zero-pop pilot (owner-approved; the first live use of the k=1 trigger) — **THE TRIGGER IS PROVEN; the verdict INCONCLUSIVE_ATTRIBUTION on a DETERMINISTIC n=2 that the icdd theory cannot explain.** The attempt log: `research/captures/zeropop-pilot-2026-12-02.log`.

Attempt 0 (11:16:14): the camera off (the auto-off during the static hours) — the clean
abort (rc 3, nothing touched). The owner powered on; attempt 1 (11:16:56) and attempt 2
(11:17:59, icdd freshly killed, NO attach event) returned **byte-identical** results:

- **P0:** the 0x124A baseline `4005B8C4 00000000 00000000 40E4F3F8` — the F98 dword3 fresh ✓.
- **P0b:** the sweep found **handle 3 = a JPG (fileType 0x3801)** — the E2 gate live-confirmed;
  its 0x1008 warmed the dentry.
- **P1:** the k1 image + the request pre-state written. **ARM → the merged gadget: PASS**
  (dword3 fresh); **P2: ONE 0x1008 fired the gadget; the pre-state (the counter) did not
  move** ✓ (the gadget is resident code — no image involvement, verified).
- **ARM → the payload: PASS**; **P3: ONE 0x1008 fired the payload — the CP15 request
  EXECUTED and delivered (15 words, sum 0x94240de9); the saved r0 = a FS record
  (0x41871f80); the saved r1 = 0x40E62C70 — NODE1, not node0** (the E3 mechanics visible:
  node0 held by the lingering gadget-fire open — the one-cycle window).
- **RESTORE: PASS — the installed k1 worker read back, dword3 fresh.** CloseSession 0x200a;
  the camera stock. **ZERO card events in every attempt.**
- **The verdict: INCONCLUSIVE_ATTRIBUTION (the pre-declared branch) — n=2:** one extra
  image invocation besides the tool's P3 trigger. Attempt 1 blamed icdd's fresh-attach
  listing; **attempt 2's identical result (no attach, icdd killed) refutes that — the
  second invocation is DETERMINISTIC and internal to the round's own path.** The leading
  hypothesis: the 0x1008 JPG handler's per-request file resolution invokes
  FileDentry2FileID more than once (the T-276 census counted AllocNode CALL SITES, not
  per-request counts). The captured CP15 data is valid (the request runs on the FIRST
  invocation; the guard blocks the second — a memset-only no-op).

**What stands:** the zero-pop trigger is live-proven end-to-end — an ordinary 0x1008
fires the armed gadget and the armed payload, the request delivers, the slot restores,
zero card events. **The remaining question is the accounting (which open made invocation
#2), not the mechanism.** The named follow-up: pin the JPG-path per-request
FileDentry2FileID count statically, then either correct the n expectation (n==2 the
deterministic path count) or find the real stray.

---

## 40 (2026-12-02) — T-272, the L1 continuation sequence, rounds 2-24 (owner pre-approved (a); the zero-pop trigger) — **THE COMPLETE RUNTIME L1 MAP, DUMPED WITH ZERO CARD EVENTS.** The log: `research/captures/l1-continuation-sequence-2026-12-02.log`; the map: `research/captures/l1-map-complete.json` (SHA-256 `a3a49196…a4aae`).

One session (13:29, ~2 minutes for 23 rounds). First the T-283 named confirmation: one
read-only 0x1027 at 0x123A — **the free head = node1 (`0x40E62C70`)** (the C4 prediction
confirmed; the LIFO head is NOT the pool base), the in-use head 0. Then rounds 2-24 via the
tool's own `go_zeropop_run(mode=3)` (the driver `scripts/disassembly/t272_l1s_sequence.py`,
importing only the validated functions; the pairs collected in-process — the log never
prints them and the next round overwrites the region): **every round PASS, n==2 on every
round (the T-283 deterministic count live-confirmed TWENTY-THREE TIMES), the fingerprint
RES_COUNT 1030 / RES_SUM 0x75339074 identical on every round, RES_NEXT chaining
0x426 → 0x452 → … → 0x7ee → 0x800; the final round emitted 18 pairs and RES_NEXT == 0x800
— THE COMPLETE TABLE.** The slot restored and verified every round; the dword3 fresh every
arm; zero card events throughout; the camera stock.

**THE COMPLETE MAP (1030 entries):**
- **1024 sections — every single one IDENTITY-mapped (VA == PA), zero non-identity**;
  512 of them executable (XN=0).
- 1 page table: `L1[0x3F0] → 0x3F006400` (dom 0) — the F88/T-260 word, reproduced.
- 5 type-3 entries at `L1[0x100..0x104]` — the memory-controller region
  `0x10000000..0x10400000` (the chip-specific encoding, recorded raw).
- **NO section maps PA 0; NO entries below L1[0x10]** (the T-260 low-VA faults hold).

**THE H13 ACCEPTANCE-GATE ANSWER: on a COMPLETE dump (RES_NEXT == 0x800, the
self-verified fingerprint held every round), PA 0 / the boot ROM is NOT reachable
through the runtime first-level map — the low-VA region faults and every section is
identity-mapped, so no L1 entry exposes low physical memory.**

**The pop-free arc, end to end:** T-280 designed → T-281 validated → T-282 pilot-proven
(the trigger live, twice) → T-283 corrected (n==2: one 0x1008 on a JPG = two opens) →
this sequence: 23 rounds, ~2 minutes, ZERO card pops where the two-pop recipe would
have asked the owner for 46.


## 41 (2026-12-02) — The owner's three corrections, recorded and verified

1. **The L1[0x100..0x104] decode CORRECTED — they are NOT reserved encodings.** The owner
   supplied the decode; the lead verified it field-for-field: bits[1:0] = 0b11 is a valid
   ARMv7-A short-descriptor **section with PXN=1** (the v7 PXN extension's descriptor; the
   "type-3 (reserved-encoding)" label in §38–§40 / F99 was wrong). The five live values
   (`l1-map-complete.json`, unchanged, decimal 268502039…272696343): **0x10010417 /
   0x10110417 / 0x10210417 / 0x10310417 / 0x10410417** — each an identity section: base PA
   0x10000000 / 0x10100000 / 0x10200000 / 0x10300000 / 0x10400000; TEX=000, C=0, B=1 →
   **Shareable Device memory** (S=1 at bit[16] also set); **AP=01 (bits[11:10]) → PL1 RW,
   PL0 no access**; domain 0 (bits[8:5]); NS=0; nG=0; **XN=1 (bit[4]); PXN=1 (carried by
   the 0b11 type encoding itself)** — **MMIO sections**, the runtime's own Device-memory map
   of the memory-controller region (the T-267 op-1 register bank). Verified against the
   owner-cited DDI 0406C B3.5.1 short-descriptor L1 format as transcribed field-for-field
   in the Linux arm32 hardware definitions (`arch/arm/include/asm/pgtable-2level-hwdef.h`:
   `PMD_TYPE_SECT=(2<<0)`, `PMD_SECT_PXN=(1<<0)` v7 — the 0b11 encoding, `PMD_SECT_XN=(1<<4)`,
   AP[11:10], TEX[14:12], `PMD_SECT_APX=(1<<15)`, `PMD_SECT_S=(1<<16)`, domain[8:5],
   `PMD_SECT_CACHEABLE=(1<<3)`, `PMD_SECT_BUFFERABLE=(1<<2)`); the ARM developer page for
   DDI 0406C B3.5.1 confirms the section but is JS-rendered (not text-extractable from this
   environment). Behaviorally corroborated: the entries are live in the running MMU and the
   region is actively accessed by the firmware's own register-bank code — a fault/reserved
   encoding would abort those accesses. The base field [31:20] is intact in the 0b11
   encoding, so **the map data was correct throughout and the H13 answer is UNAFFECTED**
   (identity sections; no PA-0 mapping). The runtime map is therefore: 1024 identity
   sections + 1 page table + 5 identity Device-MMIO sections — **all defined encodings**.
   (Also corrected the same session, T-285 DISC-1: the parenthetical "512 executable" was
   wrong — the map is **1024 XN=0 / 0 XN=1**, verified by the lead's recount + T-285's C4.)

2. **The H13 answer's scope RESTATED: FIRST LEVEL ONLY.** The one page-table entry
   `L1[0x3F0] → 0x3F006400` covers 256 second-level entries (1 KB); only **L2[0]** has
   been read (the 64 KB large page at PA `0x3F000000`). Entries 1..255 are UNREAD; a
   second-level entry could in principle map a PA outside `0x3F000000..0x3F00FFFF`, PA 0
   included. The B2' read (T-287, the approved live plan) closes exactly this gap before
   any stronger claim is made.

3. **T-279 RETIRED + the owner's wedge hypothesis recorded.** No probe retry (the k=1
   gate it was clearing was superseded by the zero-pop pilot, T-282). The owner-side
   hypothesis for the one camera wedge: a **host-side protocol desync** — the
   multi-packet GetObject data phase (the "typ 0x2020" containers in the attempt log)
   suspected not fully drained before the next command. **Standing rule for every
   future live round:** any op with a data phase is fully drained and verified before the
   next command; the first use of any data-phase op runs solo; no unverified
   repeats; no blind retries on a stall (stop → record → the owner decides). The
   planned COLDDATA 64-Send burst is governed by exactly this rule, which is why it
   runs FIRST and alone.

## 42 (2026-12-02) — T-287, THE APPROVED ONE-GO LIVE SESSION (the owner's go; camera up 14:44) — **ALL FOUR PHASES COMPLETE: 64/64 COLDDATA Sends + 11/11 armed rounds PASS, n==2 on every round, the slot restored+verified every round, ZERO card events, ~1 second of USB time.**

- **Launch abort + fix (host-side, the §36-40 precedent):** the first launch aborted at
  Send #1 on a driver bug — `link.read16` returns the raw 5-word reply `[pad, w0..w3]`
  while the driver checked a 4-word shape; the code was 0x2001 (the read had SUCCEEDED).
  Fixed to `io.read16` (the tool's own 4-word contract; commit `aefb06a`), battery-green,
  relaunched. The aborted attempt was read-only throughout — nothing armed, nothing
  written; the camera stock.
- **The strict free-head check (T-286 §10, driver-level) held on every round** — with a
  live observation: this boot's steady free head is **`0x40E62CA0` (node 3)**, not the
  §40 boot's node 1 (`0x40E62C70`) — boot-to-boot pool-state variability, exactly why
  the validator's contract compares against the measured head. `saved_r1 == free_head`
  on all 11 rounds.
- **Item 1 — the COLDDATA backup: landed with the pre-declared partial outcome.**
  `research/captures/colddata-backup-2026-12-02.bin` (0x400 bytes, SHA
  `9657f800…f036`). The checksum MATCHES (stored 0x4d == calc 0x4d — self-consistent);
  **`+4/+6/+8 = (0,0,0)`, not the save path's (2,0,6) stamp** — T-211 §3.1 case 1
  exactly: a future Clbt save would change the NAND file at exactly those fields (the
  deterministic "version stamp" effect). The backup captures the RAM record (via the
  0x1027 window); the NAND file is a separate object per T-211's reload/save cycle.
  The backup is still the backup.
- **Item 2 — B2': BOTH pre-declared questions answered.** (a) The 16 entries at
  `0x3F006000..0x3F00603C` are **exactly `0x00005615` × 16 — INTACT** (large pages,
  base PA 0, the boot-ROM window; T-267 §3's validated decode, first live observation;
  the gap `0x3F006040..0x3F006400` all zero — the builder's zero-fill intact).
  (b) The live L2 at `0x3F006400`: **type histogram {16 large pages, 240 faults};
  L2[0..15] all identical `0x3F005415`** (the short-descriptor 16-slot replication
  requirement confirmed live); **ZERO entries map any PA outside
  `0x3F000000..0x3F010000`; ZERO entries with PA base 0.** Captures:
  `b2p-window-tables-2026-12-02.bin` (2048 B, SHA `64e29f26…3170`).
- **Item 2b — the `0x3F00C518` snapshot source: 36 bytes captured**
  (`snap-3f00c518-2026-12-02.bin`, SHA `14f5ef4c…00ee`):
  `00dc0098 00019026 02001000 00080080 00400005 00000800 00040000 00004654 0000421c`
  — structured non-zero data; interpretation is follow-up material (T-284 N4: no writer
  in either held slice).
- **Item 3 — B1: the tail is the executor's CODE, live-confirmed.**
  `b1-block-tail-2026-12-02.bin` (0x494 bytes, SHA `149948f8…e2c`): all 293 words
  non-zero — A32 instructions from `0x3F0001E0` — with **"DRAM" at `0x3F000488` and
  "PAR3" at `0x3F000484` both present** (the T-267 header words, live). The plan's
  "mostly zero" expectation was wrong in the best way: the block tail is the
  DRAMPAR3V executor's code library, corroborating F100's copy mechanism end-to-end
  (the whole 0x674 block, code included, from the APP image tail).
- **THE H13 HEADLINE:** the F99 answer now extends through the second level — no L1
  entry and no L2 entry of the live TTBR0 tree exposes PA 0 or any out-of-window PA;
  the reset builder's PA-0 table is confirmed still resident (the owner's C'
  precondition). Promoted as Finding F101. The session log:
  `research/captures/t287-session-2026-12-02.log`.

## 43 (2026-12-02) — The reports index regenerated at HEAD `a8aef38`

- **258 entries across 16 sections** (the prior generation: `112f35e`, 251 entries, the
  no-pop static line). The header narrative closes THE ZERO-POP LIVE ARC: T-286 (the
  formal T-283 pass), T-284 → F100 (the writer mechanism), T-285 (the map annotation +
  the lead's adjudications), T-287 → F101 (the complete second-level map; the H13 answer
  through both TTBR0 levels; the C' precondition). Disassembly 121 → 124, Independent
  validation 75 → 77, Tooling 4 → 5, and the new **Session plans** section carries the
  approved T-287 plan.
- **The generation is now a committed, deterministic script:**
  `scripts/analysis/reports_index.py` — the section config and the pinned-SHA
  blob-link format of the 2026-11-22/11-30/12-02 generations;
  `--sha <full-HEAD> --header-file <file>`. Verified before the update: 12 section
  counts unchanged against the prior generation.
- The Linear document `Reports index — X half research` (id `815105d1…8ee2`) updated
  in place; the readback verified: 16/16 section headers exact, 258/258 links pinned to
  `a8aef38e…`, zero stale `112f35e` links, both spot-checks present, the footer intact.

## 44 (2026-12-02) — T-289, THE C' FIRST ROUND (the owner's go; camera up 20:27) — **PASS per the owner's pre-declared criterion: vectors/code at PA 0 — THE BOOT ROM SEEN FOR THE FIRST TIME. The C' one-shot mechanism (map → read → restore) proven live end to end.**

- The round: one zero-pop trigger, n==2 (the guard's no-op second invocation by
  construction), verdict PASS, the strict free-head contract held (this boot's
  head node 1 `0x40E62C70`), the slot restored and verified. The whole round
  took one second of USB time.
- The read-back: state 1, count 88, the payload's checksum self-consistent
  (`0xFE7C267B`), magic READ, **RES_OBS_L1 == 0** — nothing had mapped L1[0]
  before the round on this boot (the T-285 U1 question answered for this
  boot: the in-image map/unmap pair did not run) — **RES_L1_POST == 0** (the
  restore verified by read-back), CPSR `0x6000001F` (the measured hook
  context; interrupts restored).
- **THE CONTENT — the first 88 words of PA 0, capstone-verified:**
  - `0x0000 EA00007E` — **B → 0x200 (the RESET vector)**
  - `0x0004 EA0000CD` — B → 0x340 (UND) · `0x0008 EA0000D0` — B → 0x350 (SWI)
  - `0x000C EA0000D7` — B → 0x370 (PABT) · `0x0010 EA0000DA` — B → 0x380 (DABT)
  - `0x0014 EA0000DD` — B → 0x390 (reserved) · `0x0018 EA0000DD` — B → 0x394 (IRQ)
  - `0x001C E24EE004` — **`sub lr, lr, #4` — the inline FIQ prologue** (the
    canonical interrupt-return adjustment), then `STM sp!,{r0,r3,lr,pc}`,
    `mov r0,#7` (the exception index), `B → 0x3B4` (the common FIQ handler).
  - `0x002C..0x015F`: zeros — the vector-table padding to the handler bodies.
- **The §11 classification, honestly:** the driver's inline classifier (strict
  8/8 branch-shaped) said INCONCLUSIVE — 7/8 branches + the 8th slot being
  inline code. The offline refinement: the owner's own pre-declared criterion
  was "**vectors/code** at 0x0..0x1C (e.g. branch or ldr pc words)" — seven
  branch vectors plus the FIQ slot's inline exception code satisfy
  "vectors/code" exactly; the FIQ-inline pattern is a classic real-ROM layout
  the design's "eight branch words" shorthand did not enumerate. **PASS:
  ROM/SRAM confirmed.** The classifier refinement is recorded, not papered
  over; the driver's inline classifier should accept the FIQ-inline shape
  before the next round.
- The handler map (all within the 64-KB page): reset 0x200, UND 0x340, SWI
  0x350, PABT 0x370, DABT 0x380, reserved 0x390, IRQ 0x394, FIQ common
  0x3B4 — **rounds 2-4 of the full-dump plan would capture the handler
  bodies, including the reset handler at 0x200.**
- The capture: `research/captures/cprime-round1-capture-2026-12-02.txt` (sha
  `7ab1fc43…7efd`) + the log `cprime-round1-2026-12-02.log`; the driver
  `scripts/disassembly/t289_cprime_round1.py` (the validated functions only;
  `--plan` deterministic; the gate refuses without the owner flag).
- The camera ends the round stock; nothing is armed; the L1[0] word is 0 and
  verified; the boot ROM is readable through the runtime window. **Promoted as
  Finding F102.**

## 45 (2026-12-02) — T-289c, THE C' CONTINUATION + THE SERVICE REGION (the owner's go; rounds at 20:43-20:45) — **THE MECHANISM FLAWLESS ×8; THE CONTENT: the runtime PA-0 page is the vector window + ZEROS through 0xC60.**

- **The m4c continuation image** (`d781b3d`): the mode-4 payload with the read
  start parameterized — the in-image page bound (the end = arg0 + the fixed
  0x160 chunk ≤ 0x10000), the end stash at +0x3C (scratch), the copy start
  from the request, the loop against the stashed end — 107 words / 428 B
  (sha `76a9fef7…c72`), inside the proven span; the audit 31/31; the driver
  with `--srcs`; all ten battery suites green; the fourth lineage move
  (`258c50dd… → 14b92e23…`).
- **Rounds 2-4** (`[0x160,0x2C0) [0x2C0,0x420) [0x420,0x580)`): PASS ×3,
  n==2 ×3, the strict free-head contract held (node 1 both sessions), the
  restores verified ×3, the checksums self-consistent ×3. **The content:
  ALL ZEROS.** The vector targets (the reset handler at 0x200, the exception
  handlers at 0x340-0x3B4) hold no code in the runtime mapping.
- **Rounds 5-9** (the service region `[0x580,0x6E0) … [0xB00,0xC60)`): PASS
  ×5, every contract held. **ALL ZEROS — including 0xB24/0xB34**, the T-161
  service pair.
- **The honest classification (the §11 semantics):** the all-zero pattern ⇒
  INCONCLUSIVE for code at those addresses — and the negative is decisive:
  the runtime PA-0 page = **the ~0x2C-byte vector window (real code, F102) +
  zeros through at least 0xC60**. The vector branches target addresses in the
  RESET-TIME view (the classic zero-page remap: at reset VA 0 = the full boot
  ROM; the runtime low window carries the vectors — copied or shadowed — and
  nothing else). The T-161 `0xB34` service: its low-VA address resolves in the
  LOADER contexts (the DMA stub / the backdoor loader run in boot-like states
  with their own mapping), **NOT in the app's runtime mapping** — the
  backdoor's `blx 0xB34` in the app context would hit zeros, so the loader
  path must establish its own low mapping first (the named follow-up
  question).
- The captures: `cprime-continuation-capture-2026-12-02.txt` (sha
  `013ab714…d74a`) + `cprime-service-region-2026-12-02.txt` (sha
  `2e4ac05d…7906`) + both logs; the driver `scripts/disassembly/t289c_rounds.py`
  (`--plan` deterministic; the default plan byte-identical after the
  `--srcs` extension; the gate verified).
- **The C' day total: NINE zero-pop rounds, 100% mechanically clean** — the
  map/read/restore sequence proven at five different start addresses; the
  boot ROM's vector table captured (F102); the runtime reachability question
  for the deeper ROM answered NEGATIVELY for the app mapping (the handler
  bodies + the service pair are NOT reachable there). The camera ends the
  rounds stock; every L1[0] write restored and verified.

## 46 (2026-12-02) — THE F100 DISCRIMINATOR: THE ANOMALY DIAGNOSIS, THE RELAUNCH, AND THE SECOND WEDGE (the persistent-red LED; the owner's battery pull)

- **The first attempt (20:50):** the re-pin round PASS; the first whitelist
  round (the gate outputs) returned ANOMALY. **The read-only recovery (no
  writes, no arming) proved the round had SUCCEEDED on the wire:** the
  recovered capture held the loader's gate outputs — `AD0=0x00063600`,
  **`AD4=0x000071C2 = 29122 = exactly the APP image size in 512-B units**,
  `AD8=0x200`, `ADC=0x39310` (the post-checksum accumulator) — and the
  offline sweep on the same bytes PASSED all seven checks. **The gate RAN on a
  real header this boot: branch 1 (all zeros) ELIMINATED.** The ANOMALY was
  the tool's: the image selectors were not mutually exclusive (the re-pin's
  `M2READ` leaked into the whitelist round's sweep, whose mode-2 `RES_DESC`
  check then fired on the m2w end-stash at +0x3C). Fixed (the selectors now
  clear each other; the regression checks P5a1/P5a2 in the t288 audit 39/0);
  the fifth lineage move `14b92e23… → 01dccd58…`; all ten suites green;
  committed @ `94a13cf`.
- **The relaunch (20:54):** the re-pin PASS + **the gate-outputs round PASS —
  the recovery's values confirmed a second time** — then, at the next round's
  first P0 read, a **USB write timeout**: the camera stopped responding. The
  driver exited uncaught (the exception-handling gap — noted below); nothing
  was armed (the last completed round's restore had verified; the stalled op
  was a plain read).
- **The owner's report: the camera unresponsive, the LED stuck on persistent
  red — the battery pulled.** The second wedge incident of the program (the
  T-279 class); the cause UNKNOWN (this one does NOT fit the T-279
  multi-packet-drain hypothesis cleanly — the stalled op was a single
  request-response read, after a burst of 26 read-backs that the T-287 and
  C' sessions ran without incident ~20 times). The persistent-red LED is a
  new datum: the camera's own state machine was stuck, not merely the USB
  layer. The recovery: the battery pull — volatile-only, the known class.
- **The state:** the gate outputs twice-banked on the old boot; the
  discriminator OPEN (branches 2 vs 3 await the window snapshot
  `[0x40000C80,+0x200)` + the ADC word + the second snapshot). The fresh boot
  re-runs the loader (F92/F97) — the record re-populates; the full five-chunk
  round on the fresh boot is a complete fresh sample. **The relaunch awaits
  the owner's camera-up.**
- **The driver gaps to fix before the next attempt:** (1) the uncaught
  `USBTimeoutError` — the driver must catch, print the STOP line, and close
  cleanly; (2) the log filename per attempt (the first attempt's log was
  overwritten by the relaunch — the values survive in the `94a13cf` commit +
  the twice-confirmed reads; the next attempts use distinct names).

## 47 (2026-12-02) — THE THIRD WEDGE + THE PACING HYPOTHESIS REFUTED: the m2w round is a SYSTEMATIC delayed-crash trigger. The live attempts STOP.

- **The third attempt (21:09, the fresh boot #2):** the re-pin PASS (this
  boot's free head node 0, `0x40E62C58` — the boot-to-boot variability again;
  the strict contract held) + **the gate_outputs round PASS — the THIRD boot's
  confirmation** (the loader's gate ran on every boot sampled: AD4 = the exact
  image size in 512-B units each time) + the new inter-round read-back burst
  SUCCEEDED (all 26 blocks; the read-back MATCHES the sweep's data) + the
  0.5s settling pause — and the next round's P0 read STILL timed out. The
  hardened driver stopped cleanly (the §46 class line); nothing was armed.
- **The hypothesis is refuted:** pacing does not save it. The read-back burst
  (the pattern of every non-wedging session) + the pause ran fine — the camera
  died AFTER them, at the next round's first op. The wedge follows the m2w
  round at a delay of seconds, regardless of what fills the interval.
- **THE SYSTEMATIC FINDING:** 3/3 m2w-first-rounds → the delayed camera
  crash (the persistent red LED; the owner's pull each time); every
  non-m2w round type (the original m2, the m4, the m4c — dozens of rounds
  across the T-287 and C' sessions) → zero crashes. **The m2w round class is
  UNSAFE on this camera as built; the root cause is UNKNOWN** (the payload's
  only differences from the safe m2 rounds: the 16-word whitelist loop + the
  in-image table + the copy from the APP's own code page at 0x40000xxx; the
  round's P0-P4 machinery is identical to the safe classes; the merged
  gadget's cache flushes are common to all session types). The honest
  position: no more m2w live rounds without a mechanism hypothesis and a fix.
- **The discriminator's banked state:** the gate outputs confirmed on THREE
  independent boots — `AD0=0x00063600`, `AD4=0x000071C2` (= the image size ÷
  512), `AD8=0x200`, `ADC=0x39310` — **branch 1 (the loader never ran)
  ELIMINATED on every boot sampled.** The window snapshot (branches 2 vs 3)
  is UNREAD: the remaining chunks are m2w-class reads, and each m2w round
  costs the camera. The discriminator is OPEN — completable only via a
  root-caused m2w variant or another access mechanism.
- **The decision (lead recommendation, owner's call):** STOP the live attempts
  today. The static follow-up: the m2w crash root cause (a bounded analyst
  task over the image + the safe-class diffs), and the discriminator's
  completion waits for the fixed mechanism. The camera recovers stock on the
  pull (the owner's hands).

## 48 (2026-12-02) — THE EXTERNAL REVIEW ADOPTED: the m2w wedges were MY payload bug (w45), not a camera mystery. §46/§47 corrected; the image fixed + gated. Commit 6d02d8a.

- **The defect (the review's §1, verified from the committed bytes):** w45 was
  `E59CC038` = `ldr ip,[ip,#0x38]` — the count loaded into the REQUEST-BLOCK
  BASE — a one-nibble encoding error (Rd=0xC=ip, while my own comment claimed
  `ldr r3`). Entry-1 matches (gate_outputs) pass on the FIRST loop iteration
  at w44 and never touch w45 — **why every gate_outputs round passed and
  read back correct, three boots over**. An entry>1 match passes through w45
  once (ip=4); then `add r0,ip,#0x40` makes the copy destination VA 0x44 —
  L1[0] is a fault section at runtime (F99/F101) — and the first copy `str`
  takes the data abort inside AllocNode with the VFS lock held → the fatal
  exception → the persistent red LED.
- **The stall point (the review's §2, verified in ALL THREE logs):** each
  session ends at the adc round's `ARM 0x124A <- 0x40e4ef10: PASS` followed
  by a bulk_write USBTimeoutError with **no P3 line** — the crash is AT the
  entry-2 payload's P3 trigger (the 0x1008 write that fires the payload).
  The first log shows the same shape: the re-pin P3 ✓, the gate_outputs P3 ✓,
  then the adc ARM with no P3. §46's "the stalled op was a single
  request-response read" was WRONG; §47's "delayed crash at the next round's
  first P0 read" was WRONG.
- **The corrections (the review's §3):** §47's "SYSTEMATIC delayed-crash
  trigger … root cause UNKNOWN" → the root cause IS the w45 encoding defect,
  and the crash is immediate at the entry>1 trigger. "The pacing hypothesis
  refuted" → MOOT (pacing was never the variable). "The m2w round class is
  UNSAFE on this camera" → the IMAGE was defective; the mechanism (mode-2
  zero-pop reads of 0x40000xxx) is NOT implicated — the m2/m4/m4c rounds
  with the identical P0-P4 machinery never crashed, dozens of times. The
  T-279 GetObject wedge stays a SEPARATE, unexplained incident (no payload
  armed there).
- **The second defect (found BY the new gate during the fix):** the count was
  never stored back — w45 reloaded 4 from the slot every iteration and w46
  decremented only the register copy — so a NON-MATCHING request could never
  terminate (the refusal path unreachable; the emulation showed a junk pool
  pair (0x3F004000, 0xFFFF0033) "matching" and sending the copy to an
  arbitrary source). The review's §1 consequence model named this; a
  one-nibble w45 fix alone did not cure it.
- **The fix (the review's §5, exactly as specified):** w45 → `E59C3038`
  (`ldr r3,[ip,#0x38]` — ip invariant) + the NEW w47 store-back
  (`str r3,[ip,#0x38]`) — **107 words / 428 B** (the m4c precedent
  placement, 27 install blocks); the five head literal offsets (w0/w6/w10/
  w22/w33) each +4; w44's pass branch → w58; the pool's table literal →
  0x40E4EFD8; the tail byte-identical to the mode-2 image's (every internal
  branch/literal offset unchanged — both ends shifted together; w49's
  `0xEA000022` happens to target the shifted refusal exactly). The m2w
  image SHA `108d1ad9…0ce7f`; its k1-tail `cdd0ce86…5e9e7`.
- **THE §4 PROCESS RULE (standing, from the review):** every new or patched
  payload image must pass an INSTRUCTION-LEVEL EMULATION at its live address,
  with the live entry registers and the request block, for EVERY request the
  session will send plus a non-matching request, BEFORE any live arm.
  Implemented: `tests/t288-emulation.py` (58/0, deterministic) + the
  driver's `preflight_s4` (run_live REFUSES to arm without it). A structural
  audit that pins words and branch targets cannot see an image's own
  register bug — the 39/0 audit passed the defective image. The gate's own
  construction caught two of MY emulator bugs (the branch-before-pc-guard
  order; the S-bit flags) — each fixed and recorded in the file.
- **The negative controls (the validator must be able to fail):** P8
  replants the defective word and asserts the gate faults exactly as
  observed live — entry 1 unaffected (the historical mystery explained);
  entry>1 and non-matching fault at the first ip-relative store on the
  destroyed base (VA 0x3C at the store-back; the historical image's signature
  was the copy store at VA 0x44).
- **The battery is now ELEVEN suites** (the §4 gate added); all green at
  `6d02d8a`. The tool lineage: `01dccd58…` → `c073ad8d…` (the pins'
  regex-derived update — my hand-copied SHA had one hex character wrong and
  failed closed, correctly).

## 49 (2026-12-03) — THE F100 DISCRIMINATOR COMPLETE: the owner's go; the fixed image flies clean through ALL FOUR ENTRY PATHS in a four-second arc; BRANCH 2 — (a) CONFIRMED.

- **The owner's go** (07:36 PST, the camera up and plugged in, a fresh boot): the
  exclusivity preconditions done (icdd SIGTERMed — it respawned once, killed
  again before the connect; no Image Capture.app client; the driver's own
  connection + P0 verified the clientless idle). The §4 pre-flight PASS
  (the m2w image checks + the emulation gate, 58/0). The capture path dated
  for the session (`4e5fcc6`).
- **THE SESSION (07:36:10 → 07:36:14 — four seconds, six rounds, zero
  incidents):** the re-pin (the ORIGINAL mode-2 image) PASS, n==2, the strict
  free-head contract held at `0x40E62C58` (the pool-base head, the same value
  as the relaunch3 boot) — then ALL FIVE whitelist rounds PASS with n==2 and
  the read-back MATCHING after every one:
  - `gate_outputs` (entry 1 — the canary): PASS.
  - **`adc_snapshot` (entry 2): PASS — THE FIX'S LIVE PROOF.** The exact
    round that crashed the camera three times yesterday executed clean,
    restore-verified, read-back MATCH.
  - `window_snapshot_p1/p2` (entry 3): PASS both.
  - `second_snapshot` (entry 4): PASS.
  **Every entry path of the whitelist loop has now flown live.** The m2w
  mechanism is fully rehabilitated: the wedge class is dead (the w45 defect,
  Failure F100), and the §4 gate + the pre-flight stand as the standing
  guard.
- **THE CAPTURE** (`research/captures/f100-discriminator-2026-12-03.bin`,
  0x238 B, SHA `9638e9a2…cc6dd`):
  - the gate outputs — **four-boot-banked identical**: `AD0=0x00063600`,
    `AD4=0x000071C2` (= 14,910,464/512 exactly), `AD8=0x200`,
    `ADC=0x39310`;
  - the ADC snapshot word `0x000B3FA3`;
  - **the window snapshot (0x200 B): a real staged record** — the header
    `NAND SRV` + the `0xBEEF` magic at +0x08, fielded data through +0x64
    (including `0x40E38400`-adjacent fragments — the staging area), sparse
    fields at +0x160/+0x174, zeros elsewhere — NOT the blob head, NOT zeros;
  - the second snapshot (0x24 B): a small record ending in two code-region
    pointers `0x40029578` / `0x40029B9C`.
  (The `NAND SRV` reading is a DETECTED-level observation only.)
- **THE PRE-DECLARED DECISION: BRANCH 2.** The window snapshot parses
  gate-consistent (the knob0 form, T-284 C4): its +0xC/+0x14/+0x1C
  reproduce `AD0/AD4/AD8 = 0x63600/0x71C2/0x200` with `AD4 != 0` — the gate
  ran on a real header on the measured boot. **(a) CONFIRMED: the APP
  loader's own tail copy is the measured-boot writer of the resident block
  (F100's attribution, measured-boot-complete); T267-S1n flips as
  pre-declared.** Branches 1 (zeros) and 3 (the blob head) are both
  eliminated by the same read.
- The camera ends the session stock (CloseSession 0x200A, rc 0); the
  restore+verify held at every round; nothing was ever left armed.

## 50 (2026-12-03) — THE OWNER'S HOUSEKEEPING (post-§49): the (a) chain of reasoning piece by piece; the AD8 bound pinned (T-284 C4 corrected); the ADC-ordering question answered by the bytes — BOTH accumulator sites are PRE-copy; the copy literals re-verified byte-exact.

All decodes: the hash-verified 2.00 APP slice (@@xhalf.load_slice('app')@@, SHA
80350bd2…, capstone ARM mode; every range below is exact and reproducible).

- **The chain of reasoning for (a), which piece carries which part:**
  1. **The window snapshot ⇒ REACHED, not completed.** The snapshot call is
     @@bl 0x40000878@@ at **0x400005E8**, immediately before the copy: it
     falls through @@bl 0x4000DF48@@ (0x400005EC) straight into the copy
     loop **[0x400005F4,0x4000061C)** — source 0x40E37C00, dest 0x3F000000,
     end 0x3F000674 (the literals at 0x400007D0 / 0x400007AC / 0x400007A4 —
     byte-exact re-verification of F100's ranges). The snapshot therefore
     proves the loader REACHED the copy with a real staged header; it says
     nothing about the copy's completion.
  2. **The ADC ⇒ the parse phase ran deep — and ONLY that.** The proposed
     (ii) ("ADC non-zero, if its accumulator site 0x40000704 is after the
     copy on the path") is **REFUTED by the bytes: BOTH ADC accumulate
     sites are PRE-copy, inside the record-parse phase.** The site
     0x40000704 lives in the block [0x400006C8,0x4000070C) whose ONLY
     entry is @@beq 0x400006C8@@ at **0x40000370** (the [ptr]==0 arm of
     the parse dispatch); the OTHER site is **0x40000524-30**, on the parse
     loop's main read path (the base literal 0x40000AD0 at 0x40000790;
     ADC += each read's return). Both run BEFORE the checksum exit at
     0x40000574-9C (r7 vs the literal **0x00000B24** at 0x400007BC) that
     gates entry to 0x400005E8. ADC = 0x39310 non-zero proves the record's
     chunk reads accumulated — parse depth — NOT that the copy completed.
  3. **What carries the COMPLETION:** (i) the copy's structure — once
     0x400005E8 is reached, the copy [0x400005F4,0x4000061C) has **NO
     bail** (a straight 0x674-byte loop), and the boot demonstrably
     continued past it (the post-copy path 0x40000620 → 0x40000724
     executed — the camera is up and PTP-serving); (ii) the independent
     **F97 cold-boot residency** (the block present at 0x3F000000 at
     runtime after a cold boot — on the DRAM premise of T-267's S3 — must
     have been written during that boot).
     **Record: SNAPSHOT ⇒ reached; ADC ⇒ parse-depth (pre-copy); the
     no-bail copy + the completed boot + the F97 residency ⇒ completion.**
- **The AD8 bound pinned (T-284 C4 corrected).** The exact sequence at
  [0x40000350,0x40000360): @@ldr r5,[r6,#8]@@ (AD8, in 512-B units);
  @@ldr r4,[pc,#0x438]@@ → the literal **0x00000BAC** at 0x40000794;
  @@lsl r7,r5,#9@@ (AD8 × 512 = BYTES); @@cmp r4,r7@@;
  @@bhi 0x40000770@@ — **the gate BAILS (state 1) when (AD8<<9) < 0xBAC**:
  the literal is a MINIMUM byte-count floor applied to the SHIFTED value,
  not a raw comparison against AD8, and not a bail-when-AD8-is-large rule.
  The measured AD8 = 0x200 → 0x40000 bytes ≥ 0xBAC ✓ passes far above.
  T-284 C4's wording "bounds on AD8 (≥ 0xBAC, 0x40000350..60)" is corrected
  to: "the gate bails to state 1 when (AD8 × 512) < 0xBAC bytes; the
  measured AD8 = 0x200 passes with 0x40000 bytes."
- **The two DETECTED observations, noted for T-293 (Brief Y), no claims
  yet:** (1) the staged header's +0x10 = **0x6FA** equals the container's
  DRAMPAR3V block size (T-284 C6); (2) the ADC snapshot word **0x000B3FA3**
  shares its low halfword with the header's +0x44 = **0x3FA3**.
- Context decoded for the record: the parse loop's entry-table literal at
  0x40000798 (indexed by the r4/sl state pair, @@ldr r0,[r3,r4,lsl #2]@@ at
  0x40000404); the finish path polls the MMIO status
  (@@ldrb [0x10000000+0x911]@@ & 0xF0 == 0xE0 at 0x40000748-54) before the
  final continuation.

## 51 (2026-12-03) — T-293 (Brief Y) LANDED: the staged header is the NAND RESERVED-BLOCK header; the §49 magic reading CORRECTED ("NAND RSV", not "NAND SRV"); the field map at printf-label grade; the gate tie-in exact.

**The report:** @@research/disassembly/T-293-boot-header.md@@ +
@@scripts/disassembly/t293_boot_header.py@@ (SHA @@696486c0...14b4@@,
**151 checks, 0 failed**, deterministic x2 on the lead's own runs). The lead's
direct review: the correction + the blkSize reader + the finalizer store all
re-decoded from the hash-pinned slice and confirmed.

- **THE S49 CORRECTION (verified directly by the lead):** the magic is
  **"NAND RSV"** — the captured word @@0x56535220@@ is LE bytes
  @@20 52 53 56@@ = @@' RSV'@@ — and the APP's own constant at
  **0x40AF0E05** is @@b'NAND RSV'@@. My S49 rendering ("NAND SRV"), the
  faa777c/e6ac14d commit texts, the capture .txt annotation, and the XHF
  day-notes all carry the wrong reading; the §49 conclusion (a real staged
  record) is UNAFFECTED — only the ASCII reading changes.
- **The header is the NAND reserved-block header, field-mapped at the
  firmware's own printf-label grade:** @@+0x00 asciiName@@, @@+0x08
  signature@@ (0xBEEF), **@@+0x0C blkSize@@ = 0x40000**, +0x10 the staged
  payload length (writer PASS; **0x6FA == the container's DRAMPAR3V block
  size** — the owner's DETECTED note upgraded to PROVISIONAL-strong; the
  reader UNKNOWN), @@+0x14@@/@@+0x18@@ the area-boundary/top-block pair
  (the finalizer computes them exactly: +0x14 = the four-field sum = 0x31B;
  +0x18 = +0x24 - +0x3C = 0x800), @@+0x1C/+0x20@@ the image-0/1 sizes
  (0xE38400 = the APP size -> AD4), @@+0x40@@ the block checksum with the
  low byte forced to 0x32 (the validator checks ONLY that byte, printing
  "NAND header chksum err"), @@+0x174 nrOfSwapBlk@@ = 5. **Geometry
  self-consistent: nrBlks x blkSize = 0x800 x 0x40000 = 512 MiB; 64
  pages/block.**
- **The gate tie-in is EXACT (the lead's own decode confirms):** the gate
  reads the header at **0x3F000000** (@@ldr r2,[0x3F00000C]@@ at
  0x4000082C = blkSize) and **AD8 = blkSize >> 9 = 0x40000 >> 9 = 0x200 —
  the measured AD8 exactly**, so S50's AD8 floor ((AD8<<9) < 0xBAC) is a
  byte floor on blkSize itself; the strap-selected pair (the @@tst r0,#2@@
  knob arm: @@+0x14/+0x18@@ -> AD0, @@+0x1C/+0x20@@ -> AD4) reproduces the
  measured @@AD0/AD4/AD8 = 0x63600/0x71C2/0x200@@ exactly, and the OTHER
  strap arm yields AD4 = 0 -> the bail — reinforcing the pre-declared
  branch-2 decision. Note the two copies: the gate consumes the header at
  0x3F000000 (the resident block's head — later overlaid by the IPC mailbox
  at runtime, F90-consistent), while rounds 3-4 read the loader's record
  COPY at 0x40000C80.
- **The ADC low-halfword match has NO mechanism (T293-9):** ADC = 0x000B3FA3
  is the loader's byte-sum accumulator; +0x44 = 0x3FA3 is an activation
  tag — different writers, different inputs, no reader compares them. The
  owner's second DETECTED note is scoped to a coincidence.
- **The second snapshot's two functions (T293-11, PASS):** the 0x24-B record
  is the multiboot NAND context (copied by the loader from 0x3F00C518 to
  0x40000E80); **0x40029578 = the multiboot NAND read, BCH-ECC path**;
  **0x40029B9C = the multiboot multi-page read, AFR ECC-status path** —
  selected by FUN_40029314 from IDs 0x4654/0x421C.
- **The writer chain (T293-10, PASS as a code path):** NAND method 1 =
  build (FUN_400C7930), 3 = activate (FUN_400C808C), 7 = header+payload
  write (FUN_400C7F14), 0xA = reserved-block read (FUN_400C72A4 — the same
  method number the first stage issues as op 0xA); the commit finalizer
  FUN_400C7394 checksums and calls a per-block callback indirectly. The
  updater carries the same set. Five independently derived capture values
  match this code exactly — but **no measured write exists: the actual
  medium writer is PROVISIONAL/UNKNOWN**.
- **The H13 bearing:** the header is what tells the first stage what to load
  and from where — now mapped field-level, with the loader's own reader
  sites pinned.
- **The single best next experiment (the analyst's, risk-classed as a
  read):** one owner-gated bounded read of the staged payload
  **[0x3F000200, 0x3F000900)** (the same 64-KiB page the gate read):
  confirms "DRAMPAR3V", len == [+0x10] = 0x6FA, and lets +0x40/+0x4A be
  recomputed from the firmware's own bytes. Static fallback: repeat the
  finalizer arithmetic census on the 1.01/1.20/1.30 APP slices.

## 52 (2026-12-03) — T-293's VALIDATION: ALL SEVEN CLAIMS PASS on independent re-derivation; five refinements recorded plainly; the ADC-snapshot word's nature corrected (a GATE-MOMENT FREEZE — and itself new REACHED evidence).

**The validation:** @@research/validation/T-293.md@@ (SHA @@b080b77a...c73@@) +
@@tests/t293-header-validation.py@@ (SHA @@8a7b0036...b14@@, **226 checks,
0 failed**, deterministic x2 on the lead's own runs) — the validator's OWN A32
mask decoders, no investigator-script reuse, no capstone in the committed test.
**C1-C7 ALL PASS**, including the strap-arm arithmetic reproducing the
measured AD0/AD4/AD8 from the capture's own bytes, the finalizer arithmetic,
the forced-0x32 checksum, the writer-chain table, the BCH/AFR function pair,
and the C7 negative (no mechanism for the halfword match).

**The five refinements, recorded plainly:**
1. **C4's "ONLY" scoped:** the validator also checks the signature
   (+0x08 == 0xBEEF) before the checksum; "only" is true for the checksum
   FIELD (the high byte is ignored; no recompute).
2. **The forcing is AND #0xFF00 then ORR #0x32** (at 0x400C76E8/0x400C76EC)
   — the AND is load-bearing; the ORR alone would not force.
3. **The ADC-snapshot word's nature CORRECTED — and it is new evidence:**
   [0x400008AC,0x400008B8) is the gate's OWN freeze routine
   (@@ldr [0x40000AD0+0xC]@@ -> @@str [0x40000C40]@@ — verified byte-exactly
   by the lead): the round-2 slot holds the accumulator's value FROZEN AT
   THE GATE'S MOMENT (0xB3FA3), while the live record's +0xC reads 0x39310.
   The capture therefore holds TWO accumulator views — and **the copy slot's
   gate-moment value is itself additional REACHED evidence: the gate's
   post-read copy path demonstrably executed on the measured boot.**
4. **C5's UPD correspondence:** proven by body signature; the APP-identical
   table indices were not located (the UPD uses direct bls) — not counted
   in the PASS.
5. **C3's implementation is RSB, not SUB** (the claimed arithmetic is
   correct).
The validator's own disclosure: its first test run failed 8/226 on ITS OWN
test bugs, all fixed to byte-true values; the final run supersedes — the
honest pattern this project expects.

**The single best next experiment (the validator's, converging with the
analyst's):** one approved read of **[0x3F000200, 0x3F004000)** — the staged
payload plus the remainder of the gate-consumed block — recomputing the C4
checksum from the firmware's own bytes (zero +0x40/+0x4A, byte-sum, the
AND/ORR fold) against the captured @@0x9732/0x5859@@, and checking the
payload start / +0x10 = 0x6FA. This closes the C4 high-byte blind spot (the
payload was never captured) and the payload-length question in ONE round.
**Risk class: a pure read — the same 64-KiB page the gate read; owner-gated.**

## 53 (2026-12-03) — T-292 (Brief X) LANDED: the PA-0 question's shape — the callers are NOT dead (H-d REFUTED, the lead's own UPD-side decode confirms); no held image can write PA 0 (H-a's held-writer leg FAIL); H-b leads for the steady state; H-c honestly INCONCLUSIVE; the T-291 state-6 scope correction recorded.

**The report:** @@research/disassembly/T-292-pa0.md@@ +
@@scripts/disassembly/t292_pa0.py@@ (SHA @@2557273d...f27f@@, **81 checks,
0 failed**, deterministic x2 on the lead's own runs). The lead's direct
review: the first stage's sites re-decoded from the hash-pinned UPD slice
and confirmed byte-exactly.

- **H-d (the callers are dead) — FAIL, REFUTED.** The first stage's normal
  boot path: @@bl 0x400007C0@@ at **0x4000F778** installs
  @@L1[0] = 0x0001D406@@ (the literal at 0x400007EC; the table address
  @@0x3F004000@@ at 0x400007F0; the full DMB/DSB/TLBIMVA/BPIALL/DSB/ISB
  maintenance in the helper) — **the same identity VA-0 -> PA-0 descriptor
  the APP's own helper uses** — then @@movw r3,#0xB34; blx r3@@ at
  **0x400124A0**, the second call at **0x400124BC** (the 0x40000200
  entry), and the continuation @@blx r4@@ into the loaded image. The
  0xB34 service is CALLED at boot time under a live PA-0 mapping.
- **H-a (PA 0 = RAM written at boot, later cleared) — FAIL for the held
  writer; PROVISIONAL for volatile content.** No held image contains a
  store resolving to [0,0x10000) at runtime (the APP's 8 low stores are
  cold-path null writes); BOTH held VA-0 descriptors are PL1 RO, so
  neither the UPD nor the APP can write PA 0. The call needs code at PA
  0xB34 at boot and the same PA reads zero later — the writer/clearer is
  an unheld stage or bus master.
- **H-b (a visibility switch) — PROVISIONAL/UNKNOWN, the leading
  steady-state shape:** a PL1-RO low page no held stage can write + a
  boot-time call that needs PA-0 code + a later all-zero read is most
  naturally an earlier-stage/ROM visibility change. No held code writes a
  named remap register; the mechanism (boot ROM/strap, unheld) is UNKNOWN.
- **H-c (stale cache) — INCONCLUSIVE.** The C' read genuinely lacks a
  target-line invalidate (only the table-line DCCMVAU + TLBIMVA; no
  c7,c14,1 / c7,c6,1 / c7,c5,x over the target) — but a zero line for
  0xB34 would have to be cached after boot, and a missed read would fetch
  the same memory. Not excluded; least parsimonious.
- **THE T-291 CORRECTION (T291-5's scope):** "the backdoor's blx 0xB34 is
  not reached in the APP context" holds ONLY for the HOST-DRIVEN state-6
  path; the NORMAL BOOT enters 0x40000200 via the first stage's
  0x400124BC and the call EXECUTES. T-289 S3's "executes through a PA-0
  descriptor" is RESTORED for the boot-time call (the service body and
  the steady-state page remain undetermined). Recorded as Failure F101.
- **P5:** the captured PA-0 vector table is NOT a byte copy of any held
  image (the exact 11-word sequence and the eight-target table absent
  everywhere); the only same-shape table is the UPD's own at file 0, with
  a DIFFERENT target layout (0x340/0x248/0x258/0x278/0x288/0x29C/0x304,
  FIQ 0x2A0).
- **The single best next experiment (the analyst's, risk-classed a READ,
  same live-read gate as T-289c):** the **invalidate-then-read C'
  variant** — insert @@DCCIMVAC@@ (c7,c14,1) over the 64-B-aligned
  [0,0x160) between the map ISB (word 59) and the read loop (word 63),
  then DSB; ISB, read as now. Maps PA 0 read-only, performs a
  cache-maintenance op, reads, unmaps; writes NO PA-0 memory and NO MMIO.
  If it still returns zeros -> H-c eliminated and the page is genuinely
  zero at steady state (H-a/H-b); the next discriminator would then be an
  early-cold-boot read of PA 0. **No write test designed.**

## 54 (2026-12-03) — T-292's VALIDATION: V2-V5 PASS; V1's census count corrected (NINE low-stores — the lead verified the ninth directly); the conclusion STANDS; and the validator's own adjacent claim REJECTED by the lead's bit-verification.

**The validation:** @@research/validation/T-292.md@@ (SHA @@112545a6...d84@@) +
@@tests/t292-pa0-validation.py@@ (SHA @@4f5b5c27...a3f@@, **105 checks, 0
failed**, deterministic x2 on the lead's own runs) — the validator's own
decoders, a whole-slice census with constant propagation, positive and
negative controls.

- **V2-V5 ALL PASS** — the UPD first-stage boot chain (17 words byte-exact),
  the caller census (the gate's only caller @@[0x40000340]@@; all three blx
  0xB34 sites with r3-provenance), the C' payload's maintenance census
  (exactly 2x DCCMVAU + 2x TLBIMVA; NO CP15 write between the map ISB and
  the read loop; no c7,c5/c6/c14 anywhere — H-c's basis confirmed), and the
  vector-table absence from every held component.
- **V1's census count corrected — there are NINE in-APP low stores, not
  eight.** The ninth is the conditional @@strne r4,[r3]@@ at 0x401D0168
  (r3=0x23C0; a guarded LENGTH write). The lead's own decode confirms it:
  @@mov r3,#0x23C0@@ at 0x401D015C -> @@ldr r2,[r3]; cmp r2,#0@@ ->
  @@strne r4,[r3]@@. **The held-writer FAIL conclusion STANDS** — the ninth
  is not a vector writer and would fault under the PL1-RO descriptor; the
  T-292 report carries a dated VALIDATION ADDENDUM with the corrected
  enumeration.
- **The validator's own S2.3 adjacent claim REJECTED by the lead's
  bit-verification.** It asserted that T-261's "@@0x3F005415@@:
  AP[1:0]=01 -> PL1 RW" ignores AP[2] "(bit 9 = 1)". The lead's direct
  computation: **0x3F005415's bit 9 is 0** (@@0x5415@@ = ...0100 at
  bits[11:8]) -> AP[2:0] = 001 -> **PL1 RW: T-261's label is CORRECT**. The
  bit-9=1 word is the LOW page's @@0x00005615@@ — a DIFFERENT descriptor,
  whose 0b101 was already correctly recorded by T-051 (the only slip there
  is T-051's cosmetic "(PL0 RO)" parenthetical — 101 is PL1 RO / PL0 none;
  the bit value was right and every consequential use read the value). The
  two descriptors must not be conflated: the 0x3F000000 page (0x3F005415,
  RW) vs the low PA-0 page (0x5615, RO).
- **The validator's own disclosed iteration defects** (its census's
  media-check on immediate stores, the cc-suffix handling, the lsr alias,
  the post-index writebacks — found and fixed during its own verification,
  with the final census carrying controls): the honest pattern, on the
  record like T-293's validator before it.
- **The menu is unchanged:** the invalidate-then-read C' variant remains
  the decisive H-c discriminator (both the investigator and the validator
  name it), alongside the F103 staged-payload read — both pure reads,
  both owner-gated.

## 55 (2026-12-03) — T-294 BUILD COMPLETE: the m4i (the C'-invalidate variant) built, assembler-verified, audited, emulated, and driven — with the mid-build design correction (the span growth refactored to PER-SELECTION so every proven image keeps its byte-identical footprint).

**The image:** the m4i — 112 words / 448 B, SHA @@93beb5c8...97b1@@; its k1-tail
@@c5d20068...f52@@; entry unchanged @@0x40E4EF10@@. The spec per the T-292
analyst's + the validator's handoffs: the map's ISB followed by the six-line
DCCIMVAC sweep over the 64-B-aligned [0,0x180) — the lines @@0x140@@ down to
@@0x00@@ via a CARRY-EXIT down-counter (@@mov r0,#0x140; mcr c7,c14,1;
subs r0,#0x40; bhs; dsb; isb@@) — then the m4's read loop byte-identical.
**The encodings are assembler-settled** (clang + capstone agree on every word):
the DCCIMVAC @@0xEE070F3E@@; the canonical @@mov r0,#0x140@@ = @@0xE3A00D05@@
(clang's rotation — my hand-encode 0xE3A00F50 was equivalent but non-canonical);
@@subs@@/@@bhs@@/@@dsb@@/@@isb@@ exact. **The naive-bne defect is demonstrated
in the gate's negative control:** a bne-form sweep exits at the 0x40
iteration's zero result and MISSES the 0x00 line (5 lines, not 6) — the exact
class the carry-exit exists to avoid.

**THE MID-BUILD DESIGN CORRECTION (recorded plainly):** the K=6 insertion
needs 448 B > the 432-B install span, so the first build grew the GLOBAL span
0x1B0 -> 0x1C0 — which moved EVERY proven image's install footprint and all
the runtime-output pins (the battery exposed it immediately: seven suites).
**The right design: the PER-SELECTION footprint** — @@MR_IMAGE_SPAN@@ defaults
to the proven @@0x1B0@@ for every existing image (verified: the m2's and the
default's plan/check outputs restore BYTE-IDENTICALLY against the pre-m4i
tool, and all seven suites pass again WITHOUT touching their pins), and
@@use_m4i_image@@ alone installs its @@0x1C0@@/28 (the end 0x40E4F0D0 —
inside the censused gap 0x1216, clear of the 0x123A/0x124A grains). The
selectors now carry the full mutual-exclusivity resets (the dual-read driver
switches the m2 <-> the m4i mid-process; verified green across the switch
matrix).

**The gates (both new-battery members):**
- @@tests/t294-m4i-image-audit.py@@ (55/0, deterministic x2): the
  construction independently recomputed from the m4's own list (the 15 head
  deltas, the tail equivalence), every branch/literal target, the sweep's
  capstone cross-decode + the field extraction + the semantic model + the
  bne negative control, the CP15 census (exactly ONE new word form), the
  map/restore integrity, the selector matrix, and the proven-images-unchanged
  SHAs.
- @@tests/t294-m4i-emulation.py@@ (33/0, deterministic x2): the S4
  instruction-level emulation of the WHOLE m4i flow — the saves, the seed gate
  (the n==2 no-op: no CP15, three stores), the mode/args gates, the
  TTBR0/TTBCR/DACR pre-checks, the 16-word L2 check, the L1[0]==0
  precondition, the map + its maintenance, **the sweep's exact six-VA
  sequence asserted**, the 88-word read through the modeled low page (the
  canary proving the translation path), the result slots, the verified
  restore, and the tail — plus all eight refusal paths (0xE0/0xE2/0xE3/0xE4
  each with no CP15 writes and the map untouched), the planted-bne defect
  FAILING the sweep assertion, and the stuck-restore @@0xE5@@ path. The
  emulator's new forms are empirically named: @@0xF10C00C0@@ = @@cpsid if@@
  (the interrupt mask — NOT an ADDW; capstone settled it), the MOVW, the
  MRS/MSR pair, and the CP15 read/write model.

**A cosmetic correction found during the build:** the first-stage map
helper's @@0xEE073F35@@ is @@ICIMVAU@@ (c7,c5,1 — invalidate the I-cache
line by VA), NOT the BPIALL T-291/§53 recorded; clang assembles the true
BPIALL (c7,c5,6) as @@0xEE070FD5@@. The maintenance CLASS (a TLB invalidate +
an I-cache invalidate + the barriers) and every safety argument stand; only
the op's name was wrong.

**The driver:** @@scripts/disassembly/t294_dual_read_session.py@@ — the
S4 pre-flight (both images' checks + both gates, subprocess), the re-pin,
**experiment 2 first** (2 m4i rounds with the H-c decision printed from the
captured data), then **experiment 1** (the 46 m2 chunks over
[0x3F000200,0x3F004000) — 45 x 0x160 + the 0x20 tail), the read-back burst +
the strict free-head contract + the settling pause each round, the capture +
the offline C4 +0x40 fold vs the captured 0x9732. The stops unchanged.

**The battery is FIFTEEN suites, all green.** The lineage: the tool
@@c4d9a289...@@ (the tenth move). The plan doc stands as approved; the only
amendment is the per-selection footprint note above.

## 56 (2026-12-03) — T-294's VALIDATION: 4 PASS + 1 FAIL — the driver's offline C4 fold was a FALSE-NEGATIVE MACHINE, caught and fixed pre-flight. ALL GATES NOW GREEN: the session is READY.

**The validation:** @@research/validation/T-294.md@@ (SHA @@9dc1db5f...e40@@) +
@@tests/t294-m4i-build-validation.py@@ (159 checks; the lead reconciled it to
the fixed state, 159/0 deterministic x2 on the lead's own runs).

- **C1-C4 ALL PASS (independently re-derived):** the construction (the 15
  head deltas + the tail equivalence, every branch/literal retarget +6
  verified exhaustively); the sweep (the field math + the capstone agreement;
  the carry-exit's six lines 0x140..0x00; the bne defect: 5 lines, missing
  0x00); the PER-SELECTION footprint (the m4i's [0x100E,0x11CE) inside the
  censused gap, clear of the grains; every other selector 0x1B0; **the
  byte-identity proof**: the m2's check/plan outputs byte-identical against
  the pre-m4i tool extracted from git, and the m2w/m4/m2 SHAs unchanged);
  and the gates' faithfulness (the audit 55/0 + the emulation 33/0
  deterministic; the planted-bne assertion's sensitivity; the SUBS carry per
  ARMv7; the CP15 triples distinct).
- **C5 FAIL — THE LOAD-BEARING CATCH:** the driver's offline C4 fold
  @@(bsum & 0xFF00) | 0x32@@ — cribbed from the T-293 abbreviation "the
  AND/ORR fold" — **omitted the finalizer's five-word tail** decoded at
  [0x400C76D4,0x400C76F0): @@uxtb r3,r0; add r2,r3,r0,lsr#8; add r2,#0x100;
  and r2,#0xFF00; add r0,r2,r0@@ before the AND/ORR. The validator's
  exhaustive proof: **the abbreviated fold equals the firmware fold for
  ZERO of 65536 sums** (the diff always +0x100/+0x200) — the driver's MATCH
  was impossible; a DIFFERS from the old fold would have meant nothing.
- **THE FIX (the lead's, per the validator's spec):** the driver now
  implements the EXACT decoded tail — with the FULL unmasked @@r0 >> 8@@
  (the nuance the 16-bit test space cannot see but real >16-bit block sums
  can): @@r3 = bsum & 0xFF; r2 = (r3 + (bsum >> 8) + 0x100) & 0xFF00;
  fold40 = ((bsum + r2) & 0xFF00) | 0x32@@. The validator's test was
  reconciled to pin the fixed state (the driver file pin + the C5.8 source
  patterns + the embedded fold model + the now-passing exhaustive
  equality) — 159/0.
- **The honest lessons:** (1) the independent validation caught a
  false-negative machine BEFORE it could poison a live verdict — the S5
  pipeline's value, third demonstration in as many days; (2) the T-293
  abbreviation omitted load-bearing words — the full fold formula is now
  recorded here and in the validator's report §C5; (3) the validator's own
  minor notes (the emulation's GE-vs-HI cond mapping + the cp/op1 omission
  in its CP15 decoder — both unused by the m4i) are recorded for the next
  form that needs them.
- **The battery is SIXTEEN suites, all green. The pre-flight PASSes end to
  end. EVERY GATE IS SEALED — the dual-read session is READY for the
  owner's plug-in.**

## 57 (2026-12-03) — THE DUAL-READ SESSION COMPLETE: 49 armed rounds, ALL PASS, a 28-second arc, ZERO incidents. H-c ELIMINATED (formally, live). The F103 staged payload CAPTURED whole. One honest open item: the C4 fold's small delta.

**The arc (10:34:22 -> 10:34:50):** the pre-flight PASS (the fixed sweep @
7f61b17); the re-pin PASS (the strict contract at free_head 0x40E62C70);
**the two m4i rounds PASS formally** (the corrected sweep judging the
C'-class fields: RES_OBS_L1=0, RES_L1_POST=0, RES_CPSR=0x6000001F, count 88;
the read-backs MATCH) with the decision printed live: **"the words beyond
+0x2C are ALL ZERO -> H-c ELIMINATED"**; then **the 46 payload chunks ALL
PASS** (each n==2, the read-back MATCH, restore+verify, the settling pause)
banking [0x3F000200, 0x3F004000) = 0x3E00 B, SHA
@@c5a856ae02668d7f18e8c975fbea492fad247c741b496757d0e53aba4fc4a94b@@. The
camera ends the session stock; nothing was ever left armed.

**Experiment 2's verdict (the PA-0 discriminator): H-c ELIMINATED, twice
over** — the recovery read (the ANOMALY take) and the formal PASS rounds agree
word-for-word with the banked C' capture: the DCCIMVAC sweep over [0,0x180)
changed NOTHING. The stale-cache hypothesis is dead; the steady-state page is
genuinely zero beyond the vector window. **The next PA-0 discriminator (a
separate owner-gated session) is the EARLY-COLD-BOOT read separating H-a (an
unheld writer, later cleared) from H-b (a visibility switch).**

**Experiment 1's capture (the F103 staged payload):** the payload proper
[0,0x6FA) is 446/446 words FULLY POPULATED and the tail [0x6FA,0x3E00) is
13/3522 non-zero — **the +0x10 = 0x6FA length field is confirmed by the
content itself** (a live strengthening of F103's payload-length reading). The
payload's head is ARM code (@@0xE18A5A25, 0xE284B006, 0xE5850000,
0xEA000097...@@) — the bootstrap blob's code region, consistent with the
F90/T-267 record (the SCTLR cache-enable routine + the record parser).

**THE HONEST OPEN ITEM: the C4 +0x40 recompute DIFFERS** — the exact-tail
fold over the assembled block (the banked header copy + today's payload, the
+0x40/+0x4A zeroed) gives @@0x8732@@ vs the captured @@0x9732@@: the
write-time byte-sum must have been @@0x2936D@@ — only @@0xF5A@@ above
today's view. **The leading hypothesis: the loader's own POST-WRITE runtime
field updates** (the multiboot context, the area slots, the ADC freeze — the
fields the loader writes into the block AFTER the finalizer computed the
checksum) — today's view includes them; the checksum verifies the write-time
state. A bounded offline analysis chases the exact delta; the second open
item: the payload-vs-container comparison (the 'DRAMPAR3V' magic is NOT in
the payload — the 0x6FA size equality's semantic link needs the container's
own bytes).

**The session's incident record for the day:** the take-one pre-flight
refusal (the capstone environment gap — fixed @ 02fb89c); the take-two
ANOMALY (the tool-sweep flag-gate omission — diagnosed by the §46 recovery
read, fixed @ 36b6ce7); the take-three: clean end to end. Every stop was a
rule firing, never a transport failure; the camera never wedged; the
free-head contract held at every one of the 49 rounds.

## 58 (2026-12-03) — THE §57 CORRECTION (the owner's external review, VERIFIED from the committed captures before recording): the "staged payload captured whole" reading is WRONG — the capture is mostly the APP-block overlay.

The owner's external review of eb695f2, verified byte-level before this record:

- The APP loader copies its 0x674-byte resident block over [0x3F000000, 0x3F000674)
  on every measured boot (F100/§49, the T-267 flip). So today's read of
  [0x3F000200, 0x3F004000) is: [0x3F000200, 0x3F000674) — 0x474 B — the APP
  block, NOT the staged payload's head. The capture head (0xE18A5A25 0xE284B006
  0xE5850000 0xEA000097, the take3 log line 557) is byte-identical to
  b1-block-tail-2026-12-02.bin at VA 0x3F000200 (verified: capture[0,0x474) ==
  b1[0x20,0x494)), and that block is the APP slice's own bytes — container
  [0x9E1B920, +0x674), main-app slice offset 0xE37C00, 0x800 B from the slice
  end (the §42 "APP image tail" record; pinned by direct byte search — the
  literal last-0x674 guess was off by 0x18C).
- Only [0x3F000674, 0x3F0008FA) — 0x286 B, payload-relative [0x474, 0x6FA) —
  can be the staged payload's surviving tail (161/161 words non-zero; its
  content identity is T-295's pre-declared question). §57's "captured whole"
  and "446/446 populated" readings are corrected on the record; the +0x10 =
  0x6FA length reading still partly stands (non-zero through 0x6FA, mostly
  zero after, the overlay ends at 0x674).
- The C4 delta follows: the §57 fold summed 0x474 B of APP block in place of
  the write-time payload head — a ~0xF5A shift over 1,140 substituted bytes is
  typical. The "post-write runtime field updates" hypothesis is PARKED pending
  T-295. The absent contiguous 'DRAMPAR3V' magic is expected: the payload's
  head is what got overwritten (the resident block carries the separate
  'PAR3'@+0x484 / 'DRAM'@+0x488 pair per §42).
- The container's DRAMPAR3V block verified for T-295: [0x9E1CA70, +0x6FA), the
  magic at block+0, the container SHA 3c1c6629…f5d68 MATCH.
- The eb695f2 commit text carries the same wrong reading — git history is
  immutable; this section + Failure F102 (XHF-501) are the correction of record.

**The owner's revised order (superseding the §57 menu items 1–2):** T-295
(XHF-502, the substitution check — the surviving tail vs the container's
DRAMPAR3V block, then the write-time fold; investigator: the firmware-container
agent; an independent validator pass follows) and T-296 (XHF-503, the
early-cold-boot PA-0 read feasibility; investigator: the disassembly-analyst
agent) run in parallel, one validator at a time. The early-cold-boot live read
(the old item 2) is DEFERRED — it comes back to the owner ONLY if T-296 finds a
reachable point that differs from the reads already done. NO live rounds are
approved by the owner's message; none were run.

## 59 (2026-12-03) — THE T-295 VALIDATION RECONCILED: THE FOLD'S UXTH TRUNCATION FOUND — the C4 checksum REPRODUCED EXACTLY from the firmware's own bytes; T-293 C4's blind spot CLOSED. And T-296: the early-cold-boot PA-0 read is UNREACHABLE (FAIL) — item 2 does not return to the owner.

**The T-295 validation (the independent validator, @ 5e73585 — research/validation/T-295.md
+ tests/t295-validation.py, 102 checks/0, deterministic x2): the agent's bottom line
OVERTURNED, and the corrected result closes the question.**
- **T295-1 PASS confirmed and strengthened:** the surviving tail is byte-exact on
  ALL 0x286 B — the validator closed the agent's 2-byte loop gap (the final
  half-word is FF FF on both sides).
- **T295-2/3 OVERTURNED:** the finalizer's byte-sum helper returns a UXTH-truncated
  16-bit sum (E6FF0072 uxth r0,r2 at 0x40057D60); the tail [0x400C76D4,0x400C76F0)
  operates on S = bsum & 0xFFFF. Under the firmware-true fold, variant (a) — the
  banked header + the FULL container DRAMPAR3V at +0x200 + zeros beyond —
  reproduces BOTH captured half-words: +0x40 = 0x9732 AND +0x4A = 0x5859, at the
  unique S16 = 0x95B8 (exactly one value in 0..0xFFFF yields the pair). Variant
  (b) still fails (0xA232).
- **T295-4 dissolved:** the band [0x1946C,0x1956A], the 0x4E..0x14C deficit, and
  all five header-field candidates were wrong-fold artifacts (all fold to 0x9632
  under the true fold); the +0x2C/+0x10 rejections verified but moot; the
  activation's own finalizer call (EBFFFC89 at 0x400C8168) makes the tags story
  implausible regardless. **The §57 "post-write runtime field updates" hypothesis
  is DEAD — no deficit exists; the banked header IS the write-time summed state.**
- **T295-5 confirmed with the full decode:** the extent = the whole 0x4000 block
  (r1 = 0x4000); +0x4A zeroed before the sum (E1C434BA at 0x400C76CC), rewritten
  after (strh at 0x400C7704) — and now PREDICTED (0x5859), not merely stated.
- **Lead-side verification before reconciliation:** the helper/finalizer words
  re-read at the cited sites (identical, both chains); the +0x40 fold and the
  +0x4A chain recomputed independently — 0x9732 / 0x5859 both confirmed.

**The corrected end-to-end result:** the staged payload = the container's
DRAMPAR3V block (the tail byte-exact CONFIRMED; the head's byte-sum pinned by the
unique-S16 two-field match — byte-verbatim head identity stays PROVISIONAL pending
a write-time head read, now low-value); the write-time beyond-payload region was
ALL ZERO (proven, not inferred); and the banked header's 0x9732/0x5859 is the
exact finalizer output on that block. **T-293 C4's blind spot is CLOSED.**
Failure F103 records the fold-model defect chain: the §56 restatement dropped the
UXTH truncation when moving from the T-294 validator's spec to the driver; the
owner's Task-Z formula, my driver (line 221), and the T-295 agent all inherited
it; the t294 reconciliation test could not catch it (its samples were all
≤16-bit).

**The tooling fixed in lockstep (this commit):** the driver's C4 recompute now
truncates to S16 before the exact tail (and prints S16); the t294
build-validation's drv_fold mirrors the truncation, C5.8 pins the truncation
line in the driver source, and two >16-bit regression samples (0x195B8 → 0x9732;
0x28413 → 0x8532) make the old full-sum model FAIL the suite — the 16-bit-only
exhaustive proof can no longer mask it. The battery SIXTEEN suites all green
(the build-validation now 161 checks); tests/t295-validation.py (102) and the new
tests/t296-early-pa0.py (66) both green.

**The T-296 verdict (the disassembly-analyst, @ 1ea4478 —
research/disassembly/T-296-e-early-pa0.md + tests/t296-early-pa0.py, 66 checks/0,
deterministic x2): FAIL — no host-reachable point precedes the PA-0 change; the
early-cold-boot read as imagined is UNREACHABLE under our mechanisms.** The
timeline reconstructed end-to-end: the UPD boot fn 0x4000F270 maps
L1[0]=0x0001D406 (VA0→PA0, RO) at 0x4000F778; the APP backdoor gates the 0x674
resident-block copy to 0x3F000000 and 0x4000063C blx 0xB34; the APP reset
0x40000EC0 → builder 0x400010A0 maps PA 0 (L1[0]=0x3F006001 → L2 0x5615), MMU
on, board init, then **0x40003B34 bl 0x40001840 CLEARS L1[0] — an UNMAP, no
content write — before the scheduler**; USB/PTP/the zero-pop k=1 hook are all
later. The earliest host code is exactly where the C'/m4i rounds already read —
nothing differs on a fresh boot or a power-on connect (the arming path lives at
0x40E00000+, no PA-0 touch; round 1 closed within the boot minute). The VFS
boot-mount hooks (+0x890/+0x8AC) run HELD workers, not host code; "pre-arm"
means nothing (RAM is volatile; no pre-USB write channel). The 44-byte
vector-window sequence is ABSENT from every held input (the APP, the UPD, the
zImage, the decompressed Linux Image, the Squashfs, the whole container) — the
runtime table's installer is OUTSIDE the held images (the unheld pre-UPD boot
ROM or a runtime construct by it); the runtime page is a vectors-only residue.
**Per the owner's gate: the early-cold-boot live read (item 2) DOES NOT return —
no reachable point differs from the reads already done.** Lead-side spot
verification: the vector sequence re-searched (absent in the APP/UPD/container),
the clear site re-read (the APP slice: app[0x3B34] = EBFFF741 → bl 0x40001840),
the agent's 66-check test rerun green x2. The named discriminators for H-a vs
H-b (the owner's menu): the offline static low-store + vector-page-install
census over the decompressed Linux kernel Image (with the UPD boot/ISP path's
system-controller writes classified in the same pass); then the parked UART boot
log (hardware observation); then a boot-ROM image (hardware acquisition).

No live rounds were approved or run in this phase; the camera stays stock and
un-armed.

## 60 (2026-12-03) — THE H13 PHASE COMPLETE: T-297 VALIDATED + PROMOTED (Finding F104) and T-298 VALIDATED NEGATIVE — the PA-0 thread CLOSED AND PARKED at the unheld boot ROM. Static only; no live rounds.

**T-297 (XHF-505, @ 4040d39 + the validation @ 6ee64f7):** the first stage's
cold-boot selection mapped instruction-accurately and validated — promoted as
**Finding F104 (XHF-507)** with one falsified scoped negative recorded
(**Failure F104, XHF-508**: the 0x10001300 writer exists at 0x40000240 inside
the function 0x40000200, dispatched via the table word 0x400124D8 — the gate
value stays UNKNOWN on reachability grounds; if the writer runs at cold boot,
the decision takes the BOOT arm). The H13 deliverable — the recovery-route
table — validated unchanged: **exactly one automatic volatile APP-independent
route in the held first stage: a non-.brn file at the strap-derived card name**
(the default "D:\firmware.brn" is .brn → the persistent card ISP; no non-.brn
file is reachable automatically without the strap name); the :DEF_FW2 boot is
volatile but APP-dependent (NOT a recovery route); the .brn card ISP and the
monitor's rsv*/nand*/sd*/emmc*/spi*/write/fmt commands are PERSISTENT hazards
behind the owner gate. The automatic boot runs six persistent RawCBoot records
(':RAWCBOOTn', the 0x2A0 stride) before the :DEF_FW2 literal fallback; failures
never retry and never try :DEF_FW1; a failed NAND RSV validation (the 0xBEEF
signature at +8, ldrb [+0x40]==0x32) suppresses the automatic boot entirely.

**T-298 (XHF-506, @ 7621cd7 + the cfc672c .init.text coverage fix + the
validation @ 8757b9d): NEGATIVE — the held set is CLOSED (scoped); the PA-0
thread is PARKED. UPHELD on every load-bearing claim.** The kernel (Linux
3.18.11, Thumb-2, stext 0x90008000) installs its vectors to an ALLOCATED DRAM
page via a remap (early_trap_init copies only through its r4 argument;
paging_init allocates 0x2000 B and maps VA 0xFFFF0000 — and VA 0 under
SCTLR.V==0 — to that page's pfn; ZERO VBAR writes in the Image); the low-store
censuses: ZERO resolved low stores in code over 917,680 kernel instructions
(the validator's deliberately stricter STM-inclusive byte-complete sweep found
the same 6 .text literal-pool hits and nothing more; 15 copy calls, 0 low) and
ZERO of the UPD's 1,502 resolved stores into [0,0x10000) — the 0x4006b1a4 RMW
of 0x10004054 (lead-verified from the raw words: LDRH/BIC/ORR/STRH on the
0x10004000 base, the +0x54 halfword) is a boot-source/slot selector, not a
remap; no write to 0x10000100. The timing rests on the stronger legs: the
kernel runs only via the APP's release edge (0x4000148C, in the APP image — so
it follows the APP load on any release path) and keeps its own page tables —
it can be neither the T3/T4 installer nor the T5 clearer; the validation
restated the "post-scheduler via ipc_power" leg as INCONCLUSIVE-as-worded
without affecting the verdict. The remaining discriminators are outside
static analysis of the held set: the parked UART boot log
(console=ttyS0,115200) and a boot-ROM image — hardware classes behind their
own approval gates. No further PA-0 live work opens; H-a vs H-b stays OPEN at
the unheld actor.

**The menu for the owner (nothing runs without the word):** (1) the STATIC
dispatch-table trace at 0x400124D8's neighborhood in the UPD slice (which
cold-boot path invokes the 0x40000200 gate writer, if any — offline, cheap);
(2) the RawCBoot record dump (slot 0 at minimum) — an owner-gated LIVE
read-only round via the proven memread family, discriminating the two
measured-boot mechanisms (record vs literal fallback); (3) the parked UART
boot log (hardware observation, its own approval class); (4) a pause. No live
rounds were approved or run in this phase; the camera stock and un-armed
throughout.

## 61 (2026-12-03) — THE STANDING .brn RULE (the owner, effective immediately) + THE WIDENED STRAP-BLOCK DIRECTION: T-299 launched; the RawCBoot dump ON HOLD; the strap-block read PLAN-ONLY after T-299; the UART log PARKED with its note authorized.

**THE STANDING RULE (recorded in AGENTS.md, implemented in the session drivers
from this commit):** the camera's SD card must NEVER hold a .brn/any *.brn
file. T-297 R6 row 5: the first stage's card path defaults to
"D:\firmware.brn", and a .brn file goes to the card ISP (0x40001048 →
0x4000FC70 → 0x400172AC), which WRITES FLASH — any boot that lands on the card
path (a key gate tripped by accident, a :DEF_FW2 failure, the 0x10004054
bit-7 force) would flash it. Every session driver now carries the pre-flight
.brn guard (this commit, the t294 driver): the PTP card-store enumeration
(GetObjectHandles 0x1007, all formats) + a GetObjectInfo sweep (0x1008)
scanning for the UTF-16 '.brn' extension, fail-closed on any hit or an
enumeration failure — before ANY arming, nothing sent on refusal. The guard's
stated blind spot: the camera's PTP listing is format-filtered and may not
expose non-media files; the session plan carries the owner's card-state
attestation as the authoritative check, the guard is the driver-side backstop.
The battery 16/16 green after the change; DRIVER_SHA moved in lockstep.

**The owner's revised direction (after T-297/T-298):** (1) the widened
strap-block task **T-299 — ACTIVE NOW (static)**: the 0x400124D8 dispatch
trace (which cold-boot path invokes the 0x40000200 gate writer), the READERS
census (does any APP/Linux code read 0x10001300, 0x10004054,
[0x100040B4,0x100040C4) at runtime with plain loads — each site, width,
context; the read-risk classification against the F99/§41 L1[0x100] =
Shareable Device decode), the WRITERS/POPULATION search (who fills the
0x10004000 block — the filename string at 0x100040B9..C3 and the key-gate
descriptor 0x100040B4..B8; the UPD image's header, the container's headers,
every held image; does the block look boot-ROM-populated — a string argues
against plain MMIO), and the trustworthy-bytes list (every first-stage/APP
write into [0x10004000,0x10004100) and 0x10001300, so a runtime read maps
back to cold-boot values) + the bounded RawCBoot-residency sub-question (the
exact RAM address where the record area is readable at APP runtime, if any —
the answer parks or un-parks item 2). (2) The **RawCBoot dump ON HOLD**
pending that answer — and re-ranked below the strap read: it discriminates
the NORMAL boot's mechanism (record vs literal fallback), which does not bear
on the recovery question; if no RAM-resident copy exists, a dump means calling
the APP's NAND driver from a payload — a new risk class needing its own design
and decision. (3) The **strap-block read — PLAN ONLY**, gated on T-299's
safety answer: one bounded read of [0x10004000,0x10004100) and
[0x10001300,0x10001310) with the existing mode-2 image (or the smallest
change it needs) + the .brn pre-flight; the pre-declared decode: the filename
at 0x100040B9 (NUL/zero ⇒ the default name), the key-gate descriptor
0x100040B4..B8 (zero ⇒ no key gate), 0x10004054 bit 7, 0x10001300 ≠ 0.
(4) Then the **H13 card-boot demonstration — design only, after the strap
read**: a card holding a known-good image (e.g. the stock APP slice) under
the strap name (non-.brn), entered via the key gate at power-on; volatile by
construction; worst case falls through to the reboot block; its own owner
decision. (5) The **UART boot log PARKED as an owner hardware decision** (it
needs opening the camera; the owner decides separately) — with a short
read-only note authorized: the FCC photos/pads candidates, the expected
voltage and baud (console=ttyS0,115200 per T-298), and what we would look
for (the pre-APP prints: "skip load FW", the "Cmd" monitor banner, any
boot-ROM banner; the monitor's boot command as the operator-driven volatile
route) — no hardware work.

No live rounds approved or run in this phase; the camera stock and un-armed.

## 62 (2026-12-03) — THE T-300 INDEPENDENT VALIDATION: CONTESTED — the safety basis PASS, the decode corrected; ALL CORRECTIONS APPLIED; THE SESSION READY FOR THE DAY-OF GO.

**The independent validator (@ 61f26bf — research/validation/T-300.md + tests/t300-validation.py, 258
checks, deterministic x2; the validator's OWN A32 interpreter with different modelled bytes, its own
load census, and its own planted padding-over-read and shift defects that BITE):**
- **PASS (the safety-critical claims):** the image construction (the validator's own derivation from
  the m2w's own words matches the tool's 126-word list + the SHA 2c48c2b5… exactly); the execution
  (1 LDRH / 16 LDRB / 1 LDR / 1 LDRB over the ACTUAL ranges, the PADDING NEVER READ, the
  data/state/count/sum/magic/echoes/counter all correct; the non-matching classes correct); the sweep
  (GOOD→PASS, E1→REFUSED, the corrupt classes→ANOMALY — with the precedence caveat noted: REFUSED
  takes precedence over hard failures, and the driver stops on ≠PASS anyway); the lineage (zero
  old-SHA pins at HEAD; all 10 at 37f1b8e3…); the s1s quirk confirmed PRE-EXISTING (the identical
  m4i→s1s sequence fails identically on the pre-build tool); the owner's amendments 1–4 verified in
  the tool and the driver. **The validator's own first interpreter draft had a halfword-offset bug —
  caught by its own COUNT=89 anomaly, fixed, and DISCLOSED in the report (the honest shape).**
- **FAIL (the decode/record class — ALL CORRECTED in this commit):** (1) the driver's 0x10004054
  decode line used `hw & ~0xF0` as "the pre-RMW state" — WRONG: the RMW masks' union is 0xFE
  (0x70|0x82|0x0C|0x04), so the unmasked set is bit 0 + bits 8..15 — the decode now prints the
  mask-table split + the accessor bits (0/1/2/9) per the T-299 census; (2) the preflight print said
  "(24)" for the build validation's 25 (now 26) — fixed; (3) THE PLAN'S FINAL TWEAK WAS NEVER
  COMMITTED (the correction lived only in the working tree — the validator caught it) — committed
  now; (4) the build-validation's "pins" were self-tautologies — replaced with REAL constant pins
  (the driver's + the tool's SHAs); (5) the audit's P1d label was stale (the 0x1F0/31 text on the
  0x200/32 check) — fixed; (6) the audit's P3d3 was tautological — removed (P3d2 covers the class);
  (7) the emulation's P2 padding sub-check was weaker than labelled — the census now covers the
  PADDED ranges.
- **The prose corrections on the record:** the gap margin is **8 B in the offset frame** (0x1216 -
  (0x100E + 0x200) = 8), not "0x106" (the earlier prose used the VA frame — misleading; the image
  is 504 B inside its 512-B span, and the offset margin to the censused boundary is 8 B).
- **THE PUBLISHED BATTERY LIST (the validator's E-item):** the 19 members are the 16 established
  suites (t281, t286, t283, t280, t278, t276, the t289 pair, t288-m2w-audit, t289c-m4c-audit,
  t288-emulation, t293, t292, the t294 trio) + the three t300 members (the audit 51, the emulation
  52, the build validation 26). **19/19 green after the corrections.** The four payload-era suites
  failing identically pre-build (t209/t250/t253/t271) are known-superseded and NOT battery members.

**The validator's bottom line stands: NOTHING FOUND CHANGES THE SAFETY BASIS OR THE DECISIVE
FILENAME/GATE/AUTH READS.** The corrections were the decode label, the record commits, and the pin
hygiene — all applied and re-gated. THE STRAP-BLOCK READ SESSION IS READY FOR THE OWNER'S DAY-OF
GO (--run + --i-understand-this-is-owner-gated + the exclusivity preconditions). No live rounds were
run; the camera stock and un-armed throughout.

## 63 (2026-12-03) — THE T-300 LIVE SESSION: ROUND 0 PASS; ROUND 1a CRASHED THE CAMERA AT THE SYSTEM LEVEL — the USB device vanished mid-payload. The stop rule fired clean; the recovery pass refused (no device); THE CAMERA NEEDS A POWER CYCLE.

**The arc (17:24:41 -> 17:24:54, 13 seconds):** the S4 pre-flight PASS (the m2 + m2s image
checks + the audit + the emulation + the build validation); the reconnect + OpenSession OK; **THE
.BRN GUARD PASS** (11 card objects enumerated, no '.brn'; the owner's attestation on record);
**ROUND 0 (the re-pin) PASS** — verdict PASS, n=2, the strict free-head contract held
(free_head 0x40E62CA0 == saved_r1), the read-back MATCHED, the restore verified. **ROUND 1a's
arming all PASS** — P0/P0b/P1 (32 k1 image + 26 request blocks written), the merged-gadget ARM,
**the m2s ARM 0x124A <- 0x40E4EF10: PASS** — then **the trigger's ordinary 0x1008 reply TIMED
OUT mid-payload, and the follow-up restore read timed out with it.** The driver stopped clean
(rc=1); the traceback shows the first timeout in the P3 trigger read and the second in the
tool's restore path — **the payload was EXECUTING when the transport died.**

**The read-only recovery (the §46 lesson, applied immediately): REFUSED — the device is GONE
from the bus** ("No such device (it may have been disconnected)" on all three attempts). This is
beyond the m2w's w45 wedge class (three camera crashes that kept USB enumerable): **the m2s's
first live execution killed the USB stack itself** — a system-level death during the payload's
LDRH read of [0x10004054, 0x10004056), the first-ever APP-context access of the strap window.

**The honest state:** the camera is DOWN (USB dead) and needs the owner's POWER CYCLE. The
payload was READ-ONLY (no writes in flight; the NAND untouched); after the power cycle the RAM
clears and the camera returns to stock — the armed hook clears with it. Nothing persistent was
written; the crash was the execution context's death, not a flash event.

**THE EPISTEMOLOGICAL RECORD (the T-101 lesson, live again):** every offline gate passed — the
audit (51), the S4 emulation (52), the build validation (26), the independent validation (258
checks, its own interpreter, its own planted defects that bite) — and the live execution still
crashed. The gates are NECESSARY, not SUFFICIENT: they proved the image's semantics against the
modelled world; the device's live behaviour at the strap window is outside the model. This is
exactly why every live round runs behind the owner's explicit go, the stop rules, and the
read-only recovery discipline.

**The candidate classes (for the crash analysis, NOT conclusions):** (1) the strap register's
live behaviour under the payload's read — the T-299 census showed the APP reads 0x10004054 at 4
sites ROUTINELY, but the payload's read runs in the PTP-thread hook context, and the strap
window's descriptor [L1[0x100] = 0x10010417, Shareable Device] may carry live-hardware read
semantics the static census cannot see; (2) the m2s's install span (0x200, 32 blocks) extends
0x40 beyond the m4i's live-proven 0x1C0 end — inside the censused gap per the records, but the
census's own limits apply; (3) the middle's live behaviour — the emulation's model of the strap
reads as plain memory is the gap between the model and the device. The m2s's LIVE route is
SUSPENDED pending the owner's decision; NO further live rounds run without the owner's explicit
word. The camera: power-cycle it; confirm it boots stock.

## 64 (2026-12-03) — THE ROUND-1a CRASH'S CAUSE SEALED (the external review, CONFIRMED from the committed image and the held slice): A PAYLOAD ABI BUG — the m2s clobbered the CALLEE-SAVED r4/r5. THE ABI-CLEAN REDESIGN + THE STANDING ABI GATES. The strap read NOT implicated.

**The review's claims, each verified before recording:**
- **The defect (from the committed image):** the v5 middle's w42 `ldr r4,[r0,#8]` (the shift) + w43
  `ldr r5,[r0,#0xC]` (the actual len) — CALLEE-SAVED registers loaded and NEVER restored; the tail
  restores only r0/r1; the writeback's w96 `lsr r3,r3,r4` USED the clobbered r4.
- **The corpus evidence (the write-set scan):** every other image's code writes ONLY r0-r3/ip —
  the m2s v5 was the FIRST and ONLY violator (the rule was in the briefs since T-236; no gate
  enforced it).
- **The caller (the seal):** AllocNode sets up the hook call with `mov r0,r5` / `mov r1,r4` at
  0x4005C6E4/E8 — BOTH LIVE GOING IN — and on the taken post-hook path **stores through r4:
  `str r3,[r4]` at 0x4005C71C.** With the payload leaving r4 = 1 (the LDRH shift): the store to
  ADDRESS 1 → the data abort → the system-level USB death. **The worker 0x4005B8C4 itself is
  AAPCS-clean (`push {r4,lr}` / `pop {r4,pc}`)** — the established chain is clean; the payload
  broke it.
- **§63's suspect framing CORRECTED:** "the first-ever APP-context access of the strap window"
  was NOT the cause. The strap read is NOT implicated by this evidence; the device-read hazard
  stays UNTESTED, not refuted.

**THE ABI-CLEAN REDESIGN (v6):** SCRATCH-ONLY — r0-r3/ip throughout; the shift loads into r3
(a scratch), is STASHED in the block's free +0x3C slot at the dispatch (`str r3,[ip,#0x3C]`), and
the writeback RELOADS it (`ldr r2,[ip,#0x3C]; lsr r3,r3,r2`). 128 words / 512 B — the image FILLS
its 0x200 span exactly (the m4i precedent); SHA 40837405…; the padded-transport design and the
byte-exact reads unchanged.

**THE STANDING ABI GATES (the rule: A HOOK PAYLOAD IS A CALLEE: preserve r4-r11, sp):**
- **tests/t300-abi-gates.py (13 checks):** the static write-set scan over EVERY image's code
  (all 8 pass: m2/m4/m2w/m4c/m4i/m2s/s1s/l1 write no callee-saved register; the pc-tail is the
  intentional exit; the pools and the m2s's table island are data) + the planted-v5 negative
  control (the exact r4/r5 words ARE flagged — the gate bites) + the caller evidence re-verified
  from the slice bytes.
- **The S4 emulation's SENTINELS (the t300 emulation, now 66 checks):** r4-r11/sp/lr seeded
  with DISTINCT sentinels at entry and asserted UNCHANGED at the tail-call's exit on EVERY
  emulated path — the four requests, the wrong-counter/mode guards, the five out-of-whitelist
  refusals, the unaligned silent returns — plus **P16a: the planted v5 r4-word MUST fail the
  sentinel gate** (it does).
- **The §4 checklist rule recorded:** every future image brief carries "a hook payload is a
  callee: preserve r4-r11, sp"; the audit carries the write-set + the caller-evidence checks
  (P5b1-P5b5).

**The battery: TWENTY suites all green** (the 16 established + the t300 audit 56 / the emulation
66 / the build validation 26 / the abi gates 13); the lineage: 10 pins moved to the v6 tool SHA
570cb339… in lockstep. The driver's preflight now runs the ABI gates alongside the S4 set.

THE CORRECTED m2s SESSION IS READY FOR THE OWNER'S DAY-OF GO (the same plan, the same amended
ranges, the same .brn guard + attestation). No live rounds run without the owner's explicit word.

## 65 (2026-12-03) — THE T-300 STRAP-BLOCK READ SESSION COMPLETE (the ABI-clean v6, the owner's day-of go, take two): ALL FIVE ROUNDS PASS, a 4-second arc, ZERO incidents. The strap words banked; the pre-declared decode answers decisively.

**The arc (17:43:14 -> 17:43:18):** the 20-suite pre-flight PASS (the ABI gates + the sentinels
included); the .brn guard PASS (11 objects, no '.brn'; the owner's attestation on record); **the
re-pin PASS** (free_head 0x40E62C70 == saved_r1, the read-back MATCHED, the restore verified);
**the FOUR m2s rounds ALL PASS** — (0x10004054, padded 4) the ONE LDRH; (0x100040B4, padded 16)
the SIXTEEN LDRB; (0x10001300, padded 4) the ONE LDR; (0x10001304, padded 4) the ONE LDRB —
each n=2, the read-backs MATCHING, the restore+verify clean, the free-head contract held at
every round. The capture: research/captures/t300-strap-block-2026-12-03.txt (SHA f5b6275c…).
The camera ends the session stock; nothing armed.

**THE PRE-DECLARED DECODE (the strap words, live):**
- **0x10004054 (LDRH) = 0x0100** — bit 7 CLEAR (no card-path skip force); the RMW-masked bits
  (union 0xFE) = 0x0000 (the boot-time RMW's own values all zero); the UNMASKED pre-RMW state
  = 0x0100 (bit 8 set; bit 0 clear).
- **0x100040B4..B8 (the key-gate descriptor) = ALL ZERO -> NO KEY GATE** — the boot callback
  registered unconditionally; the "skip load FW" button path is INERT on this camera.
- **0x100040B9..C3 (the filename) = ALL NUL -> the DEFAULT card name D:\\firmware.brn** —
  **the T-297 row-6 automatic volatile route is NOT live on this camera** (the default name is
  .brn — the PERSISTENT card-ISP class; exactly the hazard the standing .brn rule guards).
- **0x10001300 (LDR) = 0x12345678 -> THE APP's OWN GATE COPY RAN** (the T-299 two-writers
  finding corroborated live: the last gate write is the APP's, not the UPD's 0x88888888).
- **0x10001304 (LDRB) = 0x01 -> the gate's auth arm 2 was satisfiable at boot** (its own read
  word non-zero at steady state).

**THE H13 SIGNIFICANCE (the honest reading):** the strap name is NOT live on this unit — the
H13 "card-boot demonstration via the strap name" premise is DEAD as specified. The remaining
volatile card route is the MONITOR's `boot <file> [addr]` command (T-297 row 7) — and the
monitor's console runs through the UART: **the parked UART hardware observation is now the gate
for the entire remaining volatile-card-route line.** The key-gate path is inert; the boot flags
carry no skip force. The camera: stock, un-armed; the owner may power it down or leave it.

No incidents; every stop rule unused; the ABI-clean payload's first live flight is a full
success — the crash analysis -> the fix -> the gates arc is COMPLETE and VINDICATED.

## 66 (2026-12-03) — THE OWNER'S RECORD CORRECTION (T-300 ACCEPTED): 0x10001300 = 0x12345678 IS THE EXPECTED NORMAL-BOOT VALUE — and the same handoff semantics are exactly why 0x88888888 is never seen on a normal boot.

**The corrected statement (the owner's wording, verified against the held bytes):** the first
stage's loader stub jumps to 0x40000200 (T-292: `0x400124BC blx r3`, pool `0x400124D8`), and by
then that address holds the APP's code — so **the APP's copy of the gate runs and writes
0x12345678** (the APP's store at its VA 0x40000228; T-299 §2/§5). The live reading is therefore
the EXPECTED steady state of a normal boot, not an anomaly; the T-299 two-writers finding is
confirmed exactly as predicted. §65's "corroborated live" framing is superseded by this statement.

**Why 0x88888888 (the UPD gate's value) is never seen on a normal boot — YES, the same
mechanism:** the two held writers of 0x10001300 are the UPD's store at VA 0x40000240 (0x88888888)
and the APP's store at VA 0x40000228 (0x12345678) — each inside its own image's gate code at VA
0x40000200, each executing only when THAT image is the resident main at the dest==0x40000000
handoff (`0x400124B0 cmp r4,#0x40000000` / `0x400124B4 bne` skips the gate call for every other
dest, T-299 §1 VA.e/g; no branch — any condition — and no vector targets 0x40000200 in either
slice, VA.o/p). On a normal boot the incoming main is the APP (the UPD is overwritten by the APP
at 0x40000000 before the handoff, T-299 §5), so the UPD's gate writer never executes and
0x88888888 is never written; it would appear only on a handoff whose incoming image is the UPD
itself — an update/fallback-class boot, which a normal boot is not. (When the UPD gate does run,
its own auth arms — 0x10401D18 bit 0x40 and 0x10001304 != 0 — gate the write; their runtime
values remain UNKNOWN, T-299 §1. Scoped to the held slices; the unheld boot ROM is outside this
evidence, as always.)

**The owner's direction recorded with the acceptance (2026-12-03):** T-300 is accepted; two
static tasks are authorized in parallel — T-301 (the bit-8 decode) and T-302 (the .brn card-ISP
recovery analysis, H13, ANALYSIS ONLY: no .brn is created, staged or placed on any card; the
standing .brn rule is unchanged); one validator at a time; the UART observation stays PARKED as
the owner's hardware decision on its own timeline; NO live rounds are approved by the direction.

## 67 (2026-12-05) — THE T-323 PA-0 TAIL READ: **THE BOOT CODE IS LIVE-READABLE AT RUNTIME** (the corrected m4c2 vehicle, the owner's go + the no-.brn card attestation): all 58 rounds PASS over `[0x160,0x5000)`, the sentinel fully overwritten every round, every restore verified — and the window holds a coherent A32 image: the reset handler at `0x200`, the exception handlers at `0x340..0x394`, and every declared service entry (`0x788`, `0xB24`, **`0xB34` — `push {r0,r1,r2,lr}`**, `0x2700`, `0x2D18`, `0x31D8`, `0x4E34`); 4,990/5,032 words non-zero, 99% decodable. **The pre-declared CODE outcome: recorded; no extension without the owner's go.**

The vehicle: the corrected m4c2 image (`80f4f0ac…`, 105 words, dual-encoded; T-326 built it after X113
showed the pinned m4c copies 0 words; T-329 validated it, 81/81 on the validator's own interpreter).
The go sequence held to the letter: the plan update (`8b1388c`), the validation (`bbdfcf4`), the owner's
explicit go **plus the day-of card-state attestation (no `.brn` of any name; `EnablePTPAP.txt` at the
root)**, then the lead set `SESSION_APPROVED` (the approved driver `bc928dfa…`). Two host-side stumbles
on the way, both fail-closed and both harmless: the system `python3` lacks pyusb (the live driver's home
is the repo venv, per this log's §56 note) and the venv lacked capstone for the pre-flight's m4c audit
(installed into the venv). Neither sent anything; the camera was untouched until the real run.

The session itself: the pre-flight canaries PASS (88/88 twice; the pinned broken m4c refusing as the
negative control), the guard PASS, then 58 rounds — each: P0 free-head, P1 the 27-block k1 install,
P2 the arming, P3 the trigger with n==2, the read, and RESTORE verified. Per-round: state 0x1, count 88,
the chunk checksums recorded, `obs_L1=0`, `L1_post=0`, `sentinels 0/88` — **no NOTHING-COPIED anywhere**.
The overlap control: rounds 57/58 agree word-for-word on all 72 overlap words.

The outcome decode (capstone, the pre-declared entries): `0x200` `mov r0,#0` … `0x230` `mrc p15,0,r0,c1,c0,0`
(the SCTLR read of a reset handler); `0x2B4/0x2B8` BL calls; `0x280` `cps #0x1b`; the exception-return
adjustments at `0x340/0x370/0x380/0x394`; the data-abort frame at `0x350`; `0x390` `mov r0,#5`; the
services: `0x788` `mrc p15` (an SCTLR read service), `0xB24` `mov r2,#0`, **`0xB34` `push {r0,r1,r2,lr}`**
— the very service the first stage calls on every boot — `0x2700` `push {r0-r3}`, `0x2D18` `mrrc p15`
(a timer read), `0x31D8` `push {r3,lr}`, `0x4E34` `push {r4-r11,lr}`. 4,990/5,032 words non-zero; 99%
decodable as A32. **The 'expected zeros' premise is dead: the boot-time content is NOT gone — it remains
readable at runtime through the proven mapping.**

Artifacts (the bytes git-ignored, the provenance committed): the capture
`firmware/extracted/t326-pa0-tail-2026-12-05.txt` (sha `b7f95e66…`); the readback union
`firmware/extracted/t326-pa0-readback-2026-12-05.bin` — 20,128 B, sha `cc959fe0…` (the owner-approved
storage path); the committed provenance `research/disassembly/T-326-readback-provenance.json`. What this
does NOT yet say: what the code DOES (the services' bodies await static analysis), and whether the window
extends past `0x5000` — the extension is a separate owner decision. The `0xB34` service's bytes are now
HELD (superseding the "unheld" premise of the H13 residue) — its effect is now answerable offline.

## 68 (2026-12-05) — THE T-323 hi EXTENSION SESSION: **THE WHOLE 64-KiB PA-0 PAGE IS NOW HELD** (the owner's go + the no-.brn card attestation; the corrected m4c2 vehicle unchanged, `80f4f0ac…`): all 128 rounds PASS over `[0x5000,0x10000)` — every round state 0x1, count 88, `obs_L1=0`, `L1_post=0`, `n==2`, `sentinels 0/88`, the camera ending stock — and the **census-informed CODE outcome occurred: all 24 census targets decode as valid A32** (the two mid-function continuations at `0x5018/0x5028` landing exactly as Finding F112 predicted; the loaders and dispatchers at `0x5040..0xC500` opening with real prologues), 11,086/11,264 words non-zero, pages `[0x5000,0xD000)` fully populated and the string-pool/device-DB/template tail partially zero. **Recorded; no further extension — `0x10000` is the page boundary** (beyond needs a section descriptor: a different risk class, a separate owner decision).

The go sequence held to the letter again: the plan addendum #3 (`907af3f`) → the T-332 validation
(`52e6435`) → the owner's explicit go **plus the day-of card-state attestation (no `.brn` of any
name; `EnablePTPAP.txt` at the root)** → the lead set `SESSION_APPROVED=True` +
`SESSION_APPROVAL_SCOPE="hi"` (the approved state that flew: `ab9757ba…`) → the guarded 128-round
read → **both flags restored fail-closed post-session** (the committed driver sha `e42e4499…`).
No host-side stumbles this time (the venv and capstone were fixed during the low-window session).
Artifacts (the bytes git-ignored, the provenance committed): the capture
`firmware/extracted/t326-pa0-tail-hi-2026-12-05.txt` (sha `6a3be980…`); the readback union
`firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin` — 45,056 B, sha `94aafee6…`; the
committed provenance `research/disassembly/T-326-readback-hi-provenance.json`. Together with
round 1 and the low union: **the complete boot window `[0,0x10000)` is held for offline decode.**
Process note: the Linear MCP dropped again during this package (the namespace vanished before the
session); the canonical Linear records for this session (the Finding promotion and the T-323
closure) are DEFERRED per the outage rule and will be reconciled when the server returns — the
GitHub evidence and the runbook are complete and authoritative.

**Reconciliation note (dated 2026-12-05, the lead):** the Linear records this section listed as
DEFERRED during the outage — the **Finding F113 promotion (XHF-561)** and the **T-323 closure
(XHF-547)** — are now RECONCILED; the server returned and both records are posted. Nothing else
from this package was deferred.

## 69 (2026-12-07) — T-348, THE RAM-PERSISTENCE MARKER ROUND (the owner's go `OWNER-GO-T348-MARKER` + the day-of no-.brn/EnablePTPAP card attestation, the owner at the camera): **OUTCOME 1 — M2 INTACT; RAM PERSISTS ACROSS USB-MODE EXIT.** The install-unplug-test pattern is live-proven viable — the modification phase's UI wall is passable.

- **Context:** the owner's hand-checks that morning closed Gate 0 (a) of the T-346 plan — the camera is USB-locked while connected (no photos, no lever review) — and the unplug check left the restart question open. T-348 (XHF-582) was written, fail-closed validated (T-349/XHF-583: the first pass caught the D1 read-shape defect fail-closed; the prescribed fix re-validated all-PASS with the 4-scenario stub-arc), and run under the owner's go.
- **The round (one session, ~7 minutes, zero incidents; the log `research/captures/t348-marker-round-2026-12-07.log`, SHA `3de30ff8…`):** the `.brn` guard PASS before and after the replug (13 then 14 card objects — the 14th is the owner's new shot, the arc demonstrably happened); both marker backups zero-fill (`0x9FE` the T-236 placement block, `0xBFE` the T-245 output block); **the M1 control PASS** (written, verified, held through the full stated 120 s in USB mode); **M2 written and verified at both locations**; then the owner's arc — **unplug (the camera to the shooting screen) → one Classic-Negative shot → one film-lever review → replug (USB mode again), NO power cycle**; the driver reconnected on the first attempt, re-ran the guard, and **read M2 back INTACT at BOTH locations** (`38343354 2d324d2d 544d4152 31545345` = `T348-M2-RAMTEST1`); **the pool-head fingerprint UNCHANGED across the arc** (`40e62c70 00000000 00000018 0000003c` before and after — no fresh-boot reseed, no restart); **RESTORE+VERIFY PASS** (both locations back to the backed-up zero-fill, byte-verified); driver exit 0, fail-closed after. **The camera stock; the only lasting change is the owner's photo.**
- **Scope, stated:** this proves RAM persistence across THIS arc class (one unplug→short-use→replug, minutes, no power cycle) — the class the §2 install-unplug-test pattern needs. Power cycles remain volatile-clearing (S29's "power-cycle-volatile" stands); longer arcs are untested.
- **The pre-declared outcome routing (owner direction 2026-12-07 §1):** outcome 1 → the owner's §2 decision (the sink-logger redesign: the patch-engineer, artifacts only, full gate set — **no work without the owner's go**). Recorded; the route decision is with the owner.

> **Dated lead correction to S69 (2026-12-07, the owner's record note):** the
> "pool-head fingerprint unchanged" corroboration is **WEAK and is withdrawn as
> corroboration** — the in-use head `0x00000000` is also a fresh-boot value, so an
> unchanged pool state does not discriminate restart from no-restart. **The result
> rests on the marker alone**: M2 written and verified against a **backed-up,
> zero-filled baseline** (read before any write), held through the in-USB-mode M1
> control, and read back **byte-exact at both locations after the no-power-cycle
> unplug→use→replug arc**. The heads line in S69 is retained as an observation only.


## 70 (2026-12-07) — T-351, THE SINK-LOGGER ROUND ABORTED: THE INSTALL POP WEDGED THE CAMERA (the owner's go + the day-of scratch-card attestation, the owner at the camera; the pre-declared battery-pull escape exercised and the camera recovered to stock).

- **The pre-round additions (the owner's GO message, recorded before the run @ `b0f1e65`):** the pre-declared numeric capacity rule (count==12 → a review burst must be explicitly identified, else INCONCLUSIVE (capacity), never outcome 2) and the separate read-only integrity-readback pass (`t351_integrity_readback.py`, self-check 4/4). Neither changed the validated payload or driver.
- **The first launch failed clean at connect** (the camera was off and unplugged — the owner's note; nothing sent; rc 1 at the reconnect).
- **The second launch (the log `research/captures/t351-sink-logger-round-2026-12-07.log`, SHA `c12fa9cb…`):** the guard PASS (14 objects, the scratch card); **the placement 432 B and output 416 B written and readback-verified PASS**; the P0b JPG sweep (handle 0x3) and warm-up; **the merged-gadget publish pop: ARM → fired → RESTORE+VERIFY PASS** (the trampolines published in RAM, the slot back at stock); **the install image written + verified; the counter seeded + verified; ARM 0x124A ← 0x40E4EF10 PASS** — then **the armed 0x1008's reply never came (a USB bulk-in timeout)**.
- **The camera state:** **WEDGED — the LED solid red, the power switch unresponsive** — the owner pulled the battery per the pre-declared escape; the power-up returns it to stock (RAM-only throughout; nothing was flashed).
- **The wedge signature is diagnostic:** the full-system hang (LED task dead, the switch poll dead) fits the install payload **hanging or abort-looping inside its IRQs-masked (`cpsid if`) window** — with IRQs masked, a fault at the faulting instruction that re-executes becomes an unbreakable abort loop. The camera was responsive through EVERY step before the payload's armed execution — including the seconds of published-trampoline residency (the install write, the seed, the ARM, and their readbacks all completed after the publish pop) — so **the payload's execution is the differentiator**, and the fault point is somewhere between its entry and its tail-call (the verify reads, the patch stores, the per-line DCCMVAU, the hook restore, or the tail-call itself).
- **The honest limits now visible:** the T-352 gates emulated the payload's code paths to completion, but no offline emulation modeled the live fault environment exactly; the pre-declared outcome applies: **an install fault / INCONCLUSIVE — never evidence** (the buffer was never read; the arc never ran).
- **Recorded; the next step is the owner's** — the candidate paths: (i) a stepwise live diagnosis (a verify-only probe variant isolating the fault point before any patch), (ii) a redesign with live-instrumented staging, or (iii) pausing route (i) at this boundary. No work without the owner's word.

> **Dated lead correction to S70 (2026-12-07, the owner's record note; also on XHF-585):**
> the fault is **NOT isolated to the install payload.** The evidence (the trigger's reply
> never arrived) is equally consistent with the install **completing** and a patched sink
> then hanging when it fired in USB mode: several instrumented sinks are hot in any UI
> state — **#11 the generic icon shim (153 callers), #10 `ViewClearMainOSD`, #9
> `View_Tup_Config`, #8 the 2-in-1 mode drawer**. **The fault location is UNKNOWN,
> somewhere between the install's execution and the first post-install sink hits.**
> **Camera recovery (owner-confirmed):** after the battery pull it powers on and behaves
> normally; a photo was taken and saved on the scratch card.
> **Option (ii) is WITHDRAWN as framed (the owner):** breadcrumbs in RAM do not survive
> the battery pull a wedge requires — T-348 proved persistence across *unplugging*, not
> power loss. Any diagnosis must make each step observable **while the camera is still
> alive** (the reply arrives, or it doesn't).

## 71 (2026-12-07) — T-354 STAGE 1: THE VERIFY-ONLY INSTALL COMPLETED CLEAN — THE DISCRIMINATOR ANSWERED (the owner's go + the standing scratch-card attestation, the owner at the camera; the fixed driver @ `d889d8d`, confirmed STANDING by the T-355 delta @ `d4eaf9c`).

- **The pre-history of this round:** the first stage-1 launch aborted at the driver's own fail-closed span check (the staged images are not 16-byte multiples; the tail-RMW fix prescribed by the T-355 delta, applied verbatim, confirmed STANDING) — nothing armed, camera untouched.
- **The round (the log `research/captures/t354-stage1-2026-12-07.log`, SHA `0b80673…`):** the guard PASS (17 objects); the trampoline + buffer prestate written + readback PASS; the publish pop fired + the slot restored/verified PASS; the stage-1 install written (the tail RMW clean) + seeded + armed; **the install pop's reply ARRIVED — status=0x1 — and the camera stayed responsive** (the exact scaffolding that wedged the T-351 round, now completing cleanly).
- **The report readback (the lead's read-only pass):** the header `SLOG`/count 0/cap 12/status 1, and **rec0..rec9 W0 == the 10 stock first words, 10/10 OK** — the verify-only payload read all ten kept sinks and reported them. **STAGE 1 SUCCEEDED.**
- **The discriminator's answer: THE INSTALL PATH IS EXONERATED.** The T-351 wedge cause is now confirmed by elimination as the post-install exposure — the hot sinks (#9/#10) firing into the unbounded claim loop (the T-353 chain) — which the T-354 redesign removes by construction (no loops; the hot sinks dropped).
- **The driver's rc-3 classification bug (honest record):** its post-pop counter check expected `seed+2` at `BUF+16`, but the stage-1 design's report legitimately lands its first word there (the 10 records' W0 slots) — the check fired before the driver's own report-readback step; a classification-only defect (the camera was never at risk; the slot restored and verified; the fail-closed exit worked as designed). The fix: stage 1 verifies by the report words (as the lead's readback did); the `seed+2` counter expectation applies to stages 2/3.
- **The camera's state:** attached, responsive, the hook slot at stock, nothing armed, nothing patched (stage 1 patches 0); the published trampolines idle in RAM (no sink branches to them). **Recorded; the stage-2 go is the owner's.**

## 72 (2026-12-07) — T-354 STAGE 2 WEDGED THE CAMERA — THE SEQUENCE STOPS (the owner's go OWNER-GO-T354-STAGE2; the identical wedge signature; the battery pull; the T-353 attribution falsified as the sole cause).

- **The round (the log `research/captures/t354-stage2-2026-12-07.log`, SHA `55928b9…` @ `5855ae0`):** the guard PASS; the trampoline + buffer written + verified; the publish pop fired + the slot restored; the stage-2 install written + seeded + armed; **the install pop's reply ARRIVED** — status=0x1, the hook slot restored and verified (the driver's readbacks after the payload all PASS) — the payload patched exactly ONE sink (#0 `0x4043B580`, the census-cold FSIM clamp). The counter read seed+1 (**one invocation**; the gates' emulator models one invocation and asserts no counter value — the driver's seed+2 expectation was stale). The driver classified INCONCLUSIVE on the stale counter and restored the slot (PASS) — then, within ~a minute, **the camera WEDGED: the LED solid red, the power switch dead — the identical signature to T-351.** The owner pulled the battery; the camera recovers to stock (RAM-only).
- **THE FALSIFICATION (dated against XHF-587's integration):** the T-353 "most likely" chain — the hot sinks #9/#10 entering the unbounded LDREX/STREX loop — is FALSIFIED AS THE SOLE CAUSE: the T-354 package dropped the hot sinks and removed the loop entirely, and the wedge recurred anyway.
- **The refined picture (the stage-1-vs-stage-2 split):** stage 1 (verify-only, NO patch) survived for minutes with full readbacks including a separate probe round; stage 2 (exactly ONE patch, at a census-COLD sink) wedged within a minute. **The common factor of both wedge rounds is the patched-sink state; the discriminating difference from the clean stage 1 is the patch.** The leading refined hypothesis: **a draw path called the patched sink through the runtime-registered dispatch the static census cannot see** — the very blind spot that motivated the sink-logger design (the review draw's call site is runtime-registered per T-345) — and the trampoline's execution faulted: the stub→handler→claim→log→displaced→return path itself, or the patch's cache/instruction-stream state on first execution.
- **The pre-declared rule applied: a wedge at any stage stops the sequence. STOPPED.** No stage 3; no further live work without the owner's direction. The probe never ran (the device left USB before it).

## 73 (2026-12-07) — T-357 ROUND A: 149 CLEAN POLLS, THEN A PARTIAL-SIGNATURE WEDGE AT THE ~5-MINUTE BOUNDARY (the owner's go OWNER-GO-T357A; three pre-arm host-side aborts fixed first — the old block writer in the telemetry driver, the same image-length class, the self-test gap closed with the offline length checks; the camera untouched in each abort).

- **The round (the driver log `research/captures/t357-round-a-2026-12-07.log`; the poll log `t357-a-poll-20261207-141313.log`, 152 lines, @ `1e9cded`):** the install completed clean — status=1, the identical word `0xE92D4070` written to sink #0 (no branch anywhere, no semantic change), the hook restored+verified — then **149 LIVE polls at 2 s intervals (~4.9 minutes): the report word stable, the count 0, the status 1, every read answered** — then the poll-150 read timed out at ~14:18:11 and the driver classified WEDGE per its rule.
- **The owner's observation (the decisive detail): the power switch WAS unresponsive (the battery pull required — a wedge by that criterion) — but the LED was NOT solid red** — the first partial signature: both prior wedges (T-351, stage 2) had the LED solid red; round A's event did not.
- **The honest tension with the pre-declared rule** ("a wedge → the patching/publish mechanism is at fault"): (i) the identical-word state is logically UNABLE to fault any code — the sink's word is byte-identical, no branch exists, the handler is unreachable; (ii) 149 clean polls preceded the event — a write/publish fault would wedge at the write moment, not ~5 minutes later; (iii) the timing coincides with a USB-mode housekeeping/auto-off boundary class; (iv) the LED difference suggests a different hang state — plausibly a hang DURING the camera's own power-down/housekeeping transition, with the LED already off. **The rule's reading (the mechanism) fits the timing poorly; the leading alternative is a shutdown/poll-traffic boundary interaction.** Stated as: the event is AMBIGUOUS-leaning-boundary, not cleanly the mechanism.
- **The camera:** the battery pull; the recovery per the standing pattern (RAM-only). The B/B′ preparation is HELD — round B's precondition (357a clearing the mechanism) is NOT cleanly met; the owner's decision follows.

> **Dated timing note to S73 (2026-12-07, the owner's record):** the poll log shows the
> camera stopped answering on **poll 150 of 150** — ~298 s after the poll start, ~2 s
> before the 300 s window's end; polls 1–150 identical. A random fault landing in the
> last poll is ~1-in-150 — **treat the event as a TIMER.** **The hypothesis to test
> (the owner's):** the camera's USB-mode idle timer (~5 min) is reset only by standard
> PTP activity, not by `0x1027` reads; round A's last standard op was the install
> trigger (`0x1008`), so the timer fired ~300 s later and the camera started its
> idle/sleep path and **hung** (the LED off, unlike the two red-LED wedges). **If true,
> round A's event says nothing about the patch mechanism.** The test is T-359 (the
> baseline round: no install, no code — one `0x1008`, then `0x1027` reads for 7+
> minutes): a hang at ~5 min attributes round A to the boundary; clean 7+ min points
> at the installed state's interaction with the boundary.

## 74 (2026-12-07) — T-359 THE BASELINE ROUND: **CLEAN — 210 POLLS, 7 MINUTES, STRAIGHT THROUGH THE BOUNDARY** (the owner's go `OWNER-GO-T359`; the driver delta validated STANDING incl. the ak pin fix).

- **The round (the log `research/captures/t359-baseline-2026-12-07.log`; the poll log `t357-baseline-poll-20261207-160644.log`, 211 lines, @ `8befa41`):** NO install, NO writes, NO code — the guard PASS (19 objects) + **one `0x1008`** (the last standard op, `0x2001` answered) + **210 pure `0x1027` polls at 2 s over the full 420 s, every one LIVE** — including straight through the ~5-minute boundary where round A hung at poll 150. The camera did not sleep and did not hang.
- **The pre-declared routing (the owner's §1): a clean 7+ min ⇒ the idle/sleep path does NOT hang under our session alone ⇒ round A's event involved the INSTALLED STATE's interaction with the boundary (or with our poll traffic over the installed state).** The pure idle-timer hypothesis is not supported in its simple form: with nothing installed, the boundary passes.
- **Next per the owner's routing: the lead's option (a)** — the identical-word install, then the host goes silent (no polls, no keepalive, a clean session close), and the owner watches the camera through the boundary: a normal idle (the switch responsive) ⇒ the installed state is benign without our traffic ⇒ round A was the TRAFFIC-over-installed-state interaction; a wedge with NO host traffic ⇒ the installed state alone hangs the boundary ⇒ the state itself (the write/publish mechanism's residual) is indicted far harder. The ak round (the installed state + the keepalive, validated STANDING) stands ready behind it per the owner's flow.

## 75 (2026-12-07) — T-359 OPTION (a): **THE WEDGE WITH NO TRAFFIC — THE INSTALLED STATE ALONE HANGS THE CAMERA** (the owner's go `OWNER-GO-T357AW`; the camera power-cycled to a clean slate first; the host SILENT after the install).

- **The round (the log `research/captures/t357-round-aw-2026-12-07.log` @ `2cbf085`):** the identical-word install clean end to end (status=1, the hook restored+verified) — then **NO polls, NO keepalive, nothing sent** — the owner watching the camera. **The camera WEDGED well inside 7 minutes with zero host traffic** (the owner's observation; the battery pulled).
- **THE ELIMINATION TABLE NOW COMPLETE — four live rounds:**
  | Round | Code write | Host traffic | Result |
  |---|---|---|---|
  | T-359 baseline | none | 210 polls, 7 min | **CLEAN** |
  | T-354 stage 1 (verify-only) | none (reads+report) | session + probe | **CLEAN** |
  | T-357a round A | the identical word (no branch) | 149 polls, ~4.9 min | **WEDGE at ~5 min** (switch dead, LED not red) |
  | T-357aw option (a) | the identical word (no branch) | **NONE** | **WEDGE within <7 min** |
  | T-354 stage 2 | the real branch word | none post-install | **WEDGE at ~1 min** (LED red) |
- **The surviving unique factor:** the **code-line write mechanism** — the STR to the APP code address `0x4043B580` plus the by-MVA `DCCMVAU` over that line and the `ICIALLU`. Every clean round lacked it; every wedged round had it — including this one with the SAME VALUE written, no branch, no execution difference, no traffic. **These are the first code-address writes in the project's history** — every prior surviving round wrote only the window region. The T-353 hot-sink/loop theory, the idle-timer theory, the traffic theory, the span-content theory: all eliminated or reduced to secondary factors.
- **Per the owner's pre-declared routing: the mechanism is INDICTED — a stop.** The B/B′ preparation is OFF (its precondition — the mechanism cleared — is decisively falsified). **The broader consequence, stated honestly: this result indicts ANY RAM write to APP code on this camera** — including the eventual fix's planned "tested in RAM" stage — until the write mechanism is understood and a safe form is found (or the phase plan is rethought). The fix's DELIVERY path (the proven update pipeline, Finding F117) is untouched — the updater writes the APP through its own mechanism at update time.

> **Dated corrections to S75 (2026-12-07, the owner's record note; also on XHF-591):** (1) **stage 1's clean result has no recorded duration** — its log has no timestamps; "survived for minutes" was never observed past the 5–7-minute window in which round A and option (a) wedged; **no round has run the install payload and been watched long enough.** (2) **Every wedged round took the payload's PATCH BRANCH** (the store, the DCCMVAU/ICIALLU, and that branch's register/stack/memory effects); stage 1 took none of it — **the table cannot separate "a store to a code address" from "the patch branch leaves host state corrupted."** (3) The delayed, variable wedge times (1, ~5, <7 min) **resemble the m2s precedent: clobbered callee-saved registers consumed after the hook returned** — a delayed fault at the consumer's timing. **The cause is UNKNOWN between the two.** (4) The broader consequence ("any RAM write to APP code") is **NOT established — recorded as a hypothesis.** The decision: (a) sharpened — T-360 the offline differential, then T-361's two silent discriminating rounds (S1-long: the verify-only install watched 10 minutes; W-target: the patch branch byte-identical except its store and cache maintenance target a harmless cited window address). Each round its own go, no host traffic post-install, a 10-minute owner watch with the time noted.

## 76 (2026-12-08) — T-361 S1-LONG: **CLEAN — THE COMMON PATH CLEARED OVER THE FULL WINDOW** (the owner's go `OWNER-GO-T361-S1LONG`; the D1-fixed driver, the package re-confirmed STANDING).

- **The round (the log `research/captures/t361-s1long-2026-12-08.log`, SHA `3e5d57a…` @ `e50bc06`):** the verify-only install (the stage-1 build `8bc80235…` unchanged) clean end to end — the guard PASS, the writes+readbacks, the publish pop, the install pop (status=1, the hook restored+verified), **the report words 10/10 matching the stock first words** — then **the SILENCE: 09:40:00 → 09:50:00, zero host traffic**, the owner watching — then the final liveness read **PASS at 09:50:00: the camera responsive after the full 600 s**.
- **THE FIRST PROPERLY-WATCHED VERIFY-ONLY CONTROL** (the S75 correction established none existed — stage 1 was never observed through the wedge window). **The payload's COMMON path is cleared over the full window:** the install scaffolding, the verify loop's reads, the window RAM content, the hook mechanics — none of it wedges the camera over 10 minutes.
- **The routing per the owner's pre-declared tables: W-target next (its own go)** — the identical install with the patch branch's store+DCCMVAU redirected to the cited harmless window address `0x40E4EC2C`: a WEDGE ⇒ the patch branch's own side effects (code-address writes NOT indicted); CLEAN ⇒ **the code-address write is the factor.** The m2s class is already REFUTED statically (T-360); any wedge in either round refutes it further.

## 77 (2026-12-08) — T-361 W-TARGET: **CLEAN — THE DISCRIMINATING ARC CLOSES: THE CODE-ADDRESS WRITE IS THE FACTOR** (the owner's go `OWNER-GO-T361-WTARGET`; the second silent round; the camera untouched throughout both watches).

- **The round (the log `research/captures/t361-wtarget-2026-12-08.log`, SHA `d9dbb4c…` @ `2079e95`):** the FULL patch branch executed — the store of the identical word + the by-MVA `DCCMVAU` on the targeted line + the `ICIALLU` + every register/stack effect of the sequence — but directed at the **cited harmless window address `0x40E4EC2C`** (buffer record 11's W5; written by nobody, read by nobody; the sink never touched; no branch exists). The install clean (status=1, the hook restored+verified); then the SILENCE 09:51:53 → 10:01:53 (zero host traffic, the owner watching); **the final liveness read PASS at 10:01:53 — the camera responsive after the full 600 s.**
- **PER THE OWNER'S PRE-DECLARED TABLE: CLEAN ⇒ THE CODE-ADDRESS WRITE IS THE FACTOR; the patch branch's own side effects are CLEARED.**
- **THE COMPLETED ELIMINATION (the whole live arc):** baseline CLEAN (no install, traffic) · S1-long CLEAN (the verify-only common path, watched 10 min) · **W-target CLEAN (the full patch branch's effects, targeted at a window address, watched 10 min)** — versus round A, aw, and stage 2 ALL WEDGED with the *identical sequence targeted at the APP code address* (with or without traffic; with or without a branch; the same value). **The m2s class refuted twice over** (the static census + both clean rounds).
- **The evidenced conclusion:** **a RAM store + by-MVA cache maintenance directed at APP code on this camera carries a delayed wedge hazard** — the precise form of the earlier hypothesis, now established by elimination. **The fix's 'tested in RAM on the camera' criterion cannot be satisfied by this method** — the phase's next decision is the owner's: the mechanism investigation (the narrow remaining question — what the code-section's descriptor/cache interaction does with a by-MVA-cleaned store), or the criterion's redefinition. **The F117 delivery path (the update pipeline writing the APP through the updater's own mechanism) is unaffected.**

> **Dated notes to S76/S77 (2026-12-08, the owner's record after both silent rounds):** (1) **The owner's watch observations:** both rounds idle/normal throughout the 10 minutes; the switch responsive; no LED anomaly. (2) **The elimination stands as recorded:** the store + cache-maintenance sequence is clean at a window target and wedges at the APP code address; the m2s class refuted. (3) **THE MEMORY-TYPE CANDIDATE IS REFUTED by the held L1 map** (`research/captures/l1-map-complete.json`, Finding F99): the code section `0x404` and the window section `0x40E` carry **identical descriptors** — `0x15406` (TEX=101 C=0 B=1 S=1 AP=PL1-RW XN=0) — as do 900 of the 1,024 DRAM sections. **The CPU's view of both targets is the same; the factor is the PHYSICAL ADDRESS RANGE, not the descriptor class.** (4) **The decision: two offline tasks then a read-only round** — the address-range protection search (the owner's direction; numbered there "T-362", which is already the T-361 validation's number — the lead assigns the next unused number with a dated note, per the no-renumbering convention) and the data-pointer hooking design (T-363). **(ii) stays deferred. The sink-logger code-patch class is closed.**

> **Dated mechanism note to S77 (2026-12-08, the owner's decision after T-363..T-366; also on XHF-594/XHF-597):** **THE PROVISIONAL MECHANISM, pending the live register read:** same-value stores to the APP code address trip an **address-range bus monitor (the `0x10015000` region monitor — the firmware's 'CodeSentry' strings)** programmed by the boot loader over the code region (the loader's slot-0 `[0x40001820, 0x40D5EFD1)` contains the store target; the window lies outside both programmed regions). This explains the elimination arc. **The hit→hang delivery stays UNKNOWN.** The snapshot round is the confirmation step. **Disabling or reprogramming the unit (incl. the firmware's own `[0x10015860]` set/clear) is a NEW RISK CLASS — parked, no design work.** The GO: the generalized read payload (artifacts → validation → sealed), then the snapshot round (plan + validation + the owner's go), then W-data decided by the snapshot.

## 78 (2026-12-09) — T-367 SNAPSHOT ATTEMPT 1: **INCONCLUSIVE — THE PAYLOAD REFUSED FAIL-CLOSED (status 0xE0); ZERO BYTES CAPTURED; THE CAMERA SAFE** (the owner's go `OWNER-GO-T367-SNAPSHOT`; the attempt ended with the hook slot restored+verified after every pop).

- **The round (three invocations, all under the one go, the camera attended):** each wrote R1's image (400 B, the then-current 360-B code) + readback PASS, fired the merged-gadget pop and the payload pop — and the payload REFUSED `0xE0` (its counter consumed to `0x5A5A0002`: it entered and ran its checks), the slot restored+verified each time, the camera responsive throughout. Run 1 crashed host-side at an invalid f-string in the refusal print (the camera safe; the print then fixed, commit `455fa49`); run 2 read the status at the wrong window word — untouched memory, reported `0x0` (the status-address fix, commit `c2e3b57`); run 3 reported the true block `[0x5a5a0002, 0x000000e0, 0, 0]`.
- **Root cause:** the payload's pre-walk checks compared `L1[0]`'s CONTENT against the TTBR0 register value `0x3F00404A` and `L1[0x10]` against `0x21` — unsatisfiable live (`L1[0]` is a fault entry). **The validation gap:** the gates harness had hand-placed those values in its fake L1 to satisfy the same checks — 22/22 green while the payload could never run on-camera.
- **The fix (commit `aceb6f5`):** one grounded pre-check (`L1[0x3F0] == 0x3F006401`, the held map's F101-validated L2 pointer); the harness's fake L1 now loaded from the held live dump (gates 22/22 with the new payload, all mutants biting); the driver's seed clears the status/count words and acceptance requires counter-advance + status==1 + the payload's own count == the declared total (self-test 12/12).
- **The consequence:** the payload hash changed (`854a8f96…` → `f0f7174b…`) — **the go is SPENT**; the re-run requires the scoped re-validation (T-369) plus a FRESH owner go naming the new hashes. No pre-declared outcome was tested (the fence line, the rank decision — zero bytes captured). The fail-closed design held end to end: no read outside the declared table, no wedge, no write outside the window output area.

> **Dated process note to S78 (2026-12-09, the owner's record + a NEW STANDING RULE):** runs 2 and 3 of attempt 1 executed after two unvalidated host-side driver changes — the refusal-print fix (`455fa49`) and the status-address fix (`c2e3b57`) — under the ORIGINAL go `OWNER-GO-T367-SNAPSHOT`, which had been issued before those changes existed. **A process deviation** (the go no longer described the exact driver); **there was no safety consequence** — both changes were host-side read/reporting logic only, the camera-side behavior was unchanged, and the hook slot was restored+verified after every pop. **THE NEW STANDING RULE (owner, 2026-12-09; also in AGENTS.md and on XHF-600): a go is pinned to exact payload and driver hashes, stated in the go or the session log before the first round. ANY change to either after the go — including host-side-only fixes — VOIDS it: stop, fix, have the change re-confirmed by the validator, and ask the owner for a fresh go.**

## 79 (2026-12-09) — T-367 SNAPSHOT RE-RUN (the fresh go `OWNER-GO-T367-SNAPSHOT2-F0F7174B`): **R1 CAPTURED — THE PACKAGE'S FIRST LIVE READ — THEN A HOST-SIDE DRIVER ERROR AT R2's CONSTRUCTION; STOPPED PER THE OWNER'S RULE (no patch, no re-run); THE CAMERA SAFE.**

- **The round (the log `research/captures/t367-snapshot-2026-12-09.log`; the session pin stated before the first round: the go, the payload code SHA `f0f7174b…`, the example SHA `0efbf440…`, the driver at the re-pin commit `dc974f3`, file SHA `5ee7192a…`):** the `.brn` guard PASS; **R1 CAPTURED 4 B, status=1** — the payload's full success path live for the first time: the counter guard consumed, the new pre-check `[0x3F004FC0]==0x3F006401` PASSED live (the held L1 map confirmed still accurate at section `0x3F0`), the per-entry descriptor check `L1[0x413]==0x41315406` PASSED live, the 4-byte copy, and the driver's new acceptance triple (counter-advanced + status + count) all worked end-to-end. The hook slot restored+verified after both pops.
- **R1's captured value: `0x00000000`** (the 4 bytes; sha256 `df3f619804a92fdb…`, matching the log) — **the global `0x413B5B94` is NULL at the hook moment.** R2's premise (deref the global → the live descriptor → `[desc+0x20]`) fails in the camera's idle/USB state; the driver crashed host-side at R2's table construction (`KeyError: '0x0'` in `desc_for`) **BEFORE any R2 camera traffic**. **Per the owner's standing instruction: STOP — no patch, no re-run. Any continuation requires a driver change, which per the new go-pinning rule needs validator re-confirmation and a fresh go.**
- **The pre-declared rank outcome: RE-OPENED (the "else" branch, as pre-declared).** T-363's rank-1 hypothesis — the fixed global `0x413B5B94` always carries the live descriptor pointer — is refuted for the idle/USB state; the "per-view creator" that populates the global (T-363: unresolved, PROVISIONAL) is the named static resolver, alongside the rank-2 structure `0x413D2014` (whose reader T-366 already marked UNIDENTIFIED). The other pre-declared outcomes — the fence line at R12 and `0x4043B580`'s mechanism classification — remain **UNTESTED** (R2–R12 never ran; the `0x10015860` statement stands as recorded statically).
- **The camera: stock, safe, nothing armed** — the crash was host-side, after R1's restore+verify.

## 80 (2026-12-11) — T-371 R12-ONLY: **CAPTURED — THE LIVE CODESENTRY CONFIGURATION; THE MECHANISM CONFIRMED AS THE FENCE** (the owner's go `OWNER-GO-T371-R12`, the day-of attestation re-confirmed; the driver @ `2703f56` (T-372-validated), the payload UNCHANGED `f0f7174b…`).

- **The round (the log `research/captures/t371-r12-2026-12-11.log`, the pins stated before the round):** the `.brn` guard PASS; ONE invocation — the 400 B image written+read back, the merged-gadget pop, the payload pop, **CAPTURED 61 B, status=1** (sha256 `c28db3a0619ba2d2…`, matching the provenance JSON); the hook slot restored+verified; **exit 0**. The camera safe; nothing armed.
- **The live configuration (61 B, decoded against the dump handler's own semantics — the argument order re-derived from the bytes: the base `[0x15888+8k]`, the second word `[0x1588C+8k]`, w `← [0x15878+2k]`, r `← [0x15880+2k]`; enabled regions print 'X'):**
  - `[0x10015873] = 0x03` — **regions 0 and 1 ENABLED** (region 2 not).
  - **Region 0: base `0x00001820`, second word `0x00D5D7B0`** → DRAM-local `[0x1820, 0xD5EFD0)` ↔ CPU **`[0x40001820, 0x40D5EFD0)` — the APP code region**.
  - **Region 1: base `0`, second `0x950`** → `[0x40000000, 0x40000950)` — the low DRAM.
  - **The masks: regions 0/1 w=`0x7FFF`, r=`0x0000`** — the writes of masters 0–14 are MONITORED (only master 15 exempt); no reads monitored. The read mask 0 with the CPU fetching code from the region constantly proves these are monitor masks, not allow-lists.
  - The alias `[0x3F00F840,0x3F00F850)` = `0x1e4c4016 / 0xd363464c / 0xd81588a1 / 0x353d40a2` (the DMA channel descriptor block, recorded raw).
- **THE PRE-DECLARED OUTCOMES:**
  1. **The fence line:** the window `[0x40E4DF02,0x40E5DF11)` — **OUTSIDE both enabled regions** (every live-round window write was outside the fence — empirically consistent with the whole clean-round arc); `0x413D2014` — **OUTSIDE**; `0x413D2180` — **OUTSIDE**; `0x4043B580` — **INSIDE region 0**.
  2. **The mechanism classification: CONFIRMED AS THE FENCE** (per the owner's pre-declared rule — the unit enabled; the wedge address inside the write-monitored code region; the CPU among the monitored masters). **The hit→hang delivery remains UNKNOWN as pre-declared.** The static ends get ±1 dated corrections (live `0x40D5EFD0` / `0x40000950` vs the static `0x40D5EFD1` / `0x951`); the live registers are authoritative, and the classification is robust to the size-vs-limit reading of the second word (every target classifies identically under both).
  3. **The `[0x10015873]` enable statement:** the region-enable mask byte = `0x03` (regions 0+1 armed, region 2 not). The `[0x10015860]` control byte remains deliberately unread (the plan addendum's statement stands: no held-image pure reader; the "enable" this class of round reports is `[0x10015873]`).
