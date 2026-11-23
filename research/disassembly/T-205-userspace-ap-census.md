# T-205 — Userspace AP-lifecycle and client-limit census (fw 2.00 rootfs)

**Task:** XHF-363 / T-205. **Date:** 2026-11-23 (UTC). **Author:** disassembly-analyst.
**Mode:** offline, read-only census of the already-decompressed fw-2.00 userspace rootfs
under the XHF-359 approval (temp-only; nothing from that tree is committed or executed).
No device action, no Linear/Notion writes.

## Provenance

| Item | Value |
|---|---|
| Source slice | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin` |
| Slice size / SHA-256 | 9,497,344 B / `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` |
| Census tree (temp) | `/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/h12-session/rootfs/sq` (594 files) |
| Tools | Apple LLVM `objdump` 21.0.0 (`--arch-name=arm -d`), Python 3.14.6 + capstone 5.0.7 (linear sweep, movw/movt and PC-relative literal xrefs), `strings`, `grep -a`, `sha256` |
| Repo state at start | `cf7f89d` (clean) |

Key binary hashes in the census tree (SHA-256):

- `usr/sbin/AbilityWiFi` (1,718,936 B) — `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf`
- `usr/bin/wpa_supplicant` (1,726,548 B) — `80ac7dd08fc9c314edff2cf65dc576b5da70d70c34a2afd2400b76d0aa42244f`
- `usr/sbin/wifi_ap.sh` — `67488bff4c9d35fe8ded85688968538d3291a4c62f1bcf8a30d2410d6a237a55`
- `lib/firmware/bcmnvram.txt` (2,874 B) — `591208a5594c40836e8251f304d5c6f77332da1e3d8a68bfc8822f2c199ae7de`
- `etc/config/hostapd.conf` — `48bc3925bccb9d565f59906dc12fe237ddd834a64557cb28af005f57173c5e68`
- `lib/modules/3.18.11/kernel/drivers/net/wireless/bcmdhd/bcmdhd.ko` — `bcf889116731a09d6240fd7f29c66274808386b9a05151415ae060d413501efc`

**Address mapping used below.** `AbilityWiFi` is ELF32 little-endian ARM, sections at
`.text` VMA `0x163c8` / file offset `0x63c8`, `.rodata` VMA `0x14b358` / file offset
`0x13b358`. For the ranges cited, **VMA = file offset + 0x10000**. All ranges are
`[start, end)`; instruction words were read little-endian and verified against the
capstone/objdump decode.

---

## Verdict summary

| Sub-q | Question | Verdict | Grade |
|---|---|---|---|
| (a) | What limits the soft-AP client count? | `wl maxassoc 1` from the WiFiMain AP-init handler; no hostapd/`max_num_sta`, no nvram `max_assoc` | **PASS (mechanism CONFIRMED; live application PROVISIONAL)** |
| (b) | Who invokes `wifi_start.sh` / `wifi_ap.sh` / `wifi_stop.sh`? | **Nobody in this image.** `/etc/preinit` starts `AbilityWiFi` + `systemipcd`; the scripts are orphaned | **PASS for invoker identity + orphan status; INCONCLUSIVE for exact BLE-launch msgid** |
| (c) | Exact runtime security mode | `wifi_ap.sh` cannot run (hostapd absent); runtime mode is a ThreadX-supplied enum string; TKIP-only rejected | **PASS for "no later modifier / no hostapd path"; INCONCLUSIVE for the live value** |
| (d) | Idle/disconnect-driven teardown | No local timer or disconnect hook; `AP-STA-DISCONNECTED` is forwarded to ThreadX as HCE msg `0xA501`; stop is commanded | **PASS for "no local teardown"; INCONCLUSIVE for the live drop cause** |
| (e) | `-3913` cause | Evidence favours **max-clients contention**; security-mode refusal not excluded | **INCONCLUSIVE → PROVISIONAL (contention)** |

---

## 0. What actually brings the AP up (context for a–c)

The lead's premise (that `wifi_ap.sh` writes the runtime `hostapd` conf) does not hold for
this image: **there is no hostapd binary anywhere in the rootfs**, and
`wifi_ap.sh` cannot get past its prerequisite checks.

`usr/sbin/wifi_ap.sh` (quoted, `nl -ba`):

```
15: HOSTAPD="/usr/sbin/hostapd"
...
119: if [ ! -f $HOSTAPD ];then
120: 	$HOSTAPD file not exist!
121: 	exit 1
122: fi
```

`find <rootfs> -iname '*hostapd*'` returns only:
`etc/config/hostapd.conf` and `lib/firmware/hostapd_bcm.conf` — **no executable**.
`test -e usr/sbin/hostapd` → **NO**. `usr/sbin/iwlist` is also **absent**, so the script
would actually exit at its earlier `IWLIST` check (lines 115–118) even before the hostapd
check. The two conf files are therefore orphaned
(`etc/config/hostapd.conf` is not even the path `wifi_ap.sh` writes; that path is
`/usr/etc/hostapd/hostapd_${INTERFACE}.conf`, line 226).

The real WiFi control plane is the single process `usr/sbin/AbilityWiFi`, launched from
`etc/preinit`:

```
20: 	sh /bin/bsa_app/AbilityInitBtScript.sh
21: 	#sh /bin/bsa_app/bt.sh #RC run do not start BT before AbilityWiFi start
22: 	/usr/bin/systemipcd > /dev/ttyS0 2>&1 & 
23: 	/usr/sbin/AbilityWiFi > /dev/ttyS0 2>&1 & 
```

`AbilityWiFi` is an ELF32 ARM `spca6500` package (`usr/lib/opkg/info/AbilityWiFi.control`)
that statically contains the WiFi + Bluetooth + PTPIP/OSC + HTTP/JSON application. It does
not use `hostapd` at all (the literal string `hostapd` is absent from the binary). It loads
the Broadcom driver itself and drives `wpa_supplicant` in AP mode:

```
insmod %s firmware_path=%s nvram_path=%s iface_name=%s config_path=%s
/lib/modules/3.18.11/kernel/drivers/net/wireless/bcmdhd/bcmdhd.ko
/lib/firmware/bcmnvram.txt
op_mode=2
op_mode=1
/wpa_supplicant.conf   (actually /tmp/wpa_supplicant.conf)
ctrl_interface=/var/run/wpa_supplicant
```

(quoted verbatim from the binary's string table). Its wpa_supplicant config items are
written with `set_network` commands (`set_network`, `pairwise`, `proto`, `key_mgmt`,
`group`, `ssid`, `mode`, `ap_scan` are all in the binary), not by any shell script.

The two driver lifecycle scripts are present but also never called:

- `usr/sbin/wifi_start.sh`: `CHIP_MODULE_PATH="/lib/modules/$(uname -r)/dhd.ko"`,
  `insmod ... op_mode=2 iface_name=wlan` for AP (lines 4, 8, 57–66), `touch
  /tmp/ability_wifi_start_done`.
- `usr/sbin/wifi_stop.sh`: `rmmod dhd` and `rm /tmp/ability_wifi_start_done` (lines 10–14).

No file references either script (same tree-wide search). `AbilityWiFi` performs the
equivalent driver load itself (above) and maintains its own state.

Text/binary references to the AP scripts across the whole tree are limited to the package
manifest:

```
$ grep -rl -a -E 'wifi_ap\.sh|wifi_start\.sh|wifi_stop\.sh|ap_start\.sh|ap_stop\.sh' <rootfs>
usr/lib/opkg/info/base-files.list
```

No init script, daemon, hotplug handler or IPC config names them. `ap_start.sh` /
`ap_stop.sh` / `wifi_connect.sh` / `wifi_best_channel.sh` / `etc/bcm/*.sh` / `bin/bsa_app/wifi.sh`
are likewise only in `base-files.list` (or referenced by each other), not by any boot path.
They are unreferenced in this build (their content is lab/test tooling).

**Grade:** CONFIRMED (hostapd absent; scripts orphaned; preinit starts AbilityWiFi).

---

## (a) What limits the soft-AP client count

**Answer: the only explicit client-count limit in the image is a userspace `wl maxassoc 1`,
issued once during AP-mode initialization by `AbilityWiFi`. hostapd is not involved, and
`bcmnvram.txt` has no `max_assoc`/`maxassoc` key.**

### a.1 hostapd `max_num_sta` — absent

- No `hostapd` executable (above).
- `grep -a` over `AbilityWiFi` for `max_num_sta`, `max_sta`, `max_assoc`, `max_clients`:
  **0 hits**. The only client-cap string it has is `maxassoc %u` (the Broadcom iovar).
- `wpa_supplicant`/`wpa_cli` contain `max_num_sta` (the AP-mode config item), `etc/bcm/wl`
  and `bcmdhd.ko` contain `maxassoc`, and `lib/netifd/wireless/mac80211.sh` declares a
  generic `config_add_int maxassoc` (no value, and there is no `/etc/config/wireless`).
- `AbilityWiFi` contains **no** `max_num_sta` string, so it never sets the wpa_supplicant
  AP-mode client cap. `wpa_supplicant` itself has a `max_num_sta` config item; with no value
  supplied, the supplicant's compiled default applies.
- `etc/config/hostapd.conf` contains no `max_num_sta`; it is orphaned anyway.

### a.2 bcmdhd nvram — absent

`lib/firmware/bcmnvram.txt` (142 lines, quoted structure) contains calibration/board keys
(`boardflags`, `pa2ga0`, `maxp2ga0`, `ccode=DE`, …) but **no** `maxassoc`, `max_assoc`,
`max_sta` or `max_clients`. `lib/firmware/config.txt` is only `txglom_mode=0`. Likewise
`lib/firmware/hostapd_bcm.conf` has no client cap.

### a.3 The actual limiter: `wl maxassoc 1`

`AbilityWiFi` exposes `NetworkWiFi_SetMaxAssociationNum` (log tag string
`NetworkWiFi_SetMaxAssociationNum` at VMA `0x1685f8`). The function at **`0x7c8f0`**:

- checks the WiFi state global `0x1d3260`; if 0 it logs
  `Maximum network association number should be set after WiFi initialization`
  (VMA `0x167a8c`) and returns −1;
- otherwise formats `maxassoc %u` (format string VMA `0x167ad8`, loaded by
  `movw r2,#0x7ad8; movt r2,#0x16` at `0x7c97c`/`0x7c980`);
- calls **`0x771d8`**, which formats `wl %s` (prefix VMA `0x1667f4`) and calls
  `WirelessUtility_LinuxSingleSysCallCore@plt` (`0x16158`) — i.e. it runs the shell command.

The **only** value ever passed to `SetMaxAssociationNum` in the AP code is `1`; the
production call is in the WiFiMain dispatcher case for **message ID `0x001`**:

```
0x1a9f4  ldr  r3,[fp,#-0x970]      ; request object
0x1a9f8  ldr  r3,[r3,#8]           ; request payload
0x1aa00  ldr  r3,[fp,#-0x1c]
0x1aa04  ldrb r3,[r3,#8]           ; channel byte
0x1aa0c  bl   0x7c9d4              ; NetworkWiFi_SetMaxSingleBandChannel(channel)
...
0x1aaec  movw r2,#0x4624 ; movt r2,#0x1c   ; &config struct 0x1c4624
0x1aaf4  bl   0x7d898              ; NetworkWiFi_Init(0, 1, &cfg)
...
0x1ab30  bl   0x1a620              ; register general-event callback (0x1a4fc)
0x1ab34  mov  r0,#1
0x1ab38  bl   0x7c8f0              ; NetworkWiFi_SetMaxAssociationNum(1)
```

Instruction words at the decisive pair (read little-endian):

```
0x1ab34: 01 00 a0 e3   mov r0, #1
0x1ab38: 6c 87 01 eb   bl  0x7c8f0
```

The same `SetMaxAssociationNum(1)` is repeated in the AP-start failure cleanup at
`0x1ac0c` and in the channel-change path at `0x1ad00`. The only other call site,
`0x1ea00`, is a generic string-driven API (`%*x %u`, log tag
`NetworkWiFi_SetMaxAssociationNum()=%d`) that lets the host set an arbitrary value; no
production path was found calling it.

The Broadcom driver supports the iovar: `bcmdhd.ko` and `dhd.ko` both contain the literal
` maxassoc ` (module string tables), and `etc/bcm/wl` / `usr/sbin/wl` are the iovar tools.

### a.4 Caveat and grade

There are two AP bring-up interfaces in `AbilityWiFi`:

1. the **HCE WiFiMain message channel** with numeric IDs — `msg 0x001` does
   init + `maxassoc 1`; `msg 0x115` sets security; `msg 0x101` starts the AP with the
   payload as its config struct (SSID/channel/password), after setting the fixed DHCP
   hostname `RECH7203` (VMA `0x14be2c`) — `0x7c7a0` is `NetworkWiFi_SetDHCPHostName`, not
   `SetSSID`, so this does **not** overwrite the app's SSID;
2. the **WiFi API/XML channel** — its `NetworkWiFi_SoftAP_Start` handler at `0x1e8a8`
   parses `%*x %s %u %s %s %u` (id, SSID, channel, security string, password, length),
   calls `SetSSID`/`SetChannel`/`SetSecurityType`/`SoftAP_Start`, and **does not set
   maxassoc**; a separate API call can set it (`0x1ea00`).

The HCE sequence is production-capable and coherent with the live AP: init (client cap 1),
set security, start with the app's SSID/password payload. Which interface the live BLE
launch used cannot be proven from userspace alone, but the live single-client behaviour
matches the HCE path.

**Grade:** CONFIRMED that the only explicit limiter in the image is `wl maxassoc 1` and that
hostapd/nvram caps are absent. **PROVISIONAL** that the observed AP executed that path (the
HCE sequence is the best fit; the API start path has no automatic client cap).

---

## (b) Who invokes `wifi_start.sh` / `wifi_ap.sh` / `wifi_stop.sh`

**Answer: no file in the image invokes them.** The boot entry is `/etc/preinit`, which
starts `/usr/bin/systemipcd` and `/usr/sbin/AbilityWiFi`; `AbilityWiFi` is the daemon that
owns the driver, the supplicant, and the AP lifecycle. The trigger is an IPC message on the
`Linux WiFiMain IPC channel` from the ThreadX side, received by
`LinuxIPC_WiFiMessageDispatchCore`.

### b.1 Boot entry

`etc/preinit`, lines 20–23 (quoted above): `systemipcd` then `AbilityWiFi`, both redirected
to `/dev/ttyS0`. There is no `/etc/init.d/*` or `/etc/rc.d/*` entry for WiFi:
`etc/init.d/network` is empty (`start() { }` / `stop() { }`), `etc/rc.local` is `exit 0`,
and `etc/hotplug/wifi_action` only calls `netconfig` on interface add/remove.

`usr/sbin/AbilityWiFiScript.sh` (copy binary to `/tmp`, run it) is a manual launcher and is
itself unreferenced.

### b.2 IPC listener

`strings -a usr/sbin/AbilityWiFi` (selected, in binary order):

```
Linux WiFiMain IPC channel
NetworkLinux_IPCWiFiMainChannelInit
NetworkLinux_IPCWiFiTunnelToThreadX
LinuxIPC_WiFiMessageDispatchCore
WiFiMsg_RequestPtr->MessageID :0x%08x
MessageID :0x%08x
Linux WiFi API IPC channel
LinuxIPC_WiFiAPICallback
WiFiMain_APIInterfaceToThreadX
```

The dispatcher function is at **`0x1a690`** (`LinuxIPC_WiFiMessageDispatchCore`). It reads
`msg->MessageID` (the first word of the request) and switches on it. The relevant cases,
mechanically decoded from the comparison chain at `0x1a6a0`–`0x1a8f4`:

| Msg ID | Handler | Observed action |
|---|---|---|
| `0x000` | `0x1a9b8` | close-all + `NetworkWiFi_SoftAP_Stop` + deinit stack |
| `0x001` | `0x1a9f4` | channel from payload, `NetworkWiFi_Init(AP)`, register event cb, **`maxassoc 1`** |
| `0x100` | `0x1ab70` | `NetworkWiFi_SoftAP_Stop` only |
| `0x101` | `0x1ab84` | `SetDHCPHostName("RECH7203")` + `NetworkWiFi_SoftAP_Start(payload config)` |
| `0x110` | `0x1ac2c` | `NetworkWiFi_SoftAP_SetSSID(payload)` |
| `0x111` | `0x1ac50` | channel change: stop AP, `SetMaxSingleBandChannel`, re-init, `maxassoc 1`, restart |
| `0x112`/`0x113`/`0x114` | `0x1ad64`/`0x1ad8c`/`0x1adb4` | AP IP / DHCP parameter setters |
| `0x115` | `0x1ade8` | `SetSecurityType(payload)` (or force OPEN in test mode) |
| `0x200`/`0x201` | `0x1ae54`/`0x1ae68` | scan / AP-list (SSID, MAC, encryption type, RSSI) |
| `0x300`–`0x424`, `0x1011` | various | station/WPS/WFD/scan/event plumbing (not fully enumerated) |

The WiFi API/XML channel is a second, string/argument-based interface (`LinuxIPC_WiFiAPICallback`)
that exposes `NetworkWiFi_SoftAP_Start` (`0x1e8a8`), `NetworkWiFi_SoftAP_Stop` (`0x1e8e4`),
`NetworkWiFi_SetMaxAssociationNum` (`0x1ea00`), etc.

### b.3 The exact BLE-launch trigger

The validated ThreadX chain (T-155/T-164) is: BLE `0xE60F` →
`BTInterface_SetFromAPP_FunctionLaunchRequest` (`0x404CE7B4`) →
`MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP` (`0xFC000090`) → "TurnOn WifiAp". That code lives on the
other core. In userspace we see only that the resulting request arrives on the WiFiMain
channel as one of the numeric IDs above; **which numeric ID the BLE launch emits is not
visible in the rootfs**. The rootfs does not contain the ThreadX message table.

**Grade:** PASS for "preinit starts AbilityWiFi/systemipcd; the three scripts are never
invoked in this image". INCONCLUSIVE for the exact BLE-launch message ID.

---

## (c) The exact runtime security mode

**Answer: `wifi_ap.sh`'s `wpa=3` / `wpa_pairwise=TKIP CCMP` block is dead code — the script
cannot execute in this image (its `iwlist` and `hostapd` prerequisite checks both fail).**
The runtime supplicant config is generated inside `AbilityWiFi` from a **host-supplied
security token**. TKIP-only modes are explicitly rejected. The token catalogue and the
resulting wpa_supplicant settings are enumerated below; the actual token used by the live AP
is not recoverable from userspace.

### c.1 The `wifi_ap.sh` block is unreachable

`usr/sbin/wifi_ap.sh` lines 322–331 (quoted): `wpa=3`, `wpa_key_mgmt=WPA-PSK`,
`wpa_pairwise=TKIP CCMP`, `wpa_group_rekey=86400`, `wpa_passphrase=…`, then
`$HOSTAPD $HOSTAPD_CFG -B -P …`. The script exits at the `iwlist` guard (lines 115–118;
`/usr/sbin/iwlist` absent) or, if that existed, at the `hostapd` guard (lines 119–122;
`/usr/sbin/hostapd` absent). No other file rewrites `/usr/etc/hostapd/*`; that directory
does not exist.

### c.2 The real generator

`AbilityWiFi` writes a supplicant network via `set_network` commands. The security setter
`NetworkWiFi_SoftAP_SetSecurityType` (log tag at VMA `0x168524`) is at **`0x7bcec`**:

```
0x7bcec  arg (security enum)
0x7bd00  cmp r3,#18    ; 18 = invalid sentinel
0x7bd38  cmp r3,#4     ; TKIP-only
0x7bd44  cmp r3,#7     ; TKIP-only
0x7bd4c  log "TKIP is no longer for using [%u]" (VMA 0x167894) and return -1
0x7bd78  store arg to global 0x1d30d0
```

The token→enum table is at VMA `0x14e9e8` (9 entries of `{char *name; int value}`):

| token | enum | meaning |
|---|---|---|
| `open` | 0 | open |
| `wep` | 1 | WEP |
| `weps` | 2 | WEP shared |
| `wpa_aes` | 3 | WPA-PSK, pairwise CCMP |
| `wpa_tkip` | 4 | WPA-PSK, pairwise TKIP → **rejected** |
| `wpa2aes` | 6 | WPA2-PSK, pairwise CCMP |
| `wpa2tkip` | 7 | WPA2-PSK, pairwise TKIP → **rejected** |
| `wpa2` | 8 | WPA2-PSK, pairwise **CCMP TKIP** |
| `wpawpa2` | 9 | WPA/WPA2 mixed, pairwise CCMP |
| (unknown) | 18 | invalid sentinel → error |

The token is mapped by the helper at `0x1d268` (strcmp against the table, default 18) and
then applied by the config builder at **`0x81e10`**, which jump-tables on `enum−2` and
issues these `set_network` key/value sets (each table is 4 pointers `{set_network, 0, key, value}`):

| enum | key_mgmt | proto | pairwise | group / other |
|---|---|---|---|---|
| 2 (`weps`) | NONE | — | — | `auth_alg SHARED` |
| 3 (`wpa_aes`) | WPA-PSK | WPA | CCMP | — |
| 5 (no token; reachable via raw msg `0x115`) | WPA-PSK | WPA | CCMP TKIP | — |
| 6 (`wpa2aes`) | WPA-PSK | WPA2 | CCMP | — |
| 8 (`wpa2`) | WPA-PSK | WPA2 | **CCMP TKIP** | — |
| 9 (`wpawpa2`) | WPA-PSK | **WPA WPA2** | CCMP | — |
| 12 (WPA3) | SAE | RSN | CCMP | `group CCMP`, `ieee80211w 2` |

No table sets `group=` except the WPA3 case, so the supplicant default group cipher applies
to the WPA/WPA2 cases.

### c.3 How the token reaches the code

- **Message path (0x115):** `0x1ade8` reads the payload word and calls `0x7bcec`; if the
  global test flag `0x1c4620 == 1` it instead forces security 0 (`open`) and logs
  `WiFiMain test mode enabled, force setting security to OPEN`.
- **API/XML path:** the `NetworkWiFi_SoftAP_Start` handler parses
  `%*x %s %u %s %s %u` and calls `0x1d268(security_token)` → `0x7bcec`.
- **Start payload path:** `msg 0x101` passes its payload straight to
  `NetworkWiFi_SoftAP_Start` (`0x7c110`), which reads the SSID/password from that struct but
  takes the security mode from the global set by `0x115` (load at `0x7c4bc`, call to the
  builder `0x81e10`).

So the runtime mode is exactly one of the table rows above, chosen by the other core/app.
The rootfs does not contain a default token for the production AP.

### c.4 Nothing later modifies it

- No `sed` on any WiFi/hostapd/supplicant file anywhere in the tree.
- No second supplicant-config generator: the only `/tmp/wpa_supplicant.conf` writers in the
  tree are `AbilityWiFi` (the live daemon) and the orphaned scripts
  `etc/bcm/wpa.sh`, `etc/bcm/wpa3*.sh`, `usr/sbin/ap_start.sh`. None is referenced by a boot
  path.
- No hostapd command-line arguments exist (no hostapd binary).
- The stale `etc/config/hostapd.conf` (`wpa=2`, `wpa_pairwise=TKIP CCMP`, SSID
  `icatchtek_AP`) is not read by any process.

**Grade:** PASS that `wifi_ap.sh` is not the runtime generator and that nothing later
modifies the supplicant config in this image. INCONCLUSIVE/UNKNOWN for the actual live
token; the live AP is one of the WPA/WPA2/WPA3 rows (3, 5, 6, 8, 9, 12, 13), because the
phone joined with a password, but the successful join does not identify which.

---

## (d) Teardown / idle timer / disconnect-driven teardown

**Answer: userspace contains no idle timer and no disconnect-driven teardown. It forwards
`AP-STA-DISCONNECTED` to the ThreadX side as HCE message `0xA501` and leaves the decision
to the other core; explicit stop commands exist (`msg 0x000` / `0x100`) and an
app-level `camera._finishWlan` command exists. The live "AP drops when the phone's WiFi
leaves" is therefore consistent with a ThreadX/app policy, but the trigger itself is not in
the rootfs.**

### d.1 No local idle timer

`strings`/`grep` over `AbilityWiFi` and all scripts show no AP idle countdown. The `idle`,
`self-timer`, `waitTimeout` strings in `AbilityWiFi` belong to the camera self-timer and
HTTP JSON handling, not the AP. The only WiFi timeout string is
`Station termination timeout [%u]` (station connect), not an AP idle timer.

### d.2 No local disconnect hook

- hostapd (which would own a client-disconnect hook) is absent.
- `wpa_supplicant`'s event table is present in `AbilityWiFi` and decodes
  `CTRL-EVENT-DISCONNECTED`, `AP-STA-CONNECTED`, `AP-STA-DISCONNECTED`
  (table at VMA `0x166f08`; parser at `0x78ff0`).
- The event processor at `0x799c0` does **not** stop the AP. For event id `0x16`
  (`AP-STA-DISCONNECTED`, handler `0x79d98`) it extracts the MAC string and calls the
  registered general callback.
- The registered callback is `0x1a4fc` (installed by `0x1a620` during AP init). Its
  `0x16` branch (`0x1a588`) copies the 6-byte MAC and calls `0x1a470(0xA501, mac, 6)`;
  `0xA500` is the connect counterpart. `0x1a470` builds a `{msgid, len, data}` header and
  calls `0x5ce50`, the HCE message send path toward the remote core.

So the only disconnect-linked action in userspace is a notification, not a teardown.

### d.3 Explicit stop paths

`NetworkWiFi_SoftAP_Stop` (`0x7bfac`, logs `Soft AP stop done` at VMA `0x1678ec`) is called
from 10 sites; all are command handlers or explicit test loops, none is a polling/idle
watcher:

- `0x1a9bc` (msg `0x000`), `0x1ab74` (msg `0x100`), `0x1abd4`/`0x1acc8` (start/change
  failure cleanup), `0x1e5bc`/`0x1e8e4` (API), plus the `0x17xxx`/`0x1c36c` repeat-test loops.

`camera._finishWlan` is a recognised OSC command (command table at VMA `0x1583b8`, handler
`0x4f1f0`); it gives the app an explicit "end WLAN" request path. Whether it directly
triggers the stop or is forwarded to ThreadX was not resolved (the handler is a
parser/responder).

**Grade:** PASS (scoped) that the rootfs has no local idle timer and no local
disconnect-driven stop; the disconnect event is forwarded to ThreadX as `0xA501`.
INCONCLUSIVE for which of {`AP-STA-DISCONNECTED`→ThreadX, `camera._finishWlan`, BLE link
loss} caused the live AP drop.

---

## (e) Assessment: the macOS `-3913` storm

**Evidence favouring (i) max-clients contention:**

1. The AP-init path issues `wl maxassoc 1` (section a). If that path ran, the AP accepts
   exactly one station; the phone held it for the entire race window.
2. All ~50 Mac attempts failed while the phone was associated (live log, commit `cc980ea`,
   10:54–10:58); the moment the phone's WiFi dropped, the AP disappeared, so there was no
   uncontended window to test.
3. The failure was at *association*, before DHCP; a one-client cap produces exactly that.
4. The `-3913` error is CoreWLAN `tmpErr`, a generic association failure; it is not, by
   itself, evidence of a cipher refusal.

**Evidence for (ii) security-mode refusal:** none from the firmware. The runtime token is
not fixed in userspace (section c). If the token is `wpa2` (enum 8), the AP advertises
WPA2-PSK with pairwise CCMP+TKIP; if `wpa2aes`, CCMP only; if `wpawpa2`, WPA/WPA2 mixed.
macOS supports WPA/WPA2 with TKIP (deprecated/weak-security warning, not a hard refusal in
the versions in scope), so a blanket "macOS refuses TKIP" explanation is not supported by
the evidence available here. We did not consult Apple documentation offline; treat this as
general knowledge, not primary evidence.

**Assessment:** the evidence **favours (i) contention** — the image's AP-init path is
configured for a single client and the phone occupied it. (ii) cannot be excluded because
the live token is unknown, but it requires an additional assumption (macOS refusing a mode
it generally supports).

**Single discriminating live check:** bring the AP up **host-driven with no phone client**
(the T-204 BLE-launch path, or any approved host-side start), leave the security mode
unchanged, and make **one** Mac association attempt.
- If the Mac joins → the `-3913` storm was max-clients contention.
- If it still fails `-3913` → the security mode is the blocker.

A useful passive companion (not sufficient alone): record the AP's advertised security /
cipher list from the Mac scan (`CWNetwork.securityType` / `system_profiler
SPAirPortDataType`) and compare with the token table in section c.

**Grade:** PROVISIONAL (contention favoured), INCONCLUSIVE until the no-client test.

---

## Function index (AbilityWiFi, ELF32 ARM, base 0)

Role labels are the binary's own log-tag strings (compile-time function names); behaviour
was checked against the instruction flow.

| Address | Role (evidence) | Key evidence | Confidence |
|---|---|---|---|
| `0x1a690` | `LinuxIPC_WiFiMessageDispatchCore` — WiFiMain message switch | switch on `msg->[0]` at `0x1a6a0`; log strings `MessageID :0x%08x` | high |
| `0x1a9f4` | msg `0x001`: AP init | channel byte, `SetMaxSingleBandChannel`, `NetworkWiFi_Init`, register cb, `SetMaxAssociationNum(1)` | high |
| `0x1ab84` | msg `0x101`: start AP with payload config | `SetDHCPHostName("RECH7203")` at `0x1ab90`; `SoftAP_Start(payload)` at `0x1abbc` | high |
| `0x1ade8` | msg `0x115`: set security | `SetSecurityType(payload)` / force OPEN in test mode | high |
| `0x1a9b8` / `0x1ab70` | msg `0x000` / `0x100`: stop AP | `NetworkWiFi_SoftAP_Stop` calls | high |
| `0x1e8a8` | API `NetworkWiFi_SoftAP_Start` | parses `%*x %s %u %s %s %u`; SSID/channel/security/password; `SoftAP_Start` | high |
| `0x1ea00` | API `NetworkWiFi_SetMaxAssociationNum` | parses `%*x %u`; calls `0x7c8f0` | high |
| `0x1a4fc` | general event callback | `0x15`→`0xA500`, `0x16`→`0xA501` via `0x1a470`/`0x5ce50` | high |
| `0x79f54` | `NetworkWiFi_SetGeneralEventCallback` | stores `0x1d3268`; called by `0x1a620` | high |
| `0x78ff0` | `WiFiUtility_GetEventType` | scans table at `0x166f08` | high |
| `0x7c8f0` | `NetworkWiFi_SetMaxAssociationNum` | tag `0x1685f8`; `maxassoc %u`; `wl %s` | high |
| `0x7c9d4` | `NetworkWiFi_SetMaxSingleBandChannel` | tag `0x16861c`; pre-init state check | high |
| `0x7d898` | `NetworkWiFi_Init` | tag `0x16878c`; state `0x1d3260` | high |
| `0x7c110` | `NetworkWiFi_SoftAP_Start` | log `Start WiFi AP [%s][%u][0x%08X][%s][%u]`; rejects sec 0/1 | high |
| `0x7b8b0` | `NetworkWiFi_SoftAP_SetSSID` | tag `0x1684c8`; validates/stores SSID string | high |
| `0x7c7a0` | `NetworkWiFi_SetDHCPHostName` | tag `0x1685bc`; snprintf `%s` into `0x1be7a0` | high |
| `0x7bfac` | `NetworkWiFi_SoftAP_Stop` | log `Soft AP stop done` | high |
| `0x7bcec` | `NetworkWiFi_SoftAP_SetSecurityType` | rejects 4/7 (`TKIP is prohibited by WFA now.`); stores `0x1d30d0` | high |
| `0x81e10` | supplicant security config builder | jump table on `enum−2`; `set_network` key/value tables | high |
| `0x771d8` | wl-command runner | `wl %s` + `LinuxSingleSysCallCore` | high |

**Data globals:** `0x1d3260` WiFi state (0=down, 1=initializing, 2=AP up), `0x1d30d0`
security enum, `0x1d3268` general-event callback.

---

## Negative results, scope and blind spots

- Literal filename search for the AP scripts covers the whole 594-file tree, text and binary
  bytes. It would not catch a constructed path (`".../wifi_%s.sh"`); no such format string
  was observed in the scripts or binaries inspected, and the only WiFi owner
  (`AbilityWiFi`) lacks the literal names.
- The absence of `max_num_sta` in `AbilityWiFi` is scoped to its string table and the
  `wpa_supplicant` config keys it emits; a value written as a bare integer would not appear
  as a string. The AP config builder's key tables were read, and no `max_num_sta` key exists.
- The driver default `maxassoc` (if any) is not established; only the userspace-issued
  `wl maxassoc 1` is evidenced.
- The ThreadX side is out of scope: message IDs are visible only as the receiving
  dispatcher's switch cases. Which ID the BLE `0xE60F` launch emits, and what ThreadX does
  on `0xA501`, cannot be determined from the rootfs.
- No live AP security was observed; no device action was taken.
- The temp rootfs tree was not committed; only this report is added.

## Single best next experiment

With the T-204 host-driven AP up and **no phone associated**, make one Mac association
attempt and record (a) success/failure and (b) the AP's advertised security/cipher list.
This one test separates max-clients contention from a security-mode refusal and directly
answers (e); it needs no firmware change and no new extraction.
