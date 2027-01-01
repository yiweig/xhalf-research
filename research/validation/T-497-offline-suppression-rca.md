# T-497 — offline root-cause & design evaluation after Failure X131

**Host-side SIGSTOP `icdd` evaluation. Camera OFF and USB-unplugged throughout;
no USB/PTP API imported or called.**

Base: `7d0cd44b24a72d9e91767954d0902125e333fd03` (Failure X131 record).
Task role: offline validation / design evaluation only. **No pinned script,
plan, frozen test or builder artifact was modified** (all SHA-256 values
re-verified byte-identical before and after; see final table). Linear was not
touched. No builder/smoke/wrapper/driver code was executed tonight.

**One-line verdict:** the SIGSTOP-`icdd` direction is viable on this host, but
the measurements force **three design amendments**: (1) a `ptpcamerad`-only
`-KILL` watch is required (one-shot `-KILL` did NOT keep it dead — it
respawned via Mach demand at **t=1.10 s** with `icdd` stopped); (2) the
smoke pre-link check must be revised — `pgrep -x icdd` still matches a
STOPped `icdd`, so the T-493 gate would refuse; (3) **`launchctl kickstart -k`
cannot be the rescue path on this host** — it is refused by SIP (rc **150**),
so the outer shell must use `killall -CONT icdd` and, if needed, a
KeepAlive-respawn route (not re-tested tonight).

## What was NOT emulated or tested (read first)

- **Camera absent for every signal window.** Every window asserted
  `ioreg -p IOUSB -l -w 0` non-empty (~107,135–107,136 B) with **no `04cb`**
  (and no `fujifilm`/`x-hf1`) immediately before the signal batch. No
  camera-attached PTP enumeration, no IOKit interface matching with a camera
  present, no `dev.reset()`/`PtpUsb` EACCES reproduction, no smoke/wrapper
  session. **Camera-present behavior of the proposed guard is UNKNOWN.**
- **No `usb`/`pyusb` import and no USB/PTP tool invocation** anywhere in this
  task (`usb` not in `sys.modules` at exit). No `system_profiler` used.
- **No kernel/IOKit camera-attached test.** No PTP kext/dext exists on disk
  or loaded, but whether a USB-attached camera causes kernel/user-space
  enumeration demand that respawns `ptpcamerad` even with `icdd` stopped was
  not tested (camera absent).
- **`launchctl kickstart -k gui/501/com.apple.icdd` was refused twice**
  (once in the full run, once in the bounded D2 recheck), both rc **150**
  `Operation not permitted while System Integrity Protection is engaged`.
  Both were no-ops; no root/SIP-disabled attempt was made. A `killall -KILL
  icdd` rescue was **not** run tonight (not in the owner's signal allowlist);
  it is only cited from prior T-493/X131 evidence that launchd KeepAlive
  respawns `icdd` after SIGKILL.
- **No system-wide before/after process census.** Only exact-name daemon
  PID/value checks and the fixed camera-related daemon list (`mscamerad-xpc`,
  `photolibraryd`, `photoanalysisd`, `cloudphotod`, `cameracaptured`) were
  sampled. The **sender of the non-`icdd` Mach demand that respawned
  `ptpcamerad` in C1 is UNKNOWN** (candidates identified by mapped
  `ImageCaptureCore` only).
- **No `SIGSTOP` on `ptpcamerad` or any process other than `icdd`; only
  exact `killall -CONT/-STOP icdd`, `-KILL/-CONT ptpcamerad` were possible
  signals.** `ptpcamerad` was never STOPped (no risk of a stuck `T`).
- **Validator-side defects / disclosures (details at end):** the full run
  (script vA) waited 13.176 s on the refused kickstart, pushing cumulative
  `icdd`-stopped time to **24.542 s**, over the owner's ~20 s target; vB
  fixed the wait and a D2-only recheck added 0.035 s (**24.577 s total**).
  Test B sampled at ~145 ms effective cadence (not ~100 ms) due to
  pgrep+ps per tick. `kickstart` was attempted twice (both refused, no
  effect). See "Validator-side notes".

## Owner question verdicts (graded)

| Q | Question | Grade | Answer (evidence below) |
|---|---|---|---|
| 1 | Does `icdd` itself hold an IOKit USB handle, or only `ptpcamerad`? | **Static: CONFIRMED both have USB/IOKit paths; live ownership: UNKNOWN** | `ptpcamerad` statically has the direct legacy USB interface COM path (`IOCreatePlugInInterfaceForService`, `IOUSBInterfaceStruct942`). `icdd` is **not XPC-only**: it imports IOKit USB enumeration/matching, carries strings for `IOUSBDevice`/`IOUSBHostDevice`/`IOUSBInterface`/`IOUSBHostInterface` and `bundleMatchingIOUSB*`, and its sandbox entitlement includes `com.apple.security.exception.iokit-user-client-class` = **`AppleUSBHostInterfaceUserClient`**. Live camera-attached handle ownership was not measurable (camera absent; `ioreg` has no `IOUserClientCreator` for either). |
| 2 | Does `SIGSTOP icdd` + `SIGKILL ptpcamerad` keep `ptpcamerad` dead without launchd respawning `icdd`, and does `SIGCONT icdd` restore it? | **CONFIRMED (host-only, camera absent)** | STOP holds: same `icdd` PID in `T` for 3.04 s (21/21 samples), launchd `runs` unchanged (57→57), no second `icdd`. CONT restores the same PID to `S` (rc 0). **But one-shot `-KILL ptpcamerad` did NOT keep it dead**: it respawned at **1.103 s** (PID 59750, `ipc (mach)`) with `icdd` still `T`; a 0.2 s `ptpcamerad`-only `-KILL` loop kept it absent for the full 4 s window (80 samples, 0 PIDs, `runs` 23→23). |
| 3 | Can any OTHER process trigger `ptpcamerad` or claim the PTP interface while `icdd` is stopped? | **CONFIRMED: some non-`icdd` Mach demand triggers `ptpcamerad`; identity UNKNOWN. Static PTP-holder inventory: only `ptpcamerad` (+ `icdd` USB enumeration); camera-attached claim UNKNOWN** | C1 proves `ptpcamerad` respawns via `ipc (mach)` with `icdd` STOPped; sender not identified. `mscamerad-xpc` is DiskArbitration/mass-storage only (no IOKit USB imports; no camera TCC); no PTP kext or DriverKit USB PTP dext exists/loaded; FaceTime camera daemons are CMIO. Running `ImageCaptureCore`-mapped processes include `mscamerad-xpc`, `photoanalysisd`, `photolibraryd`, `Preview`, `PhotosReliveWidget`, `QLPreviewGenerationExtension`. |
| 4 | Does the proposed `SIGSTOP icdd` approach avoid any change to pinned `sidc-write.py` / `sidc-payload.py` / `t443` transport stack? | **CONFIRMED YES** | Design changes only host signal policy (guard class + smoke pre-link check semantics). Pinned `sidc-payload.py` `5cc2c9b5…`, `sidc-write.py` `136fb9a9…`, wrapper `93afa3ba…`, driver `b8075dd1…`, candidate `579872bb…`, stock `3c1c6629…` are byte-identical. `Link.reconnect` still runs `_usb_port_reset()` (`dev.reset()` + 0.75 s). Keep `retries=1` untouched (see Q4 discussion). |

## Failure X131 context (repo logs, read-only)

- **Success baseline** `research/sessions/logs/t494-s0-smoke-20261231-155755.log`
  (same guard `1376573b…` + smoke `a4ff8fc0…` SHAs): line 122
  `SMOKE PRE-LINK DAEMONS QUIET: icdd and ptpcamerad absent after SIGKILL
  settle`, line 123 `reconnect: pre-A0 read-only smoke test`, line 124
  `OpenSession OK (tid 1)`, line 125 `reconnect: fresh session (attempt 1/1)`,
  line 127 `SMOKE PASS: ...`.
- **Failure X131** `research/sessions/logs/t496-s0-smoke-20261231-162222.log`
  (16:22:22): line 123 `SMOKE PRE-LINK DAEMONS QUIET: ...`, line 124
  `reconnect: pre-A0 read-only smoke test`, line 125
  `reconnect: attempt 1/1 failed: [Errno 13] Access denied (insufficient
  permissions)`, line 126 `SMOKE FAIL: LinkLost: no session after 1 attempts:
  [Errno 13] ...`. The error is after `usb.core.find` succeeded (camera
  attached) inside `_port_reset()` (`dev.reset()`), one attempt only
  (`retries=1`, smoke line 359).
- Mechanism consistent with the owner's race: the T-493 suppressor sends
  `killall -KILL icdd` + `ptpcamerad` every 0.1 s (guard lines 153–165);
  `icdd` has `KeepAlive=true`, so launchd respawns fresh `icdd` instances;
  the pre-link `pgrep -x` check (smoke lines 343–351) can catch a quiet
  instant; then `Link.reconnect()` runs `_port_reset()` → `dev.reset()` +
  `RESET_SETTLE_S=0.75` (sidc-payload lines 2614–2621) during which a fresh
  claimant can appear; `retries=1` makes one collision fatal.
- **Refinement from tonight's data:** even with `icdd` STOPped (no KeepAlive
  storm), `ptpcamerad` still respawned via Mach demand at +1.10 s (C1). So
  the respawn is not driven only by fresh `icdd`; a guard that STOPS `icdd`
  and kills `ptpcamerad` once would still leave a respawn-window risk during
  the 0.75 s port-reset settle. A `ptpcamerad`-only kill watch is needed.

## Sitting-1 / Sitting-2 cross-check (repo logs)

- `research/sessions/logs/t443-session-2026-12-16.log` (Sitting 1, 2026-12-16):
  lines 37–39: `reconnect: the T-443 dry-run sitting (sitting 1): open a
  session`, `OpenSession OK (tid 1)`, `reconnect: fresh session (attempt
  1/3)`. Line 561: `session complete: ...`; line 562 `real_run rc=0 in
  12.4s`. File mtime **Dec 16 15:02:40** (log body has no per-line
  timestamps; no `14:2x` string found).
- `research/sessions/logs/t461-sitting2-2026-12-17.log` (Sitting 2,
  2026-12-17): lines 34–36: `reconnect: ...`, `OpenSession OK (tid 1)`,
  `reconnect: fresh session (attempt 1/3)`. Line 558 `session complete: ...`.
  File mtime **Dec 17 14:25:32** (matches the "finished ~14:25" record).
- Neither log mentions `ptpcamerad`, port reset or a retry: both succeeded on
  **attempt 1/3** (default `RECONNECT_RETRIES = 3`, sidc-payload line 2468 /
  `Link.__init__` line 2518); the retry budget was never used, so `retries=1`
  would also have succeeded in those sittings.
- PID **50261** (`ptpcamerad` resident since Dec 17) is **gone now** (current
  `ptpcamerad` PID 60203; PID space wrapped), so its `ps lstart` cannot be
  re-measured tonight. The Dec 17 15:23:16 start is recorded documentary
  evidence at `research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md`
  line 639 and `research/patches/T-493-sigkill-guard-smoke-delta.md` line 34;
  it is consistent with Sitting 2 ending 14:25:32 but is **not** independently
  re-verified live.

## Q1 — binary / plist / entitlement evidence

### LaunchAgents (verified with `plutil -p`)

- `/System/Library/LaunchAgents/com.apple.icdd.plist`:
  `KeepAlive => true`, `RunAtLoad => true`, `EnablePressuredExit => false`,
  `Label => com.apple.icdd`, `MachServices => {"com.apple.icdd" => true}`,
  `ProcessType => Interactive`,
  `ProgramArguments => ["/System/Library/Image Capture/Support/icdd"]`.
- `/System/Library/LaunchAgents/com.apple.ptpcamerad.plist`:
  `RunAtLoad => false`, **no `KeepAlive` key**, `EnablePressuredExit => true`,
  `Label => com.apple.ptpcamerad`,
  `MachServices => {"com.apple.ptpcamerad" => true}`,
  `ProcessType => Adaptive`, `ProgramArguments => ["/usr/libexec/ptpcamerad"]`.
  (Owner's plist descriptions CONFIRMED exactly.)

### `otool -L` linkage

- `/System/Library/Image Capture/Support/icdd` (563,888 B, x86_64+arm64e):
  links `ImageCaptureDevices.framework` (private), AppKit, libz, CoreServices,
  DiskArbitration, **IOKit**, Security, CoreFoundation, Foundation, libobjc,
  libSystem. No direct ImageCaptureCore link.
- `/usr/libexec/ptpcamerad` (580,432 B, x86_64+arm64e): links
  `ImageCaptureDevices.framework`, MMCS (weak), CoreServices, AppSupport
  (weak), **IOKit**, PhotosFormats, CoreFoundation, UniformTypeIdentifiers,
  RemoteServiceDiscovery, Foundation, CoreGraphics, ImageIO, Security,
  libobjc, libSystem.

### Symbols (`nm -u`) and strings

- **`icdd`** imports IOKit matching/registry APIs: `IOServiceMatching`,
  `IOServiceAddMatchingNotification`, `IOServiceGetMatchingServices`,
  `IOServiceWaitQuiet`, `IOIteratorNext`, `IONotificationPortCreate`,
  `IONotificationPortSetDispatchQueue`, `IOObjectConformsTo`,
  `IOObjectGetClass`, `IOObjectIsEqualTo`, `IOObjectRelease`,
  `IORegistryEntryCreateCFProperties`, `IORegistryEntryGetName`,
  `IORegistryEntryGetParentEntry`, `IORegistryEntryGetPath`,
  `IORegistryEntryGetRegistryEntryID`, `IORegistryEntryIDMatching`;
  NSXPCConnection/Interface/Listener/ListenerEndpoint. It does **not** import
  `IOServiceOpen` or `IOCreatePlugInInterfaceForService` in its own symbol
  table.
  Strings include: `IOUSBDevice`, `IOUSBHostDevice`, `IOUSBInterface`,
  `IOUSBHostInterface`, `IOService`, `IOServiceFirstMatch`,
  `IOServiceTerminate`,
  `bundleMatchingIOUSBDeviceWithVendorID:andProductID:devices:`,
  `bundleMatchingIOUSBInterfaceWithClass:subClass:andProtocol:devices:`,
  `_ioServicePath`, `setIoServicePath:`, `deviceEndpoint`, `deviceConnection`,
  `_PTPCameraBundleID`, `_PTPCameraBundlePath`,
  `/System/Library/Image Capture/Devices/PTPCamera.app`,
  `com.apple.PTPCamera`, `com.apple.MassStorageCamera`, `com.apple.icdd`,
  `com.apple.imagecapture`, `ImageCaptureProtocol`,
  `imageCaptureEventNotification:completion:`.
  Note: on this macOS 26.6 build `/System/Library/Image Capture/Devices/`
  contains only `AirScanScanner.app` (no `PTPCamera.app`); the PTP camera
  classes now live in `ptpcamerad` / shared-cache frameworks.
- **`ptpcamerad`** imports `IOCreatePlugInInterfaceForService`,
  `IODestroyPlugInInterface`, `IONotificationPortCreate/GetRunLoopSource/
  SetDispatchQueue`, `IOIteratorNext`, `IOObjectRelease`,
  `IORegistryEntryCreateCFProperties/GetParentEntry`,
  `IOServiceAddMatchingNotification/GetMatchingServices/Matching`; ObjC
  classes `ICRemoteCameraDevice`, `ICRemoteCameraDeviceManager`, PTP packet
  classes (`PTPOperationRequestPacket`, `PTPDataPacket`, ...); NSXPC and
  `xpc_dictionary_*`. Strings include
  `^{IOUSBInterfaceStruct942}` (the legacy `IOUSBInterfaceInterface942` COM
  struct), `PTPCamera`, `PTPCameraDevice`, `PTPCameraStorage`, `ptpcamerad`,
  `<string>com.apple.ptpcamerad</string>`, `Launching ptpcamera [D]`.
  → direct legacy IOKit USB interface COM path.

### Entitlements (`codesign -d --entitlements :-`, read-only)

- **`icdd`**: `com.apple.security.exception.iokit-user-client-class` →
  `["AppleUSBHostInterfaceUserClient"]`; `seatbelt-profiles` →
  `["temporary-sandbox"]`; `platform-application => true`;
  `com.apple.private.tcc.allow` → `kTCCServiceCamera`;
  `com.apple.security.exception.files.home-relative-path.read-write` →
  `/Library/Application Support/icdd`;
  `...shared-preference.read-only` → `com.apple.imagecapture`;
  mach-lookup `com.apple.PowerManagement.control`,
  `com.apple.coremedia.asset.xpc`.
- **`ptpcamerad`**: `platform-application => true`;
  `com.apple.private.amfi.version-restriction => 2`; TCC allow/check
  `kTCCServiceSystemPolicyRemovableVolumes` + `kTCCServiceCamera`.
  No explicit `iokit-user-client-class` exception key.
- **`mscamerad-xpc`**: TCC allow `kTCCServiceSystemPolicyRemovableVolumes`;
  check-by-audit-token `kTCCServicePhotos` +
  `kTCCServiceSystemPolicyRemovableVolumes` (**no camera TCC**);
  `platform-application => true`.

### Shared-cache frameworks (`dyld_info`, read-only)

- `ImageCaptureDevices.framework/Versions/A/` has only `_CodeSignature` and
  `Resources/` on disk; the binary is in the dyld shared cache.
  `dyld_info -linked_dylibs` resolves it: links `AppSupport` (weak), `MMCS`
  (weak), `TCC` (weak), `Foundation`, `libobjc`, `libSystem`,
  `CoreFoundation`, `Security`, `libsqlite3` — **no IOKit**.
  `dyld_info -imports` filtered for I/O/USB shows only XPC symbols.
  cstrings include `PTPCamera attached returned an invalid buffer for object
  handles, cannot enumerate`, `com.apple.private.imagecapturecore.
  authorization_bypass`, `/System/Library/Frameworks/ImageCaptureCore.
  framework`.
- `ImageCaptureCore.framework/Versions/A/` likewise has only Resources +
  `XPCServices/mscamerad-xpc.xpc` on disk (binary in shared cache). It links
  `ImageCaptureDevices` + IOKit + ApplicationServices/CoreServices/CoreGraphics/
  ImageIO/etc.; imports XPC + ImageCaptureDevices PTP classes and
  `ICDeviceAccessManager`.
- `mscamerad-xpc` (binary in `ImageCaptureCore.framework/.../XPCServices/
  mscamerad-xpc.xpc/Contents/MacOS/mscamerad-xpc`): `nm -u` shows
  DiskArbitration (`DADiskCopyDescription`, `DADiskCopyWholeDisk`,
  `DADiskCreateFromBSDName`, `DADiskEject`, `DADiskUnmount`, `_kDADisk*`) +
  NSXPCConnection/Listener; **no IOKit/USB symbols**; `strings` only
  `.../Resources/DeviceMatchingInfo.plist`. Info.plist:
  `CFBundleIdentifier = com.apple.mscamerad-xpc`, `XPCService.ServiceType =
  Application` (mass-storage camera XPC service, not a PTP USB claimant).

### `ioreg` scope

- `ioreg -l -w 0 | grep -iE 'icdd|ptpcamerad'` → **no matches** at baseline
  (camera absent; no `IOUserClientCreator` for either daemon). Baseline
  `ioreg -p IOUSB -l -w 0` ~107,136 B, no `04cb`.
- This is **not** evidence that either daemon never opens a USB user client:
  no camera is attached, so camera-specific user clients cannot be open.
  Camera-attached ownership is UNKNOWN (needs a future approved live check;
  e.g., read-only `ioreg -l | grep IOUserClientCreator` while the camera is
  enumerated).

### Q1 conclusion

- **CONFIRMED statically:** `ptpcamerad` has a direct legacy USB interface
  COM path (`IOCreatePlugInInterfaceForService` + `IOUSBInterfaceStruct942`);
  `icdd` is **not** XPC-only — it has IOKit USB device/interface matching and
  an explicit `AppleUSBHostInterfaceUserClient` IOKit user-client entitlement
  (sandboxed).
- **NOT SUPPORTED:** "only `ptpcamerad` can hold USB; `icdd` only pokes it
  via Mach." `icdd` statically can itself be a USB host-interface user-client
  opener; it does not import `IOServiceOpen`/`IOCreatePlugInInterfaceForService`
  in its own symbol table, so the exact open call (if any) is via another
  path/framework (shared-cache `ImageCaptureDevices` has no IOKit imports,
  so it would have to be in `icdd` itself or a device helper).
- **UNKNOWN:** live camera-attached handle ownership / which daemon holds the
  interface when both run.

## Q2 — host-only live experiments (all numbers from the executed run)

Baseline (before any signal): `icdd` PID 48603 `S`
`/System/Library/Image Capture/Support/icdd`, lstart `Thu Dec 31 16:23:33
2026`; `ptpcamerad` PID 48604 `S` `/usr/libexec/ptpcamerad`, lstart
`Thu Dec 31 16:23:34 2026`; `launchctl list`: `48603 -9 com.apple.icdd`,
`48604 -9 com.apple.ptpcamerad`; `launchctl print`:
`icdd state=running runs=57 immediate reason=inefficient`,
`ptpcamerad state=running runs=22 immediate reason=ipc (mach)`.
Other camera-related daemons: `mscamerad-xpc` [2294], `photolibraryd`
[47815], `photoanalysisd` [60085], `cloudphotod` [47810], `cameracaptured`
[529] — unchanged across all windows.

| Test | Action | Result |
|---|---|---|
| **A** | `killall -CONT icdd` on running `icdd` | rc 0; same PID 48603, STAT `S` both before/after. `SIGCONT` on running `icdd` is harmless. |
| **B** | `killall -STOP icdd`, then **3.0 s with no further signals** (`killall -CONT` in `finally`) | Entered `T` in 2.5 ms; 21 samples over 3.040 s (effective ~145 ms cadence due to pgrep+ps per tick), **21/21 pids=[48603], 21/21 STAT `T`**; launchd `runs 57→57`; `launchctl list` PID 48603 unchanged; CONT rc 0 → same PID 48603 `S`. **KeepAlive did NOT respawn an exited=false stopped process.** Stopped window 3.084 s. |
| **C1** | STOP `icdd` (confirmed `T`), ONE `killall -KILL ptpcamerad`, then **no further ptp signals for 4.0 s** (80 samples, ~50 ms cadence) | Kill rc 0 at 0.023 s (old ptp 48604). **`ptpcamerad` respawned at t=1.1034 s: new PID 59750 `S`, lstart `Thu Dec 31 18:44:15 2026`, `runs 22→23`, `immediate reason=ipc (mach)`**, state running; present 58/80 samples, first 1.1034 s, last 3.9545 s, span 2.8511 s; `launchctl list` became `59750 -9`. `icdd` stayed 48603 `T` all 4 s; other daemons unchanged. CONT rc 0 → same 48603 `S`; ptp 59750 remained through 3.0 s post-CONT watch (21/21 samples). **One-shot KILL is not sufficient.** |
| **C2** | STOP `icdd` (confirmed `T`), thread sending `['/usr/bin/killall','-KILL','ptpcamerad']` every 0.2 s for 4.0 s (80 samples, ~50 ms cadence) | 19 loop calls: **1×rc=0** (killed 59750), **18×rc=1** (no match); all argv exactly `['/usr/bin/killall','-KILL','ptpcamerad']`. **0/80 samples with any ptp PID; distinct PIDs []; max span 0.0 s; `runs 23→23`; state at end `spawn scheduled`; launchctl list `- -9`.** `icdd` stayed 48603 `T` all 4 s; other daemons unchanged. After loop stop + CONT (rc 0, same 48603 `S`): ptp respawned cleanly as PID **60203** `S`, lstart `Thu Dec 31 18:44:25 2026`, `runs 24`, `immediate reason=ipc (mach)` (21/21 samples in 3.0 s post-CONT watch). **0.2 s ptp-only watch kept ptp absent for the whole window.** |
| **D1** | STOP `icdd` → verify `T` → single `killall -CONT icdd` | Entered `T` in 2.5 ms; CONT rc 0; same PID 48603 `S`; T window 10.7 ms (stop window 0.062 s). Clean. |
| **D2** | STOP `icdd` → verify `T` → ONE `launchctl kickstart -k gui/501/com.apple.icdd` | **FAILED: rc 150**, stderr `Could not kickstart service "com.apple.icdd": 150: Operation not permitted while System Integrity Protection is engaged`. Old PID 48603 stayed `T`; `runs 57→57`; no new PID. `finally` `killall -CONT icdd` rc 0 restored same 48603 `S`. (vA waited 13.176 s on the failed kickstart; vB fixed: stopped window 0.035 s.) |

C1 observation classification: **respawned**; distinct PID [59750]; runs delta +1;
`immediate reason = ipc (mach)`. C2: distinct PIDs []; runs delta 0; state
`spawn scheduled` at window end (a pending Mach demand; launchd did not
complete a spawn during the 4 s loop window).

Post-test final state: `icdd` 48603 `S`, `ptpcamerad` 60203 `S`, **no `T`
processes**, `launchctl list` `48603 -9 com.apple.icdd`, `60203 -9
com.apple.ptpcamerad`; `launchctl print icdd` state running, runs 57.

## Q3 — other processes / drivers

- **LaunchAgents/Daemons matching** `ptp|camera|photo|imagecapture|icdd|mscam`:
  `com.apple.icdd`, `com.apple.ptpcamerad`, `com.apple.cloudphotod`,
  `com.apple.photolibraryd`, `com.apple.photoanalysisd`,
  `com.apple.cameracaptured`, `com.apple.appleh13camerad`,
  `com.apple.appleh16camerad`. Only `icdd` and `ptpcamerad` plists reference
  the `icdd`/`ptpcamerad` Mach services. The `appleh13/16camerad` and
  `cameracaptured` jobs are LaunchDaemons in `_cmiodalassistants` with CMIO
  `LaunchEvents` (FaceTime camera — not USB PTP).
- **`mscamerad-xpc`**: XPC service inside `ImageCaptureCore.framework`
  (not a launchd job; `launchctl list` has no such label); DiskArbitration +
  XPC, no IOKit USB symbols, no camera TCC — **CONFIRMED not a PTP USB
  claimant statically**.
- **Running camera-related processes** (baseline): `mscamerad-xpc` 2294
  (lstart `Thu Dec 31 08:11:28 2026`), `photolibraryd` 47815 (`Wed Dec 23
  13:42:23`), `photoanalysisd` 60085 (`Thu Dec 17 16:38:31`), `cloudphotod`
  47810, `cameracaptured` 529. All unchanged through C1/C2.
- **`vmmap` (read-only) shows `ImageCaptureCore.framework` mapped in**:
  `mscamerad-xpc` 2294, `photoanalysisd` 60085, `photolibraryd` 47815,
  `Preview` 2264, `PhotosReliveWidget` 13372,
  `QLPreviewGenerationExtension` 42977. These are candidate Mach-demand
  clients; **the actual sender that respawned `ptpcamerad` in C1 is
  UNKNOWN** (could not be attributed without a Mach/XPC trace, which was not
  run). This confirms the class-level answer: **yes, a non-`icdd` process can
  trigger `ptpcamerad`**.
- **Kernel / DriverKit**: loaded (`kmutil showloaded`) USB stack is generic —
  `IOUSBHostFamily`, `IOUSBDeviceFamily`, `IOUSBMassStorageDriver`,
  `AppleUSBTDM` (562), `AppleUSBCDC`, etc.; **no PTP-named kext**.
  `/System/Library/Extensions` + `/System/Library/DriverExtensions` have no
  PTP/Image Capture kext; DriverKit dexts are `AppleUSBCHCOM/FTDI/PLCOM/
  Serial/SLCOM` (USB serial); camera kexts are `AppleH13/H16CameraInterface`
  (FaceTime). `systemextensionsctl list` shows only Tailscale network
  extension + Kandji ESF. Grep of kext Info.plists for `04cb` found nothing.
  → **no kernel/DriverKit PTP USB driver that claims the interface
  independently of user space** on this host; camera-attached IOKit matching
  not tested (camera absent).
- **Static negative scope**: "no other PTP daemon" is scoped to the exact
  LaunchAgents/Daemons, running-process, kext/dext and binary-symbol checks
  above; indirect/unlisted user-space clients (e.g., any app using
  `ImageCaptureCore`) were not exhaustively enumerated. The C1 Mach demand
  proves at least one such non-`icdd` client exists and ran; identity
  UNKNOWN.

## Q4 — transport unchanged + `retries=1` discussion

- **CONFIRMED YES**: the STOP design touches only host signal policy. All
  pinned transport/script/image hashes are unchanged (final table).
  `Link.reconnect()` (sidc-payload lines 2548–2575) still calls
  `_port_reset()` → `usb.core.find(VID, PID)` → `dev.reset()` →
  `time.sleep(RESET_SETTLE_S)` with `RESET_SETTLE_S = 0.75` (lines
  2614–2621, 2470); `PtpUsb()` factory and `_open()` are unchanged.
- **`retries=1` vs Sitting 1/2**: `RECONNECT_RETRIES = 3` (line 2468) is the
  `Link` default; smoke explicitly passes `retries=1` (smoke line 359).
  Sitting 1/2 logs show `attempt 1/3` and succeeded on attempt 1, so the
  retry budget was never exercised in the successful sittings. X131 failed
  on attempt 1/1. Keeping `retries=1` preserves the "at most one port
  reset / one factory / one session open" safety bound (no extra
  `dev.reset()` cycles); given the STOP design should remove the KeepAlive
  respawn storm and the ptp-only watch suppresses the C1 demand respawn,
  the collision cause is reduced without touching transport. **Recommend
  keeping transport and smoke `retries=1` untouched**; if a future
  camera-present test after the guard revision still shows a single-attempt
  EACCES from an unknown holder, that is a new finding for a separate
  decision, not a reason to pre-emptively add retries (each retry is another
  `dev.reset()`).

## Proposed host-guard revision (design only — NOT implemented tonight)

All references to guard/smoke line numbers are to the current pinned files
(`t489_usb_exclusivity_guard.py` `1376573b…`, `t489_ptp_smoke.py`
`a4ff8fc0…`).

### Lifecycle (`Suppressor` replacement / revision, host-only)

1. **Pre-entry checks (fail closed, before any signal or child spawn):**
   - Require exactly one `icdd` by `pgrep -x icdd`; read `ps -o stat= -p PID`.
     - `pgrep` fails / 0 or >1 PID → refuse rc 2 (nothing spawned; no signal).
     - **`STAT` already contains `T` → refuse rc 2** ("icdd already stopped
       before this guard; refusing to adopt/overwrite foreign STOP state").
     - `STAT` non-`T` → proceed.
   - Existing pre-spawn refusals (wrapper pin, console/log path checks, etc.,
     guard lines 267–313) stay **before** the STOP step so refusals never
     stop `icdd`.
2. **Entry:**
   - `killall -STOP icdd` once (not in a loop); verify within ≤1 s the
     **same** PID is in `T` and `pgrep -x icdd` == `[pid]`. If not verified:
     run `killall -CONT icdd`, refuse rc 2 (fail closed before spawn/USB).
   - `killall -KILL ptpcamerad` once at entry (best-effort; rc 0/1 both OK),
     **then start a `ptpcamerad`-only background `-KILL` watch thread** at
     interval **≤0.2 s** (0.1–0.2 s; 0.2 s was sufficient in C2). Every call
     is exactly `["/usr/bin/killall", "-KILL", "ptpcamerad"]` — **never
     `icdd`, never `-STOP`, never `-m`/`-9`/`sudo`, no other name**. Record
     rc 0/1 separately (`1` = already absent, normal); surface other rc as
     a warning. **(C1 data: one-shot alone is NOT enough — ptp respawned at
     1.10 s via `ipc (mach)` even with `icdd` STOPped.)**
   - Existing `settle_s` (guard 0.3 s sleep before spawning the child; smoke
     `DEFAULT_SETTLE_S = 0.3`, line 58, sleep at line 343) stays: with a
     0.2 s watch this covers at least one kill tick before the pre-link
     check/child spawn.
3. **Teardown (`stop()`):**
   - Must remain called on **every** guard exit. Current guard structure:
     child spawned with `start_new_session=True` (line 334); normal path
     `child.wait(timeout=...)` (337) then `return int(rc)` (347);
     `TimeoutExpired` → `_terminate_child_group` (SIGTERM 203, grace, SIGKILL
     214, reap 221) → `return 99` (344); `KeyboardInterrupt` → terminate
     group → `return 130`; other exception → terminate group → `return 98`;
     **`finally` lines 359–376 always calls `suppressor.stop()` (362/364)**.
     So keep CONT-after-child-reaped ordering: child group is dead/reaped
     before `stop()` runs; `icdd` stays STOPped until the wrapper child has
     fully exited.
   - New `stop()` semantics (idempotent): stop + join the ptp watch thread
     first, then unconditionally run **`killall -CONT icdd`**, verify the
     same PID is present and non-`T`; if not, print a loud `GUARD WARNING`
     with the manual rescue line. `__exit__` calls `stop()` (guard lines
     136–138); add an `atexit` fallback in the guard/smoke process that runs
     `killall -CONT icdd` (handles Python-level exits only, **not SIGKILL**).
4. **Smoke pre-link check must be revised (critical interaction):**
   - **Measured fact:** a STOPped `icdd` still matches `pgrep -x icdd` (Test
     B: 21/21 samples `pgrep` returned `[48603]` while `STAT=T`). The current
     `_default_daemon_check` (smoke lines 246–261) returns any name with
     `pgrep` rc 0, so with the new guard it would return `["icdd"]` and
     `run_smoke` would **refuse pre-link rc 1** (lines 344–349) even though
     the state is the intended controlled stop.
   - Proposed replacement default check (shared helper with the guard):
     - `icdd`: `pgrep -x icdd` must return **exactly one PID** and
       `ps -o stat= -p PID` must contain `T`. Any other result (0, >1,
       non-`T`) → busy/refuse.
     - `ptpcamerad`: `pgrep -x ptpcamerad` must return empty. Any PID →
       busy/refuse.
     - Any `pgrep`/`ps` exception/timeout → fail closed (existing `SMOKE
       FAIL` path).
     - Emit `SMOKE PRE-LINK DAEMONS QUIET` only when the above holds; keep
       the refusal line/format and the exact-`SMOKE PASS`/S0 gate contract
       (plan gate unchanged otherwise). Update the T-493 pre-link wording
       ("absent after SIGKILL settle") and its tests/plan SHAs in the future
       builder task.

### External SIGKILL edge case (top red flag) and rescue

- If the guard or smoke process itself is **SIGKILLed externally** (OOM,
  terminal close, user `kill -9`), Python `finally`/`atexit` never runs:
  **`icdd` remains in `T`**. Test B proves launchd `KeepAlive` does NOT
  respawn a stopped non-exited process, so `icdd` stays stopped (no crash,
  no camera write; host PTP access is blocked) until rescued.
- **Required outer-shell rule (document in plan/go):** immediately after the
  smoke/guard command returns — regardless of rc, without `set -e` — run
  `/usr/bin/killall -CONT icdd` on the very next line. Test A proves CONT on
  an already-running `icdd` is harmless (same PID, `S`).
- **Rescue if `icdd` is still `T` after CONT:**
  - **`launchctl kickstart -k gui/$(id -u)/com.apple.icdd` is NOT a usable
    rescue on this host** — measured rc **150** (`Operation not permitted
    while System Integrity Protection is engaged`), old PID untouched.
  - Fallback documented (not re-tested tonight; prior evidence): `killall
    -KILL icdd` → launchd `KeepAlive` respawns a fresh `icdd` (observed in
    T-493 live runs and the 16:23:33 respawn after X131). This would be a
    new explicit owner-approved emergency step if put into a plan; **do not
    silently include it in the automatic guard path**.
  - `launchctl help kickstart` text verified: `-k  Terminates the service if
    it is already running.`

### Edge cases

- **`icdd` replaced during session:** impossible while STOPped (it never
  exits; Test B 3.04 s, `runs` 57→57). Guard still checks exactly one PID
  at entry and after STOP; if the PID changes/duplicates mid-session, log
  and fail closed at the next gate. `stop()` verifies the restored PID is
  the same; mismatch → loud warning, manual rescue.
- **`killall -STOP icdd` fails/no process:** entry verification fails →
  `killall -CONT icdd` (harmless) and refuse rc 2 before spawn/USB.
- **`icdd` already `T` pre-start:** refuse rc 2; never stomp a pre-existing
  stopped state (could belong to an operator or earlier failed run).
- **`ptpcamerad` health:** never STOPped, so no stuck `T`. C1/C2 show it
  respawns cleanly on demand in `S` state (`ipc (mach)`) and keeps running
  after `icdd` CONT; leaving it killed at session end is fine (RunAtLoad
  false, on-demand only).
- **Camera-present demand:** C1 proves a non-`icdd` Mach demand respawns
  `ptpcamerad` even without a camera in ~1.1 s; with a camera attached,
  USB attach/enumeration may add demand (unknown). Hence the watch must run
  for the entire child lifetime, not just at entry; and pre-link check must
  be at the moment of USB touch (existing design, lines 343–351).
- **Ordering:** keep `_terminate_child_group` reap-before-`stop()`; do not
  move `CONT` earlier (would let `icdd` rescan while the wrapper still
  holds the USB handle).

## Statute check (unchanged)

- `.brn` ban / `BRN GUARD` card state rule: unchanged (no card-path logic in
  the design).
- No vendor ops `0x1021–0x1026`; no writes to `0x1027` window
  `[0x000,0x400)`: unchanged.
- Wrapper `R-RC1` / `R-WEDGE` and fail-closed `SESSION_APPROVED=False`:
  unchanged.
- Transport pins unchanged: wrapper `93afa3ba…`, driver `b8075dd1…`,
  sidc-payload `5cc2c9b5…`, sidc-write `136fb9a9…`; candidate `579872bb…`,
  stock `3c1c6629…`; no image/first-stage/NAND-header changes.
- Tonight: zero camera/USB contact, zero pinned-file edits, zero Linear
  writes, only allowlisted host signals on exact names, `icdd` verified
  running non-`T`, no `T` processes left.

## Reproduction / artifact provenance / validator-side notes

**Test script:** `tests/t497_host_icdd_stop_cont_test.py`

- **vA (full-suite run):** 38,804 B, SHA-256
  `62a8bd64b44bd469d02cc9dec18712ea32b8dc7734c2ff8709745caa854c609e`
  (saved copy `/tmp/t497_script_vA.py`).
  Command: `/usr/local/bin/python3 -B tests/t497_host_icdd_stop_cont_test.py`
  → **exit 1**, `T497 SUMMARY: 34 PASS, 3 FAIL`, `T497 MUTANTS: n/a`
  (no mutants in this script). Full stdout `/tmp/t497-host-test.log`;
  transcript temp `/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/
  t497-host-test-o1o9f746.log`.
  FAILs: (1) D2 kickstart rc 150; (2) D2 no fresh PID; (3) FINAL cumulative
  stopped 24.542 s > 20 s.
- **vB (final, D2-only recheck):** 39,393 B, SHA-256
  `bd5ff96b9b77b6892770756480fecb142eea7a76ceb6c7cbc269fe716809de4d`
  (only change vs vA: skip D2 PID waits when kickstart rc != 0, shorten
  success waits to 3 s/2 s, add `--only=` filter).
  Command: `/usr/local/bin/python3 -B tests/t497_host_icdd_stop_cont_test.py
  --only=D2` → **exit 1**, `T497 SUMMARY: 13 PASS, 2 FAIL`
  (the two SIP-refusal D2 checks), D2 stopped window **0.035 s**, FINAL
  budget check PASS. Output `/tmp/t497-d2-recheck.log`; transcript temp
  `/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/
  t497-host-test-8n3ra8lv.log`.
- Dry run (vA, `--dry-run`, before any real signal): 9 PASS / 0 FAIL, no
  STOP/KILL/kickstart; atexit `-CONT icdd` no-op only.

**Validator-side defects / disclosures (not target defects):**

1. **Stopped-time budget overshoot:** vA's D2 waited 8.07 s for a new PID and
   5.05 s for old-PID disappearance even after `kickstart` returned rc 150,
   leaving `icdd` STOPped for 13.176 s in D2. Cumulative stopped time
   = B 3.084 + C1 4.117 + C2 4.103 + D1 0.062 + D2 13.176 = **24.542 s**
   (owner target ~20 s); vB recheck adds 0.035 s → **24.577 s total across
   all runs**. The vB fix skips waits on nonzero kickstart; no further full
   rerun was done (to limit STOP exposure). `icdd` was restored `S` same PID
   in every case; no `T` left.
2. **Kickstart attempted twice** (vA full + vB D2-only), both rc 150 and
   no-ops; the owner asked for "ONE verified emergency-rescue test" — the
   second was solely to verify the vB wait fix.
3. **Test B cadence:** 21 samples / 3.040 s ≈ 145 ms effective (not ~100 ms)
   because each tick runs `pgrep` + `ps` + 0.1 s sleep; all 21 were `T`.
   C1/C2 achieved 80 samples / 4.0 s (~50 ms).
4. Script exit code 1 in both real runs is expected on this SIP-enabled host
   because D2's kickstart checks legitimately FAIL; the report grades D2 as
   a failed rescue path, not a script error.

## Final hash verification (before commit; all re-checked post-run)

| Path | SHA-256 |
|---|---|
| `scripts/patches/t489_usb_exclusivity_guard.py` | `1376573ba814dd8c2d671447aeba2caa57f90011e153a4a1b3cddca8d35f0811` |
| `scripts/patches/t489_ptp_smoke.py` | `a4ff8fc0c15dfc2642a6d56db0eefed18a90d46b7b1ead65a21385bfe5a57ff3` |
| `scripts/patches/t443_live_wrapper.py` | `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85` |
| `scripts/patches/t443_session_driver.py` | `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8` |
| `tools/h12/sidc-payload.py` | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` |
| `tools/h12/sidc-write.py` | `136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c` |
| `build/images/t482-v1v3-proving-signed.dat` | `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4` |
| `firmware/original/2.00/FPUPDATE.DAT` | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| `tests/t497_host_icdd_stop_cont_test.py` (vB) | `bd5ff96b9b77b6892770756480fecb142eea7a76ceb6c7cbc269fe716809de4d` (39,393 B) |

`git status` before commit: only the two new T-497 files (`tests/t497_host_
icdd_stop_cont_test.py`, this report). No `.pyc` produced (all runs with
`/usr/local/bin/python3 -B`, `sys.dont_write_bytecode=True`), no new files
in `research/sessions/logs/`. Final daemon state: `icdd` 48603 `S`,
`ptpcamerad` 60203 `S`, no `T` process.

## What would turn UNKNOWN into CONFIRMED

1. **Q1 live ownership:** future approved camera-attached read-only check of
   `ioreg -l | grep IOUserClientCreator` (and `IOUSBHostInterface` user
   clients) while camera is enumerated, with `icdd`/`ptpcamerad` running;
   determine whether `icdd` ever opens `AppleUSBHostInterfaceUserClient`.
2. **Q2/Q3 camera-present behavior:** with a live go, run the revised
   guard + smoke and record `ptpcamerad` respawn timing/PID and whether
   `dev.reset()`/`PtpUsb` hits EACCES; identify the non-`icdd` Mach demand
   sender (e.g., read-only `log`/Mach trace during C1) before assuming it
   disappears at the camera.
3. **Rescue route:** if an emergency `killall -KILL icdd` (KeepAlive respawn)
   is to be documented as the fallback, re-verify it in a bounded host test
   under a future owner-approved signal list (it was not allowed tonight).
