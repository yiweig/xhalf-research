# The first hardware session — the H12 runbook

**Authored 2026-11-23 by the research lead.** This runbook operationalizes the
hardware-session approval recorded on the H12 Linear issue (XHF-357-era
conversation): *"i can approve anything that needs a camera hooked up to the
computer, i agree that it's time to connect the camera and try things."*

Every parameter and command below is drawn from a **validated** code-level
finding (independently re-derived by a second analyst before recording). The
citations like (F62, T-203) are the audit trail; you can ignore them.

---

## What this session is — and is not

**IS:** a step-by-step, observe-first sequence with the camera connected to
your computer. Phases 0–2 are passive watching or **fully reversible**
runtime changes. Phase 3 writes two small persistent bits (in the camera's
battery-backed clock chip — the same storage the camera's own settings use)
**and includes the exact restore commands.**

**IS NOT:** firmware flashing. We never write the camera's firmware or
system files. The only storage activity is one command (`sys 37 4`) asking
the camera to **save its own config file** through its own settings
mechanism — restorable with `sys 37 0`. The actual "send executable bytes"
step (Phase 4) is deliberately **excluded** from this session; it gets its
own explicit go-ahead after these results.

## Equipment

- The camera, charged; its USB cable; a computer.
- **Captures:** Wireshark + USBPcap (Windows), or `sudo modprobe usbmon`
  then Wireshark (Linux). Start the capture BEFORE each test.
- **The sender tool:** `tools/h12/euc-send.py` in this repository. Needs
  `pip install pyusb` (and a libusb backend). Always do a `--dry-run` first.
- **Optional, gold-standard:** a 3.3 V USB-serial adapter wired to the
  camera's UART pads. This makes the camera's shell fully visible (the
  `cmd>` prompt). Not required for Phases 0–3, but it turns the blind USB
  lane into a read-everything console.

## Background in one paragraph

The camera has a hidden debug shell reachable from the host over USB through
a special vendor channel (the "EUC" lane). One shell command (`sys 4`)
switches its USB system into a "loader" personality — the mode in which the
camera will accept and run bytes a host sends. Two other commands write a
persistent flag so that **on the next power-on, with the cable attached, the
camera enters that loader mode by itself** — nobody has to type anything at
the right moment. Everything in this session tests that chain live, one link
at a time, cheapest and safest first.

---

## Phase 0 — passive watching (no commands; nothing can go wrong)

Start the USB capture, then:

**Test 0A — the normal boot.** Power the camera ON with **no cable
attached**, let it fully start, **then** plug the cable in. Watch the
capture: the camera should enumerate (descriptors, VID:PID, interfaces).
**Write down the VID:PID** — the tool needs it. This is your baseline.

**Test 0B — the cable-at-power-on arm.** With the capture running and the
cable **still attached**, power the camera OFF, then ON again (cable
attached at the power-on instant). Watch: **does the camera enumerate at
all?**

- The code map predicts: **probably not** — this boot arm has no identified
  way to start its USB stack by itself (F65/F66).
- It stays dark → the map's boot-arm model is confirmed live (F62/F71).
- It **does** enumerate → something exists that we never found statically.
  Stop and report; that is a new finding either way.

Save both captures.

## Phase 1 — the EUC lane test (reversible)

The camera is in Test 0A's state (normal mode, cable in, enumerated).

```
python3 tools/h12/euc-send.py --cmd "sys 4" --dry-run        # inspect first
python3 tools/h12/euc-send.py --vid 0xNNNN --pid 0xNNNN --cmd "sys 4"
```

`sys 4` asks the camera to switch to the loader personality. Watch the
capture for ~10 seconds:

- **The device detaches and re-enumerates with different descriptors
  (possibly a different VID:PID)** → the EUC lane works AND the loader mode
  is live. This is the biggest single confirmation: the host → shell →
  loader chain, end to end (F63).
- **Nothing visible** → the lane or the mode entry needs a runtime state we
  have not reached yet (the known residuals: the UVC/HID selector byte, the
  current USB target — T-148 §5). Report it; informative either way.

Reversible: power-cycle; the camera returns to its normal mode. Nothing
persistent was written.

## Phase 2 — reads (no persistent writes)

- **With the UART attached:** you will see the `cmd>` prompt. Run
  `rtcreg` (no arguments) — it dumps **all** the clock-chip registers.
  **Write down the values of registers 0x10–0x15** (the persistent config
  record). `rtcreg 0` should show `0x0D` — the "write-enabled" state the map
  predicts (T-191). You now have everything needed for a fully-informed
  Phase 3.
- **USB-only:** reads execute but their text goes to the camera's console,
  so you cannot see them. Note this and continue; Phase 3 has a
  default-assumption path plus the retry.

## Phase 3 — the pre-arm test (the decisive one)

This is the payoff test: it arms the persistent loader flag and the boot-bit
D, power-cycles, and watches which way the camera boots. Keep the capture
running the whole time.

```
# 1. arm the loader-mode flag (the camera saves its own config file)
python3 tools/h12/euc-send.py --vid … --pid … --cmd "sys 37 4"

# 2. set the D bit (register 0x11, bit 3)
python3 tools/h12/euc-send.py --vid … --pid … --cmd "rtcreg 0x11 8"

# 3. fix the record's checksum byte
#    with the Phase-2 dump:  --sum 0x<10> 0x<11now> 0x<12> 0x<13>  → then send that value
#    USB-only, factory-default assumption (bytes 0x10/0x12/0x13 = 0):
python3 tools/h12/euc-send.py --sum 0 8 0 0        # prints 0x08
python3 tools/h12/euc-send.py --vid … --pid … --cmd "rtcreg 0x15 8"

# 4. keep the cable attached and power-cycle the camera. Watch the capture.
```

**Outcomes:**

- **A — the camera enumerates in a NEW mode (the loader descriptors
  appear)** → the entire pre-armed route is confirmed live: the camera read
  its persistent flags at boot, entered the loader mode, and started its
  USB stack **by itself** (F67/F70/F71/F72, end to end). Everything except
  the final byte-transfer step is now demonstrated on hardware.
- **B — the camera enumerates in its NORMAL mode** → the boot landed in the
  full-app arm, but the auto-trigger's gate did not pass. Most likely the
  checksum step (use the UART to see the real record) or the D bit did not
  land as modeled. Report; each sub-case is distinguishable with the UART.
- **C — the camera stays DARK on USB** → the mount arm ran; the D write did
  not take the way we modeled. Per the map's gate recipe (T-191), retry
  once with the gate pre-set: send `rtcreg 0 0x0d` (the write-enable state)
  **before** step 2, then repeat steps 2–4.

**Restore (do this after the observation, whatever the outcome):**

```
--cmd "rtcreg 0x11 0"      # clear the D bit (the camera's own firmware also leaves it 0)
--sum 0x<10> 0 0x<12> 0x<13>  →  --cmd "rtcreg 0x15 <that value>"
--cmd "sys 37 0"           # clear the loader flag
```

Power-cycle and confirm the camera behaves exactly as it did in Test 0A/0B.
If anything ever looks wrong: `rtcreg 0 0x0d` + the three restores above
return the record to its factory zeros.

## What each outcome means

| Test | Outcome | Meaning |
|---|---|---|
| 0A | enumerates normally | the baseline USB mode works |
| 0B | dark | the boot-arm model confirmed live |
| 0B | enumerates | **new** — an unknown attach path exists |
| 1A | re-enumerates in loader mode | the EUC lane + loader live (route 2A) |
| 1A | nothing | a runtime gate we listed as residual — report |
| 3 | A (loader mode appears) | **the pre-armed route confirmed end-to-end** |
| 3 | B (normal mode) | gate mismatch — the record values need the UART |
| 3 | C (dark) | the D write needs the gate recipe — retry once as written |

## Not in this session (deliberately)

- **Phase 4 — sending actual executable bytes** through the loader: its own
  explicit go after these results.
- **The storage-strap read:** needs the debug/JTAG interface, not USB.
- **The Linux-side checks** (`/dev/icatmem` etc.): need a route into the
  camera's Linux side (e.g. its WiFi); a separate session.
- **The pre-UPD boot-ROM artifact:** the one missing piece of early code;
  a dump of it would close the I-cache question (F64's boundary).

## Reporting back

Keep the capture files locally (do not commit them). Note the outcomes per
test (0A / 0B / 1A / 3: A, B, or C) plus the VID:PID you saw and any
descriptor changes. **Nothing in this session can brick the camera** — no
firmware or system files are touched, and every persistent change has its
restore commands above. Every outcome, including the negative ones, closes
a named open question in the map.
