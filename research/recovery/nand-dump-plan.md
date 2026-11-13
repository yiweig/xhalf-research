# NAND readback plan — candidate restore baseline + earlier-stage artifact (H13)

**Purpose:** a concrete, owner-approvable procedure to capture a **verified, read-only
full image of the X half's NAND** before any firmware-modification experiment. The
image could serve two goals: (1) a **candidate restore baseline**, contingent
on a separately validated restore mechanism, and
(2) the **earlier-stage artifact** (U-Boot/env/header + anything outside the Linux
partition map) that the H12/H13 analysis is gated on (`research/recovery/cold-recovery-surface.md` §4–5).

**STATUS: PLAN ONLY. No device interaction has occurred or is authorized by this
document.** Per `AGENTS.md`, any on-device step needs explicit, separate owner
approval. This plan is the thing to approve (or amend) before anything is done.
Nothing here should be run until the owner signs off on a specific method.

---

## 0. Honest framing

I am not a hardware technician and this involves real, partly irreversible physical
risk (desoldering, ESD, mishandling). This plan ranks methods by risk and recommends
the least-invasive viable one, but the owner — or a professional they engage —
executes it and owns the risk decision. Several steps (especially chip-off) may
warrant a data-recovery/repair professional rather than a first attempt at home.

---

## 1. Objective & success criteria

A capture is **successful** only if all hold:
- **Complete:** the full raw NAND (all 512 MiB of data **plus OOB/spare**, see §2),
  not just the Linux-visible `mtd0–mtd6` (which is only ~127 MiB, §2).
- **Read-only:** no erase/program issued to the device at any point.
- **Verified:** two independent reads produce **identical** hashes (SHA-256), and the
  image's structure matches known facts — the `0x20000` (128 KiB) block size, and
  recognizable UBI (`UBI#`/`UBI!`) and FAT/U-Boot regions at the expected partition
  offsets from `linux-rootfs.md` §3.
- **Governed:** stored immutably with provenance (§6); `firmware/original/` untouched.

Non-goal (separate, higher-risk plan): writing the image **back** to un-brick. A read
alone is not a working safety net until a validated *restore* path exists (§8).

---

## 2. Target hardware — RESOLVED

| Property | Value | Source |
|---|---|---|
| Part | **Toshiba/Kioxia TC58NVG2S0H** (code `BA16`) | FCC photo `research/icatch/photo-inspection.md` §4 (CONFIRMED marking) |
| Type / capacity | Raw **SLC NAND, 4 Gbit = 512 MiB** | part-number family (`…NVG2…` = 4 Gbit) |
| Bus / voltage | x8, 3.3 V | TC58NVG2S0H datasheet family |
| Erase block | **128 KiB** (`0x20000`) | matches `linux-rootfs.md` §3 erasesize exactly |
| Page | 2 KiB data **+ spare/OOB** (ECC/bad-block markers live in OOB) | datasheet family |
| Package | typically **TSOP-48** (leaded, ~0.5 mm pitch) | part family |

**Key finding driving the plan:** the documented Linux partition map (`mtd0–mtd6`)
sums to **127.4 MiB — only ~25% of the 512 MiB chip.** The remaining ~385 MiB is
outside the Linux-visible map (candidate: ThreadX-core storage, factory/calibration
areas, BootROM-managed or reserved regions). **Therefore a full raw dump is
mandatory** — a logical `mtd`-only dump (method B) would miss three-quarters of the
device, including potentially the earlier-stage/boot content this is all for.

**Verify before buying tooling:** confirm the exact `TC58NVG2S0H` suffix against the
Toshiba/Kioxia datasheet for page/OOB size and package, and confirm the package from
the board photos. (Zero-device; I can do this — §10.)

---

## 3. Methods compared

| # | Method | Fidelity | Works on a *bricked* device? | Brick risk from the capture itself | Main prerequisites |
|---|---|---|---|---|---|
| **A** | **U-Boot serial console over UART** (`nand read`/`nand dump` to a host via Y-modem/TFTP) | Logical (per-U-Boot view; may or may not expose full chip + OOB) | No — needs U-Boot still working | Low (read-only cmds); risk is only accidental typo of a write cmd | Find/solder UART TX/RX/GND test points; U-Boot console not password-locked; a USB-UART 3.3 V adapter |
| **B** | **In-system from booted Linux** (`nanddump -o /dev/mtdN`, or `cat /dev/mtdN`) | Logical, **Linux `mtd` only → ~127 MiB, misses ~385 MiB** | No — needs the device to boot into Linux | Low (read-only mtd reads) | A root shell on the connectivity Linux (UART login, or the IPC root-shell channel we mapped, or a debug/test entry); a way off-box for ~127 MiB |
| **C** | **Chip-off + external programmer** (desolder TSOP-48, read in a socket) | **Full raw 512 MiB + OOB** — the complete, firmware-independent image | **Yes** — reads silicon directly | Highest: desolder/reflow can damage pads/chip; reinstall needed afterward | Hot-air/desolder skill (or a pro); a programmer supporting `TC58NVG2S0H` + TSOP-48 socket/adapter; reball/reflow supplies |
| **D** | **iCatch USB ISP** (`FRM.exe` family, T-066 Gate C) read mode | Unknown; depends on tool/protocol | Possibly (if mask-ROM USB download is reachable) | Medium: a mostly-write tool; accidental write/erase risk; protocol unverified | Obtain the tool (owner); **static analysis of its protocol first** (offline, I can help); separate approval |

---

## 4. Recommended sequence

The ideal safety net is a **full raw image (method C-grade fidelity) captured while
the device is healthy.** Because C is the most invasive, the pragmatic path is:

1. **Phase 0 — zero-device prep (no approval needed):** confirm chip geometry/package
   from the datasheet + board photos; attempt to **locate UART test points** from the
   FCC internal photos (silkscreen/pad patterns); draft the exact command transcripts
   for whichever method is chosen so nothing is improvised live. (§10.)
2. **Phase 1 — non-invasive logical capture (approve first):** if UART→U-Boot (A) or a
   Linux shell (B) is reachable, take a **logical dump now** as an *interim* partial
   evidence capture and an immediate analysis win (it would hand us U-Boot env + the Linux
   partitions). Clearly label it partial (~127 MiB / per-U-Boot view).
3. **Phase 2 — full raw capture (separate approval):** plan method **C** (chip-off) —
   or a professional service — for the complete 512 MiB + OOB image. This is the only
   method that (a) captures the ~385 MiB outside the Linux map and (b) would also work
   if the device were already bricked. Recommended to do this **before** any write
   experiment, while the device is known-good.

Rationale: Phase 1 is cheap and low-risk and may fully satisfy the *analysis* need
(U-Boot/env). Phase 2 could provide a more complete restore baseline, **not a guaranteed recovery procedure**, and it is the only route
that is firmware-independent — but it carries the real hardware risk, so it is gated
and may belong with a professional.

---

## 5. Verification & integrity (every capture)

- **Re-read twice** with the same method; `sha256sum` both; they must match bit-for-bit
  before the image is trusted. A single read can carry undetected bit errors.
- **Structure sanity check** (read-only, offline, I can run): locate `UBI#`/`UBI!`
  superblocks and the FAT/U-Boot signatures; confirm they fall on `0x20000` block
  boundaries and that region sizes line up with `linux-rootfs.md` §3.
- **Preserve OOB** for method C (ECC + bad-block markers live there) — a data-only dump
  cannot reconstruct a writable image faithfully.
- Record the tool, version, exact command, adapter, and any bad-block report.

---

## 6. Storage & governance

- Store under a **new** path, e.g. `firmware/nand-dump/2.00/`, **never** in
  `firmware/original/` (immutable per `AGENTS.md`). Treat the dump as a new
  owner-supplied artifact.
- Commit **SHA-256 + capture metadata** (method, tool/version, date, chip ID,
  bad-block map); the raw image itself is large and likely `.gitignore`d like the
  other extracted slices — confirm with the owner.
- The dump is sensitive (may hold device-unique IDs, keys, Wi-Fi/BT credentials,
  calibration). Do **not** upload it anywhere or send it to any external service.

---

## 7. Risk register

| Risk | Methods | Mitigation |
|---|---|---|
| Accidental erase/program (write) | A (typo), D (write-capable tool) | Pre-write exact read-only transcripts; never issue `nand erase/write`; for D, analyze protocol statically first and prefer a read-only mode |
| Physical damage (pads, chip, board) | C | Professional reflow or data-recovery service; practice on scrap; proper hot-air profile |
| ESD damage | all (esp. C) | Wrist strap, mat, grounded iron |
| Incomplete image (missed OOB / missed ~385 MiB) | A, B | Prefer C for the authoritative image; treat A/B as partial |
| Undetected read bit-errors | all | Dual-read hash match (§5) |
| Power loss mid-operation | all | Nominally read-only work can still be disrupted or cause tool/device problems; stop and reassess |
| Capturing a device that is already subtly modified | all | Capture **before** any experiment, while known-good |
| Data exposure (secrets in dump) | all | Local-only handling (§6) |

---

## 8. The restore caveat — read ≠ un-brick

A read-only dump is the *baseline*; it does not by itself un-brick anything. A usable
safety net also needs a **validated way to write the image back** (U-Boot `nand write`,
the programmer's program mode, or the USB ISP write path). Writing is inherently
**higher-risk and must be its own separately-approved plan**, ideally rehearsed on the
captured image / a scrap chip first. This document deliberately scopes **capture only**,
per the owner's request; the restore plan is the natural follow-up once a capture
method is chosen.

---

## 9. Owner approval ask (scoped)

To proceed past Phase 0, the owner would approve a **specific** item:
- [ ] **Method** (A / B / C / D) for the first capture.
- [ ] **Who executes** (owner / a professional service).
- [ ] **Interim partial dump (Phase 1) acceptable?** yes / no.
- [ ] **Acknowledge** this is device interaction outside the standing read-only-static
  authorization, with the §7 risks.
- [ ] **Tooling budget** (UART adapter ~trivial; NAND programmer + TSOP-48 adapter;
  or a data-recovery service quote).

No capture begins until one method row is approved.

---

## 10. What I can do right now with **zero** device interaction

1. **Locate candidate UART test points** from the FCC internal photos we already hold
   (`hardware/fcc-filings/`, `research/icatch/pages|crops`) — look for a 3–4 pad
   cluster / `RX`/`TX`/`GND` silkscreen near the SoC. Lowers method-A effort.
2. **Confirm `TC58NVG2S0H` geometry** (exact page+OOB, package) against the datasheet
   family, and finalize the expected raw dump size and a programmer compatibility list.
3. **Pre-write the exact command transcripts** for A and B (read-only only), so the
   live session is copy-paste, not improvised.
4. **Prepare the offline verification script** (§5 structure check) so a dump can be
   validated the moment it exists.

These four are static/documentary and within the current authorization. Say the word
and I'll start with (1) and (2).
