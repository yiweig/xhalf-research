# Owner direction — H12 and H13 decoupled; volatile execution is the primary line

**Date:** 2026-11-16. **Author:** owner. **Type:** priority direction for the research lead.
**Status:** operative on merge. This memo changes **priority only, not permissions.** T-056 (STOP on
untargeted APP/UPD static disassembly) stays in force; every physical / on-device experiment remains
behind the explicit owner-approval gates in `AGENTS.md`. Nothing here authorizes a device, USB, UART,
card, NAND or flash operation, a new extraction, or a modified-firmware build. No Notion promotion is
implied; the lead assigns canonical task IDs.

## Decision

H12 (volatile RAM-only execution) and H13 (independent cold recovery) are **independent objectives
with independent priority.** H13 is no longer a prerequisite for advancing H12. If safe or independent
recovery cannot be established, H12 work still proceeds.

- **H12 is the primary line.**
- **H13 is an opportunistic, parallel track** — pursue only if an artifact, document, or approved
  observation appears (unchanged from T-097 / T-102); do not spend primary effort manufacturing it.
- Neither gates the other. The `AGENTS.md` mission and north-star wording are updated to match.

**Safety note that survives the decoupling.** Volatile != reversible != harmless != recoverable
(T-101). The mapped execution routes carry persistent-write hazards independent of whether they
execute: SD-auto's default `.brn` ISP flash and fixed `dst=0x40000000`; the calibration entry's
unconditional `COLDDATA.BIN` save; gate / SoC-register writes with UNKNOWN survival. Deprioritizing
H13 as a research goal does **not** make a first on-device H12 test safe by construction; it means
recovery independence is no longer a blocker to *investigating* execution.

## Reprioritized queue — H12 first

### Offline, now (no new risk; approved 2.00 slices + already-unpacked rootfs only)

1. **`AbilityWiFi` host-ingress analysis** — the continuation of the AMPFS result (T-125 / T-128).
   Question: can any host-reachable command surface (PTP-IP / HTTP upload; strings `camera.uploadFile`,
   `Content-Length:`, `PTPIP`) reach a `/media/disk*` write or the AMPFS `op 12` write-request path?
   Input: the already-unpacked SquashFS rootfs (`AbilityWiFi`, `libipc_core.so`, `algd`), strings /
   offline-disasm only, nothing executed. Stays clear of T-056 (Linux userspace, not ThreadX). This is
   the single best untouched H12 ingress lead.
2. **USB bulk-OUT endpoint-binding experiment** — route-selection A11 / A12, "never attempted, only
   bounded." Resolve the personality-4 endpoint set from `0x401E06CC` (callback registration),
   `0x401DFE4C` / `0x401DFE88` (core init) and the `USBUVC15.BIN` / `USBHIDE.TXT` descriptor blobs; state
   which endpoint number / direction `halusbBulkDataRx 0x40056798` drains. Offline; closes the USB
   route's first unresolved edge.
3. **Destination I-cache coherency (`0xB34`)** — the shared execution precondition (route-selection
   A6). Pursue **only** if addressable within the existing approved-slice scope without reopening
   untargeted static disassembly; otherwise it waits for runtime observation. Do not let it reopen the
   T-056 line.

Run at most two investigators + a validator, per `AGENTS.md`. Independently validate consequential H12
edges before promotion, as usual.

### Physical, later (owner-gated; decoupling reorders this list)

- **UART console rises to the top physical priority.** For H12, live observation / interaction during a
  RAM-execution attempt is the most direct instrument and the thing that resolves the runtime-dependent
  UNKNOWNs. Teardown + scope of candidate test points on the owner's own unit; separate approval.
- **NAND dump (T-126) is demoted for H12.** Its headline value was H13 / earlier-stage. Keep a one-time
  read-only baseline dump available as optional un-brick insurance before any on-device test — **not**
  as H13 work, and not a guaranteed recovery net (T-126's own caveat: mtd0-mtd3 cannot contain the
  ThreadX store). Owner's call, not a gate.
- **Route choice for a first on-device H12 test:** prefer the lowest-persistent-write route — USB with a
  host-chosen destination != `0x40000000` (avoids the gate write and the default flash attempt).
  SD-auto is disfavored (unavoidable `.brn` flash, fixed destination).

## What does not change

- T-056 STOP on untargeted APP / UPD static disassembly.
- Every on-device / physical / extraction approval gate in `AGENTS.md`.
- The AMPFS, NAND-spec and persistent-modification findings stand as graded; only their relative
  priority shifts toward the H12 line.
- H13's existing records (T-126, the boot-reversibility / recovery memos) remain valid as an
  opportunistic track.
