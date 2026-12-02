# The one-go live session plan — APPROVED 2026-12-02, NOT YET RUN (T-287)

**Status:** prepared per the owner's 2026-12-02 direction ("Prepare (do not run) — ONE live
session… Bring me the plan with pre-declared outcomes for one go"); **the one-go APPROVED
the same day** (Linear T-287). Nothing has run: the session starts when the owner signals
the camera is up with the exclusivity preconditions done. The camera is stock; nothing is
armed. **Zero card pops throughout** — every armed round uses the zero-pop trigger
(T-280 → T-281 → T-282 → T-283, formally validated by T-286: one ordinary `0x1008`
GetObjectInfo on a JPG fires an armed k=1 slot with n==2; live-proven 25/25).

**The session, in one line:** 64 read-only `0x1027` Sends (the COLDDATA backup, no
arming) → ~6 armed rounds reading `[0x3F006000, 0x3F006800)` (B2') → 1 armed round reading
`[0x3F00C518, 0x3F00C53C)` (the T-284 second-snapshot source) → ~4 armed rounds reading
`[0x3F0001E0, 0x3F000674)` (B1). Reads only; the sole transient state is the armed k=1
slot, restored and verified every round. ~11 armed rounds + 64 Sends, minutes.

## Preconditions (owner, at session time)

1. **Exclusivity (load-bearing):** quit Image Capture and Photos; stop the image-capture
   daemon (`SIGTERM icdd`; SIP blocks `launchctl bootout`; verify clientless idle). Any
   client's file open fires an armed k=1 slot.
2. Optionally, while the camera is in hand: the T-237 carry glance (UISETUPO.BIN — date
   format MDY, world-clock zones, TV-out NTSC, sound 3, auto-off 2).
3. Live driving: `.venv/bin/python -u -I` (pyusb); the tool `tools/h12/sidc-payload.py`
   @ SHA-256 `6e690fa431f1d585…794e0`; the driver `scripts/disassembly/t287_live_session.py`
   (the §40 pattern: the tool's own validated functions only), battery-gated before the
   session; its `--plan` dry run prints every command for the record — the go covers exactly
   that printout.
4. Camera stock at start; nothing armed between items; camera stock and verified-restored
   at end; the runbook §42 records the session.

## Global standing rules

- **The drain rule (the owner's T-279 hypothesis):** every op with a data phase is fully
   drained and verified before the next command; the first use of any data-phase op runs
   solo; no pipelining; no unverified repeats.
- **No blind retries on any stall:** stop → record → the owner decides.
- **The zero-pop round contract:** n==2 on every trigger (T-283, validated by T-286;
  live-confirmed 25/25); any n≠2 → abort the remaining armed rounds, restore, verify, record.
- **The strict free-head check (T-286 §10, implemented at the driver level — no tool
  change):** every armed round's P0 does one read-only `0x1027` read of `0x123A` and
  requires `saved_r1 == free_head`; a mismatch aborts attribution even when n==2.
- Any slot-restore verification failure → abort.

## Item 1 — FIRST: the COLDDATA backup (read-only vendor protocol; no armed window)

64 read-only `0x1027` Sends, offsets `0x000, 0x010, …, 0x3F0` (16 bytes each) → the
0x400-byte CalibData record (the RAM copy of `A:\RO_RES\COLDDATA.BIN` at `0x40E4DF02`;
T-211/T-212/T-213; the record = window offsets `0x000..0x3FF` per T-216). Send #1 runs
solo — fully received and verified sane — before #2; then the remaining 63 at the same
pacing. Saved as `research/captures/colddata-backup-2026-12-02.bin` + SHA-256.
**Pre-declared PASS:** 64/64 fully-drained cycles; the assembled record is exactly 0x400
bytes; the T-211 checks hold — size == 0x400; the halfwords +4/+6/+8 == 2/0/6; the u16 at
+0x3FE == the mod-256 byte sum of bytes `0..0x3FD` (computed per T-211 §7's `clbt_sum`).
**Partial outcome (honest):** differing stamps/checksum → record the exact diff (T-211
§3.1's "version stamp" case); the backup is still the backup. **Abort:** any Send errors
or stalls → stop the whole session (before any armed round), record, camera stock.

## Item 2 — B2' (armed zero-pop rounds; the mode-2 bounded read, ≤0x160-byte chunks)

Read `[0x3F006000, 0x3F006800)` — 0x800 bytes in 6 chunks: the reset builder's 16 entries
at `0x3F006000..0x3F006040` (expected `0x00005615` each — 64 KB large pages, **base PA 0**,
the boot-ROM window; T-267 §3 validated, which corrected T-249 §7.4) + the gap
`0x3F006040..0x3F006400` (bonus observation) + the live L2 at `0x3F006400..0x3F006800`
(all 256 entries; L2[0] = the known 64 KB large page at PA `0x3F000000`; the
short-descriptor format's 16-slot replication makes entries 0..15 a self-check; T-285's
single-best experiment — L2[1..15] — rides this read). Saved as
`research/captures/b2p-window-tables-2026-12-02.bin` + SHA-256.
**Pre-declared questions (the owner's spec):** (a) the 16 entries — intact / mutated /
other, their first live observation; (b) decoded level-aware offline after the capture:
**does ANY live-L2 entry map a PA outside `0x3F000000..0x3F00FFFF` — PA 0 in particular?**
**Pre-declared H13 outcome:** (a) intact AND (b) no out-of-window mapping → the F99
answer extends through the second level of the live table and the reset builder's PA-0
table is confirmed still resident (the precondition of the owner's future C' decision).
Any other result is recorded as the C' input either way. **Abort:** any round-contract
failure → restore, stop the session, record.

## Item 2b — the `0x3F00C518` read (one armed round; T-284's second snapshot source)

Read `[0x3F00C518, 0x3F00C53C)` — 0x24 bytes: the source of the loader's pre-copy snapshot
(the 0x24 bytes it saves to `0x40000E80`; no writer in either held slice — the trail exits
at an unheld stage). The read characterizes it; it does NOT by itself decide F100's
measured-boot attribution (that discriminator — the loader's snapshot at `0x40000C80` —
needs a new owner-gated payload variant and is NOT this session).

## Item 3 — B1 (armed zero-pop rounds; the mode-2 resident-block read)

Read `[0x3F0001E0, 0x3F000674)` — the resident block's tail (0x494 bytes, 4 chunks),
completing the whole-block residency measurement (the head `[0, 0x80)` is the IPC mailbox
overlay per F100/T-284; `[0x80, 0x1E0)` measured F92/F97). Expected content (recorded
honestly either way): mostly zero with the DRAMPAR3V header words near `0x3F000488/484`
(T-267's content table) — presence or absence both recorded as the tail's first direct
measurement. Saved as `research/captures/b1-block-tail-2026-12-02.bin` + SHA-256.

## NOT in this session

- **B3** (memory-controller register reads) — deprioritized by the owner (device-memory
  side effects; unimplemented-address bus hangs; the DRAM parameters are already in the
  container's DRAMPAR3V table).
- **C'** (the one-shot PA-0 read via `L1[0] = 0x3F006001`) — a FUTURE owner decision
  waiting on B2' data; writes the live page table; nothing here designs or runs it.
- Any payload/hook beyond the standing validated read primitives; any write anywhere (the
  sole transient state is the armed k=1 slot, restored and verified every round).
