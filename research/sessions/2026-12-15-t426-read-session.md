# The T-426 read sitting — the round report (2026-12-15)

**The go:** the owner's fresh go (2026-12-14), pinned per phase — the §5 sweep (the payload
`468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f` 456 B + the driver
`753daba43e059b12928e45ce915258e4feb9dfd3bbb959b341c7e6bceecf0522`) and the go/no-go (the
payload `79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2` + the driver
`453f54a347252090b5c22c6ff5e29bd9069e6a312fd0cc1479b296a47478604f` @ `e034d83`); the host
timeout 3600 s; the session card @ `dc520e6` (the critic's fix sign-off `fdee182`, the lead's
F1–F3 applied).

**The composed per-phase procedure (the critic's F2 spec — the leg composition no pinned
driver's `--run` delivers alone):** `scripts/patches/t426_session_compose.py` `721f9103…` @
`91f576d` — the R0 gate + the GONOGO/DOUBLEREAD legs, import-only over the pinned T-422
machinery (`run_one_round`/`guard`/`jpg_handle`/`make_table`), every camera byte through the
validated path; self-test 14/14 with the one-slot-corruption and wrong-size-capture mutants
biting; the offline round sims through the REAL `run_one_round` before any live leg.

**The day-of:** the owner's ready + the attestation recorded in the logs verbatim (the stock
`FPUPDATE.DAT` `3c1c6629…5d68` on the card through the session; no `.brn`/`firmware*` of any
name; `EnablePTPAP.txt` at the root; primed on the same power-on; never powered off; the
owner at the camera).

## The legs

| Leg | Result | The record |
|---|---|---|
| **R0 — the executable gate** | **PASS — 124/124 live == held** | two rounds (352 B + 144 B, images 368 B, status 1, count 352/144, restore PASS, 33/25 ms); every window slot reads `0x<idx>1D406` exactly as held (`l1-map-complete.json` sha `a3a49196…`). **The validator's C3 premise (live==held before the sweep) established live, first time.** |
| **The §5 sweep** | **ABORTED at round 1 — HOST-SIDE, nothing armed** | the split-REQ write path's **2-word `write16`** (the HDR's 8 B tail) vs the real link library's **4-word assert** (`tools/h12/sidc-write.py:89`, its only write primitive). The crash landed after the code-image write+readback (29 blocks at INST_OFF) and **before any pop/arm/trigger — the hook untouched this round** (its last verified state: the R0-2 restore PASS). Failure X123. |
| **Rfinal** | N/A — not reached (hit-dependent; the sweep never scanned) | — |
| **RESTORE** | satisfied per round | `hook_restore: PASS` on all four completed rounds |
| **GONOGO** | **COMPLETE — the clean triple** | 21 B captured: gate `0x40E48C2C`=0 · result `0x40E48C30`=0 · blob-A `0x40E48D20`=0 · state `0x40E48D58`=0 · mailbox `0x5FC04000`=`0x624A0901` (**≠ 0x308, no B marker**) · blob-B `0x5FC041B0`=`0x2692D091` |
| **DOUBLEREAD** | **COMPLETE — byte-identical** | the repeat captured the same 21 B (sha `8d931ebefa759140…` both rounds, 31 ms apart) — the values stable |

The GONOGO leg ran at the owner's explicit direction after the sweep's host-side abort,
per the critic's F2(c) abort handling (the hook verified restored + the camera responsive —
both held; the ~4.7 min gap between the abort and the leg passed with the camera responsive
at the reconnect).

## The go/no-go verdict — the pre-declared interpretation table applied

**The clean triple (gate==0, result==0, no B marker) ⇒ the NORMAL path ran — the static
`ACTLR=0x6040` chain (SMP=1) holds ⇒ GO on the SMP axis**, under the card's named bound:
**"GO = no evidence of SMP-off"** (a missed restore-B marker could read as NORMAL; a false
GO would make the eventual swap *refuse* at its verify, never make it unsafe). The non-marker
raw values are recorded above without over-interpretation (the blob-A field 0 and the
mailbox's non-marker value are both consistent with the restore paths never running).

## The outcome grades

- **The go/no-go (the SMP question): ANSWERED — GO.**
- **The scan (the key's residency): INCONCLUSIVE — the sweep never ran** (the X123
  host-side abort at round 1; incomplete coverage = never negative per the pre-declared
  discipline). The residency question stays open pending the fixed driver's fresh-go sitting.
- **The R0 gate: PASS** — the first live confirmation of the whole window's L1 state == held
  (a scan fact the swap design reuses; per-boot-volatile, re-verified in-session per the
  card's E1 operative wording).

## The post-sitting state

Nothing armed at any point past a verified restore; every completed round's hook restore
read-back PASS. The owner powers the camera off at the sitting's close (instructed with this
report) and removes the stock `FPUPDATE.DAT` after the power-off per the standing procedure.
The drivers' pins unchanged: the sweep pair `468c6a1b…`/`753daba4…` (the crash was host-side;
the payload never reached a trigger), the go/no-go pair `79f8e71d…`/`453f54a3…` @ `e034d83`
(used, clean, both rounds restore-verified).

## The next chain (offline; Tier 0–1 build, never deployed without its own fresh go)

The `wr_data` fix — 4-word overlap blocks fully inside the same validated spans (HDR
+0/+16/+24; DER +0/+8; B64 +0/+16; the final memory state identical) — then the gates re-run
(the clobber model must still split old-fail/new-pass), the independent validation, the
critic, and **the fresh go request** (the write16 offsets change ⇒ camera-side per the
go-pinning letter; the byte-identical-transcript check cannot be shown against a driver that
crashes before producing a transcript).

*The raw logs are the primary evidence: `research/sessions/logs/t426-r0-2026-12-15.log`,
`t426-sweep-2026-12-15.log`, `t426-gonogo-2026-12-15.log` (committed herewith).*
