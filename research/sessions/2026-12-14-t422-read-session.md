# The T-422 key-swap read session — the round report (2026-12-14)

**The go:** the owner's (2026-12-14), pinned to the payload `79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2` + the driver `453f54a347252090b5c22c6ff5e29bd9069e6a312fd0cc1479b296a47478604f` @ `e034d83`, the card @ `991d4c2`/`de357da`. The day-of card state verified directly by the lead (the `EnablePTPAP.txt` marker; the stock `FPUPDATE.DAT` `3c1c6629…5d68` hash-verified on the card; the `.brn` guard clean).

**The sitting:** the priming executed (the update-menu check; the expected same-version OlderVer refusal observed; the camera stayed on); the cable in on the same power-on; the rounds run host-side under the go.

## The legs

| Leg | Duration | Sweep records | Extent reached | Stop cause |
|---|---|---|---|---|
| Attempt 1 | seconds | 0 | — | **Host-side, nothing sent:** the lead invoked the driver with the system Python (no `usb` module); the link never opened; the fail-closed refusal; re-invoked with the project venv. |
| Attempt 2 | 3,600 s (exactly) | **168,463** | `0x7b88cc40` = **47.7% of the 124 MiB window** | **The lead's self-imposed one-hour host-script timeout — NOT a camera fault, NOT the 30 s ceiling.** No ceiling was ever approached (the rounds ran ~21 ms against the 30,000 ms bound); no fault; no wedge. |
| Attempt 3 (the continuation) | ~307 s | **14,617** | re-covered `0x78000000..0x784e8080` (~4.1%; the driver restarts the sweep from the window base by design) | **The owner's request** (he needed to leave). |

**Totals: ~183,100 unmasked read rounds, ~1 h 10 min of active camera time, ZERO FAILs of any kind in either leg** (attempt 2: 336,930 restore PASSes; attempt 3: 29,238 restore PASSes; no FAIL line anywhere in either log).

## The kills' landing points and the hook states

Both kills (attempt 2's timeout SIGTERM; attempt 3's lead kill at the owner's request) landed **mid-round, inside the round's restore phase** — the **last completed camera exchange at each stop was a restore whose read-back comparison confirmed the ORIGINAL installed worker in the hook slot** (`RESTORE 0x124A: PASS - read back as the installed k1 worker, dword3 0x40e4f3f8`). No exchange followed either kill. The camera state afterward: clean at the last known exchange; the owner powered off to travel (the power-off wipes all volatile state by design — the core safety property held throughout).

## The outcome grade: **INCONCLUSIVE**

Per the pre-declared outcome table's discipline: **incomplete coverage, never negative.** The sweep's maximum extent was **47.7%** of the Linux window; **no key hit in the covered territory**; the remaining ~52.3% unswept; the go/no-go leg (the six-address read) not reached. The scan settles nothing about residency — a fresh sitting must cover the window completely or the outcome stays INCONCLUSIVE.

## The positive, recorded

**~1 h / ~183,100 unmasked read rounds with no wedge, no fault, no ceiling breach, every round restore-verified — the longest read-class run on record**, and the first hardware confirmation of the unmasked prescription (the T-421 decision (a)): the normal interrupt flow kept the boot-armed watchdog serviced throughout, and the auto-off never fired during active traffic.

## The standing facts from this sitting

- **Coverage does not carry across sittings.** The page cache is rebuilt after every power-off: every sitting is fresh priming plus a full sweep. No partial credit, no resume across power cycles.
- **The build's sweep architecture (driver-side 352 B chunking) departed from the validated T-417 §5 design**, which rejected exactly this approach ("~370k invocations — not a session") and specified the in-payload pattern sweep. Recorded as Failure X121; the next build (T-424) implements §5 as written.
- The logs: `research/sessions/logs/` (attempt 1/2/3, committed herewith).

*The raw logs are the primary evidence; this report's numbers are computed from them.*
