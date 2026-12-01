# The 2026-12-01 read-out round — F85's primary evidence, preserved

**Provenance:** the live read-out round (T-248 / XHF-426; Finding F85 / XHF-427; runbook
§29 @ `641766a`). These two files are the round's primary evidence, read from the camera's
RAM through the `0x1027` window arm after the round's final reseat (the re-read of the
still-resident output region), committed here from the session temp directory before its
loss (owner housekeeping, 2026-12-01).

**They are runtime state reads, not firmware components** — safe to commit under the
extraction rules (no firmware bytes, no extracted proprietary code).

## Files

| File | Content | SHA-256 |
|---|---|---|
| `readout-capture-2026-12-01.txt` | the 26 raw 16-B blocks (window offsets `0xBFE+16k`, k=0..25) covering the T-245 output region `[0xBFE, 0xD9E)`: the three 44-B snapshot slots (the freed run node[72]/node[8]/node[87]) + the 14-word trailer | `01cf716ec42ce2ebcd5d70d4d4dc17763cb9c67d4194933fcaba4e6317ca2cd7` |
| `readout-run-2026-12-01.log` | the complete round log: the baseline, the 48-write install, the merged pop, the payload pop, the 14-check sweep (all PASS), the logged restores, EXIT=0 | `f998d6a02d85ddafc95fcfba9f592365673d1022b23f085c6908c699cb509a3c` |

## The headline decode (F85 carries the canonical summary)

- **The trailer:** F0 = `0x40E57C78` (node[53]); U0 = `0x40E4F158` (node[0]); stride `0x2A0`;
  capacity `0x78`; **the record object `0x41809200` (heap — F67 correction A live-confirmed)**;
  root node[72]; cwd node[8]; the discriminator `0x0203`; the descriptor `0x40D641F4`;
  MAGIC "READ"; **the counter `0x5A5A0003` (n=3)**; the index 3; LAST node[87].
- **The slots:** node[72] (the FS root: parent=self, directory, the pre-hook pending fields
  `[+0x20]/[+0x24]` both zero — T-234 N7 measured); node[8] (the cwd: the root's child,
  directory, parent=root); node[87] (a leaf under the cwd; the in-use chain's end).
- **The ring closes** (slot[i].free_head chains through the freed nodes to F0) — the
  sweep's 14 checks all PASS; see the log.
