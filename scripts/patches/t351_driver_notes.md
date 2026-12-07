# T-351 driver notes (patch-engineer handoff, XHF-585)

Driver: `scripts/disassembly/t351_sink_logger_session.py`
SHA-256 `660dff0c2c559397fbcdafa28046fa88432bcac28b4708564e1674f4a5bd151d`
Go string: `OWNER-GO-T351-SINKLOGGER`
Self-test 11/11, dry-run 13 lines, `--run` without/with wrong go refuses rc 2.

## Payload fix found while building the driver (supersedes one T-350 SHA)

The validated tool's k=1 arm (`go_zeropop_run.arm`) puts the hook pointer at
dword **index 0** of the 0x124A block (`words=[target,blk1,blk2,blk3]`,
baseline `blk[0]==ZP_WORKER`). The sealed T-350 install payload checked and
restored dword **index 1** (`[r0,#4]`), so on a real camera it would have
refused (`0xE0`) at the hook check — the T-350 gates mirrored the payload's
own (wrong) assumption in their emulator setup and did not catch it.
Fixed: `scripts/patches/t350_install.s` hook phase now uses `[r0]` (index 0);
`scripts/patches/t350_gates.py` emulator setup/checks updated to index 0;
gates re-run 203/203. Install image SHA `0dfcb603...` (T-350 report) is
**superseded by `6c4a3df3fd6b154b0437496c8568923f8088bac730d4d34db19c6ab88dcece59`**.
Trampoline SHAs (`e0ac7a1c...`, `a127305b...`) are unchanged. T-350 report
itself is sealed and was not edited.

Validator should scrutinize first in the driver:
1. `arm()` — it mirrors `go_zeropop_run.arm()` including the C-3 generation
   checks; compare line-by-line against the tool (fresh 4-word read,
   `blk[1]==blk[2]==0`, write `[target,blk1,blk2,blk3]`, readback, generation
   re-checks). The driver uses raw `Link.read16/write16` for window I/O
   (T-348 pattern) because `_ZpLinkIO.write16`'s whitelist is bound to the
   tool's current MR_A selection and cannot cover both the placement and
   layout-B spans; every driver write is asserted against `WRITE_SPANS`.
2. The install-pop verification order: status → counter → hook readback,
   with the explicit printed statement that sink words are outside the
   window (payload verify loop + status is the sink verification).
3. The counter-seed RMW at `BUF+16`: block read, word0 replaced, write back
   (sentinel words 1..3 preserved from the prestate readback).

No live work was performed. The lead's session plan is a separate parallel
document (not touched here).
