# T-516 (XHF-774) — Round-2 Plan-Critic Conversion Check (`CONVERTED READY`)

**Date:** 2027-01-02  
**Role:** `plan-critic` (Tier 0 offline read-only conversion review; zero Linear writes, zero `firmware/` modifications, zero builds).  
**Targets Verified (SHA-256):**
- Rev 2 synthesis: `research/recovery/2027-01-02-rescue-entry-study-recommendation.md` (`5a7b9a546817919fe76f3dcb2787b0e6c2d05ab1795280396ec91adc2563efda`)
- `T-512` errata check: `research/recovery/T-512-spboot-recovery-feasibility.md` (`d9676ec6acd71760882083d7e9fcf88a07042bae98c66abc665bcb0a6d41d9a5`)
- `T-513` errata check: `research/recovery/T-513-rescue-entry-designs.md` (`4393d3285a2f2eeda1f340b4ca58f133766c3632efdd8c87f9bb947014f2ea46`)
- Frozen `T-510` unchanged check: `research/plans/2027-01-01-t510-raw-stage1-session-plan.md` (`71d96cd392694c15f92c661a718e4b46a673e26026c02e4241f94da847839a0e` — byte-identical, `git status` clean)
- Round-1 critique reference: `research/critiques/2027-01-02-t516-rescue-entry-recommendation-critique.md` (`9a1ad7e0f10962ebed054141fcba493e09c941935c632b43937ce5bad0e7e35f`)

---

## Verdict: **CONVERTED READY (`E = 0`)**

All four Round-1 blocking items (`E1`–`E4`) and all five non-blocking notes (`N1`–`N5`) are cleanly and accurately closed in Rev 2 (`5a7b9a54…`) with zero regressions introduced. The one-page synthesis and recommendation are cleared for presentation to the owner.

---

## Item-by-Item Closure Verification

| ID | Round-1 Finding | Round-2 Verification | Status |
|---|---|---|---|
| `E1` | Boot-model conflation (`PA-0 direct` vs `UPD first-stage`) in §§1 & 4 + omitted `H:/IBACKUP` calibration-loss hazard | Top block + §1 bullet 1 explicitly separate PA-0 direct (`L1[0]=0x3F006001`, `VBAR=0`, hardware reset defaults `PROVISIONAL` + Dec-30 precedent) from UPD first-stage (`L1[0]=0x0001D406`, `0x400874E8(0)`, `0x4007A840`, T-465 `VBAR=0x40000000` `INCONCLUSIVE`). §§3 & 4 carry both the boot-model split (`SPBoot>` vs UPD `cmd>` vs `:MB_FW1` 48-block hang) and the severe volatile `H:/IBACKUP` 21-file calibration-loss hazard after Phase 4. | **CLOSED** |
| `E2` | False `PA-0 0xAF00`/`0xAC4C(0x53)` cold-boot citation in §2 + Design B §5 scope gap & trigger mechanism | §§2 & 6 cite the verified unconditional cold-boot RTC chain `0x0DC8 -> 0xAEA4 -> 0xAEB0 bl 0xAC4C(0x59)`. §5 accurately states that external `RTC[0x48..0x49]` writes on a sealed healthy camera require a new Tier-3 H12 PTP ARM payload calling `0x40057484`, and explicitly discloses that this test exercises only RTC retention + verifier receiver while leaving `thrMboot` trigger `0x4000F270`/`0x4000F33C`, `0x40057484` on-failure, and `[0x1000003C]=1` warm-reset/CodeSentry clearing untested live. | **CLOSED** |
| `E3` | Factual misstatement of frozen `T-510` delta scope in §4 | §4 cites exact frozen `T-510` (`239519df…48fe3d0`, `282` B / `10` runs: live-proven `V1` `0x400009A0` + `V3` `0x40486228`, `RAW-1..RAW-2` in `ViewCB_RawData` `0x4049F1D8/E8`, `RAW-3..RAW-5` in raw saver `0x4051F254/450/604`, Stage-29 sum `0x40000BA4`, `0x1FC`, 256-B RSA signature; zero boot-path edits, zero cave, zero `.bss`). | **CLOSED** |
| `E4` | Over-graded end-to-end stock-reinstall chain in §1 bullet 4 | §1 bullet 4 cleanly splits `CONFIRMED` (`V3` patch/Stage-29 delta + `T-500` live menu revert) vs `PROVISIONAL` (end-to-end 14.9 MB `uartld` + 3-field RAM-only override + `cachef` + `j 0x40000200` -> stock UI -> `CardUpdate`). | **CLOSED** |
| `N1`–`N5` | Stage-2 options, Design C false-positive rationale, chunked `uartld` timing, full `T-510`/`T-511` provenance, `T-512`/`T-513` errata headers | All five verified in place: actionable Stage-2 options (§6), Design C `<0x20000` / no-`+0x42`-recheck / flashed-`V3` rationale (§5), `~21.6 min` raw / `~22.6+ min` chunked (§1 + top block), full 64-hex SHA + `T-511` `CONVERTED READY` @ `5325e7b` (header/§4/§6), and `T-515` validation errata cross-links at the top of `T-512` (`d9676ec6…`) and `T-513` (`4393d328…`). | **CLOSED** |

## Regression & Boundary Check
- Zero new blocking or non-blocking defects introduced in Rev 2.
- Frozen `T-510` (`e482b4aa9285f34c5b303cd25bc733e173de06ff`, file SHA `71d96cd3…`) and `firmware/` remain untouched under HOLD; zero bench/pin-shorting instructions appear anywhere in Rev 2.
