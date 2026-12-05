# T-327 — the retroactive capture check: which past captures' zeros or absence can the current findings still rely on?

**Task:** T-327 (Linear XHF-552), 2026-12-05. **Status: investigator evidence,
pending independent validation.** Static, offline, read-only. Nothing live;
nothing sent to a camera; nothing executed from any firmware image. No
Linear/Notion write; no canonical record changed. The historical record is not
edited — the corrections proposed here are for the lead to record as X-series
Failures with the impact map in §5.

**Path note.** The assigned canonical path `research/audits/retroactive-captures-2026-12-05.md`
is **outside this session's write permission** (the edit was rejected). This
report is therefore written to `research/disassembly/T-327-retroactive-captures.md`;
the lead can place the canonical copy at the audits path.

**Companion artifacts:** `scripts/disassembly/t327_retroactive_captures.py`
(SHA-256 `da6c7bdb6fa6452885f1d8217798229f82c783ade5a2fd7edaf28a4c1b68c646`;
120 checks, 0 failed, exit 0, two consecutive runs byte-identical). Its stdout
for this report had SHA-256 `17b46eff8eeac3934c2f493878179fcf0d8799815ef3dd0cf60e2b784ec7afd4`.
Reproduce with:

```
python3 -I scripts/disassembly/t327_retroactive_captures.py            # text
python3 -I scripts/disassembly/t327_retroactive_captures.py | shasum -a 256
```

**The question.** X113 (XHF-550) showed that a payload that copies nothing
leaves the host's pre-state untouched, so an all-zero capture is uninformative
by itself; the m4c C'-continuation image does exactly that. Which *other* past
captures' zeros (or "nothing found") do current findings rely on, and do their
images actually copy?

**The scope rule (as given).** Suspect = a capture that came back **empty or
all-zero**, or whose **"nothing found" a finding relies on**. A capture with
nonzero content that matched a prediction is self-verifying and out of scope
unless a concrete reason to doubt it appears.

---

## 0. Headline

**6 suspect captures: 4 SOUND / 2 UNSOUND / 0 INCONCLUSIVE.** The 2 UNSOUND are
the X113 m4c pair (continuation + service region): this report re-grades them
per capture and fixes the per-capture record; X113's adjudication is confirmed
independently here.

**The one all-zero capture a *different* finding relies on —
`boundedread-stage3` (S34, Finding F89) — is SOUND.** Its 88 zeros are real
copied content, proven three ways (§4.3). The m4c zeros are *not* the same
claim, and Finding F89 must not be swept up in the X113 correction.

**Of the 53 files under `research/captures/`, 11 belong to the 6 suspect captures**
(each capture rendering plus its run log; the coldboot capture has no committed
log). **The other 42 are out of scope**, grouped into 15 named entries with a
one-line reason each (§3): every one is a nonzero capture that matched a
prediction, a host-only probe, a description, or a log of a host-driver event.

**No existing image can re-take the m4c ranges.** m4/m4i are fixed to
`[0,0x160)`; the m2/m2s images are range-gated to the `0x3F000000` page and the
strap window. PA `[0x160,0xC60)` remains UNMEASURED pending a corrected
mode-4 image (§6).

---

## 1. Inputs, pins and how each live image was identified

Every pin is re-hashed fail-closed by the script (mismatch → exit 2).

| Item | SHA-256 |
|---|---|
| `tools/h12/sidc-payload.py` | `5cc2c9b599256aa9…8e2dc3` (the T-313 pin) |
| `scripts/disassembly/t289_cprime_image.py` (the S4 memory model) | `4f78e3ce14b2a69d…ee3fe4b` |
| m2 image (`use_m2_image`, the S34/S35/S36 vehicle) | `f394cb077d5d08e0…682a2c8` |
| m4 image (`use_m4_image`, round 1) | `2f583e99103733c1…0c3e3337` |
| m4i image (`use_m4i_image`, S57) | `93beb5c8a5f1589b…475897b1` |
| m4c image (`use_m4c_image`, S45) | `76a9fef7dc311535…4e67df6c72` |
| m2s image (`use_m2s_image`, S65, v6) | `40837405dc0b64bb…2aff0fac` |

**Why the current selector constant is the image that ran.** (i) Each constant
is computed over the selector's word list by the tool itself, so a word change
cannot hide behind an unchanged constant. (ii) `git log -S <sha>` shows each
image constant introduced exactly once and never changed afterwards
(`f394cb07` at `7870f6f`, 2026-12-01 13:47, before the 17:14/18:10 rounds;
`76a9fef7` at `d781b3d`, before the 20:43 rounds; `40837405` at `67ee954`, the
v6 that flew at S65). The m2s rounds' own log prints it: `t300-session-take2-2026-12-03.log`
lines 4–5 give `128 words, 512 B … 40837405…`, while the crashed session's log
lines 4–5 give the v5 `126 words, 504 B … 2c48c2b5…`. (iii) The captured request block carries the tool's own
request-check word, `(mode + arg0 + arg1 + arg2 + 0x5A5A5A5A)`, which ties
each m2 capture to its exact `(mode, arg0, arg1)` (§4.3–4.5) and each m2s round
to its exact `(base, padded_len)`.

**One provenance wrinkle, stated rather than smoothed.** `t300-strap-block-2026-12-03.txt`
was SHA `f5b6275c…` at the live round (runbook S65); the committed file is now
`711fd24defc8c386…` because a dated correction note was appended on 2026-12-04
(commit `b9ecae8`, owner item-D bookkeeping). The *data body is unchanged*
(the note is appended after it); the parser reads only the `round … src …`
data lines.

---

## 2. The suspect class: inventory (6 captures)

Host pre-state: the tool's `mr_prestate_words()` writes the output block before
every round — the request fields at `+0x00..+0x14`, the counter at `+0x20`, and
**the data area (`+0x40..+0x1A0`) all zero**. The script asserts this for every
suspect. That is exactly why a no-op copy is invisible: it leaves the same
zeros.

| # | Capture (round) | Finding(s)/record(s) that rely on it | Image SHA used live | Read range | Host pre-state of the output data area | Grade |
|---|---|---|---|---|---|---|
| S1 | `cprime-continuation-capture-2026-12-02.txt` + `cprime-continuation-2026-12-02.log` (S45, rounds 2–4) | **Finding F109 (XHF-542) C1** ("PA `[0,0xC60)` reads … then zeros"); **Finding F110 (XHF-546)** implication premise; T-296 (S6/S10); T-291 C9f/C9g; T-292 §4.2; T-319 T319-6; T-320 V4d; T-321 §10/T-322 V6; H13 (XHF-27) checkpoint-2 §4 parenthetical; runbook §45 content; T-323 plan §§1/2/8 | m4c `76a9fef7…` | PA `[0x160,0x2C0)`, `[0x2C0,0x420)`, `[0x420,0x580)` (3×88 words) | zero (host pre-state; the capture itself is the pre-state — §4.1) | **UNSOUND** |
| S2 | `cprime-service-region-2026-12-02.txt` + `cprime-service-region-2026-12-02.log` (S45, rounds 5–9) | Finding F109 C1; Finding F110 premise; T-291 **C9i** ("PA `0xB34`=0"); T-292 §4.2 ("PA `0xB24` = PA `0xB34` = 0"); T-319 T319-6 ("PA `0xB34` reads 0"); T-296 §6; H13 checkpoint-2 §4; runbook §45; feasibility map §7 boot-ROM row | m4c `76a9fef7…` | PA `[0x580,0x6E0)`, `[0x6E0,0x840)`, `[0x840,0x9A0)`, `[0x9A0,0xB00)`, `[0xB00,0xC60)` (5×88 words) | zero (host pre-state) | **UNSOUND** |
| S3 | `boundedread-stage3-capture-2026-12-01.txt` + `boundedread-stage3-run-2026-12-01.log` (S34) | **Finding F89 (XHF-452)** content claim ("all 88 words at `[0x3F000B34,0x3F000C94)` are zero"); runbook §34 content finding | m2 `f394cb07…` | VA `[0x3F000B34,0x3F000C94)` = PA (identity section) | zero (fresh boot, §34 baseline; tool pre-state) | **SOUND** |
| S4 | `boundedread-stage3b-capture-2026-12-01.txt` + `boundedread-stage3b-run-2026-12-01.log` (S35) | runbook §35 + its correction (the IPC header / the resident-block head) | m2 `f394cb07…` | VA `[0x3F000000,0x3F000160)` | zero | **SOUND** (also self-verifying: 60/88 nonzero, matched predictions) |
| S5 | `coldboot-stage3-capture-2026-12-02.txt` (S36) | runbook §36 MATCH (the resident block rewritten every boot; T-267 W) | m2 `f394cb07…` | VA `[0x3F000080,0x3F0001E0)` | zero (battery-out fresh boot) | **SOUND** (also self-verifying: 88/88 nonzero, matched predictions) |
| S6 | `t300-strap-block-2026-12-03.txt` + `t300-session-take2-2026-12-03.log` (S65) — **two ALL-ZERO sub-ranges**: the key-gate descriptor `0x100040B4..B8` and the NUL filename `0x100040B9..C3` | **H13 (XHF-27)** / T-297 row 6 ("the strap name is not live on this unit"); runbook §65/§66 ("NO KEY GATE"; "the DEFAULT card name `D:\firmware.brn`"); T-300/T-312 (the bit-7 question starts from `0x10004054 = 0x0100`) | m2s `40837405…` (v6) | `(0x10004054, 2 B, LDRH)`, `(0x100040B4, 16 B, LDRB)`, `(0x10001300, 4 B, LDR)`, `(0x10001304, 1 B, LDRB)` | zero (the m2s host pre-state); the padding bytes are never read | **SOUND** |

S4 and S5 were named in the task as known members of the suspect class; they are
graded here (SOUND) but their content is self-verifying, so they carry no impact.
S6 is an **additional** in-scope capture found by the inventory grep: it is not
all-zero overall, but two sub-ranges it returned as zero/NUL feed the live
"no key gate / no strap name" conclusion.

---

## 3. The out-of-scope captures (15 named entries; 42 files)

Each line states why the capture cannot hide a no-op copy.

| Round | Files | Why it is out of scope |
|---|---|---|
| S29 | `readout-capture-2026-12-01.txt`, `readout-run-2026-12-01.log`, `2026-12-01-readout-round.md` | The first exfiltration: **nonzero** freed-node/trailer data (109 nonzero bytes; node[72]→node[8]→node[87], the record back-pointer `0x41809200`). The `.md` is the round description, not a capture. |
| S30 | `memread-stage1-diff-2026-12-01.txt`, `memread-stage1-forensics-2026-12-01.txt`, `memread-stage1-run-2026-12-01.log` | The Findings F69/F70 writer claim is the **three-word change** (`USBSTR.TXT\0` at `0x40E4EAB8`). The round's zero output is described ("the payload never ran"), not relied on as content. |
| S31 | `memread-stage1b-capture-2026-12-01.txt`, `memread-stage1b-run-2026-12-01.log` | **Nonzero** CP15 snapshot: CPSR `0x6000001F`, MIDR `0x410FC075`, SCTLR `0x20C5187D`, TTBR0 `0x3F00404A`, TTBCR `0x21` — all matched predictions (script check §3.7). |
| S32 | `memread-stage1c-capture-2026-12-01.txt`, `memread-stage1c-run-2026-12-01.log`, `memread-stage1c-launch1-abort.log` | **Nonzero** CP15 snapshot, 14/15 registers byte-identical to S31; the single delta (TTBR1 bit 7) explains `RES_SUM 0x94240DE9`. The abort log is host-only (no camera contact). |
| S33 | `l1read-stage2-capture-2026-12-01.txt`, `l1read-stage2-run-2026-12-01.log` | The **same capture** contains the predicted nonzero `L1[0x3F0]=0x3F006401`, `L1[0x40E]=0x40E15406` (the computed window descriptor) and `L1[0x400]=0x40015406`; the `L1[0..0xF]` faults are measured content inside a capture whose copy demonstrably ran (script §3.4). |
| S38 | `sparse-l1-round1-capture-2026-12-02.txt` | **Nonzero**: 44 (index, descriptor) pairs, the static words reproduced; "no descriptor below `L1[0x10]`" is an absence parsed from this nonzero capture. |
| S40 | `l1-continuation-sequence-2026-12-02.log`, `l1-map-complete.json`, `l1-map-upper-half.json` | 1030 **nonzero** entries, the identical fingerprint `RES_COUNT 1030 / RES_SUM 0x75339074` across 23 rounds; "no PA-0 mapping" is parsed from this complete, self-consistent dump (script §3.6). |
| S42 | `t287-session-2026-12-02.log`, `b1-block-tail-2026-12-02.{bin,txt}`, `b2p-window-tables-2026-12-02.{bin,txt}`, `colddata-backup-2026-12-02.{bin,txt}`, `snap-3f00c518-2026-12-02.{bin,txt}` | **Nonzero** structured content: 16×`0x5615` and 16×`0x3F005415` predicted exactly (script §3.5), B1 tail 293/293 nonzero, the 36-byte snapshot structured. The zero gap `0x3F006040..0x3F006400` is in the same capture as the predicted nonzero tables. |
| S44 | `cprime-round1-capture-2026-12-02.txt`, `cprime-round1-2026-12-02.log` | **Nonzero** 11-word vector table (Finding F102) from the **SOUND m4 image**; the script reproduces it bit-for-bit from the captured page, including the payload's checksum `0xFE7C267B` (script §3.1). |
| S55–57 | `t294-session-2026-12-03.log`, `t294-session-take3-2026-12-03.log`, `t294-recovery-2026-12-03.log`, `t294-dual-read-2026-12-03.bin` | The m4i rounds returned the **11 predicted nonzero vector words** (the H-c-elimination zeros live in a capture whose copy demonstrably ran over the same fixed `[0,0x160)` loop as m4; script §3.2). The 46-chunk capture is **populated**: 1408/1786 payload bytes nonzero, 33/14086 tail bytes (script §3.3). |
| S46–49 | `f100-discriminator-2026-12-03.{bin,txt}`, `t288-session-2026-12-02.log`, `t288-session-2026-12-03.log`, `t288-session-relaunch2-2026-12-02.log`, `t288-session-relaunch3-2026-12-02.log` | **Nonzero** gate outputs (`AD0=0x00063600`, `AD4=0x000071C2`, `AD8=0x200`, `ADC=0x39310`). Each 2026-12-02 log records two `P3 … PASS` rounds and then a later USB timeout on a subsequent read; the 2026-12-03 log completes. The m2w wedge attribution (**Failure F100**, XHF-495, the w45 encoding defect) is a host-driver mechanism claim; there is no memory-content claim to emulate from these logs. |
| S63–64 | `t300-session-2026-12-03.log`, `t300-recovery-2026-12-03.log` | The crashed round-1a session used the **v5** m2s (`2c48c2b5…`, printed in the log); it completed a re-pin round over `0x3F006400` (the nonzero `0x3F005415` descriptors) and then the camera vanished mid-payload. The recovery log is host-only (`Errno 60` / `Errno 19`). The crash is an ABI/mechanism claim (Failure F105), not a memory-content claim. |
| S39 | `zeropop-pilot-2026-12-02.log` | **Nonzero** CP15 request (15 words, sum `0x94240DE9`); the n=2 result is a mechanism claim. |
| S37 | `getobject-probe-2026-12-02.log` | Host-only read probe (no payload armed, no capture content). |
| — | `research/runbooks/h12-first-hardware-session.md` | A **plan** (Phases 0–4 with pre-declared outcomes); it contains no live round and no capture. |

---

## 4. Per-capture grades, with exact evidence

The method is the same for all six: import the S4 memory model (t289
`Machine`: page walk, L1/L2, DSB-ordered walker shadow, TLB), extend the
executor to the full form set these six images use (byte and halfword
transfers, `TST`/`AND`, immediate and register shifts, `DCCIMVAC` — the m4
executor did not need them; any unhandled executed word raises), plant distinct
canaries in the emulated source window, run the **exact** image words with the
**exact** live request, and count the words that reach the output data area.

### 4.1 `cprime-continuation-capture` (S45 rounds 2–4) — **UNSOUND**

m4c `76a9fef7…`. The decisive words (image-local indices; entry VA `0x40E4EF10`):

```
w60  0x40e4f000  E28C0040   add  r0, ip, #0x40        ; dest = OUT+0x40
w61  0x40e4f004  E59C1008   ldr  r1, [ip,#8]           ; src = request arg0
w62  0x40e4f008  E3A0C000   mov  ip, #0               ; r12 = 0: checksum accumulator
w63  0x40e4f00c  E59C203C   ldr  r2, [ip,#0x3C]        ; <-- reads VA 0x3C, not OUT+0x3C
w64  0x40e4f010  E1510002   cmp  r1, r2
w65  0x40e4f014  2A000003   bhs  -> w70                ; exits on the first iteration
w66  0x40e4f018  E4912004   ldr  r2, [r1],#4
w67  0x40e4f01c  E4802004   str  r2, [r0],#4
w68  0x40e4f020  E08CC002   add  ip, ip, r2
w69  0x40e4f024  EAFFFFF8   b    -> w63                ; the loop head re-reads the end
```

`RES_COUNT` is `w73 E3A00058 mov r0,#0x58` — **hard-coded 88**, so the capture's
"count 88" is not evidence of any copy. The end stashed at `w22` (`str r3,[ip,#0x3C]`,
`ip = OUT`) sits at `OUT+0x3C`; `w63` reads `VA 0x3C` because `w62` zeroed `ip`.
The live `PA 0x3C = 0` (round 1, sound m4 capture) ⇒ `cmp r1,r2; bhs` exits
immediately.

| Round | Canary at the requested range | Copied | Emulated state / count / sum / magic |
|---|---|---|---|
| 2, PA `[0x160,0x2C0)` | `0xC0DE…` distinct per word | **0 / 88** | `1 / 88 / 0x00000000 / "READ"` — exactly the captured PASS status |
| 3, PA `[0x2C0,0x420)` | distinct | **0 / 88** | `1 / 88 / 0 / "READ"` |
| 4, PA `[0x420,0x580)` | distinct | **0 / 88** | `1 / 88 / 0 / "READ"` |

The emulated data area equals the captured (all-zero) data area for every round:
the broken image reproduces the capture exactly, which is precisely why the
capture alone cannot decide. The pre-state is not off the record: each round's
P1 line in the pinned log reads `P1: 27 k1 image + 26 request blocks written`
(the tool rewrites `mr_prestate_words(mode, arg0, arg1)` before every pop), so
the data area was zero at each round — and the capture's own zeros confirm it
once the copy is known to be a no-op. **Failure-F107 read-mutant:** removing the `w62`
zeroing (`mov ip,#0` → `nop`) changes the reload address to `OUT+0x3C`; the
loop then copies **1/88** words from the requested window (the first canary
appears) before the checksum-corrupted `ip` is dereferenced and the run aborts
(`unmapped read 0x1c2eb94`). The check therefore reads the real address; the
0-word result is the image's, not the test's.

### 4.2 `cprime-service-region` (S45 rounds 5–9) — **UNSOUND**

Same image, same decisive words. Rounds 5–9 (PA `[0x580,0x6E0)` … `[0xB00,0xC60)`)
each copy **0/88** canary words; state/count/sum/magic reproduce the captured
`1 / 88 / 0 / "READ"`. The read mutant copies 1/88 and aborts
(`unmapped read 0x1c2ec9c`). **The captures' "including 0xB24/0xB34" is the host
pre-state, not PA content.**

### 4.3 `boundedread-stage3` (S34) — **SOUND**

m2 `f394cb07…`, request `(mode 2, arg0 0x3F000B34, arg1 0x160)`. The capture's
own request-check word is `0x995A66F0 = (2 + 0x3F000B34 + 0x160 + 0x5A5A5A5A)`,
which ties the capture to those arguments; `RES_DESC` at `+0x3C` is `0x3F005415`
(read live from VA `0x3F006400` into a pre-zeroed region). The copy loop is the
**sound** form — the end lives in `r3` and is never reloaded:

```
w57  0x40e4eff4  E0813002  add r3, r1, r2     ; end = arg0 + len, computed BEFORE ip is zeroed
w58  0x40e4eff8  E28C0040  add r0, ip, #0x40  ; dest = OUT+0x40
w59  0x40e4effc  E3A0C000  mov ip, #0         ; checksum only
w60  0x40e4f000  E1510003  cmp r1, r3
w61  0x40e4f004  2A000003  bhs -> w66
w62  0x40e4f008  E4912004  ldr r2, [r1],#4
w63  0x40e4f00c  E4802004  str r2, [r0],#4
w64  0x40e4f010  E08CC002  add ip, ip, r2
w65  0x40e4f014  EAFFFFF9  b   -> w60        ; compares against r3, no reload
```

and `RES_COUNT` is **derived from the destination cursor**
(`w69 sub r3,r0,ip; w70 sub r3,#0x40; w71 lsr r3,r3,#2; w72 str r3,[ip,#0x28]`).

| Test | Result |
|---|---|
| Canary at `[0x3F000B34,0x3F000C94)` | **copied 88/88**, state 1, count 88, `slot+3C = 0x3F005415` |
| Zero-source run | reproduces the captured 88 zeros exactly |
| The capture's own derived `RES_COUNT = 88` | proves 88 stores executed (the cursor advanced 0x160) |
| Failure-F107 read-mutant (arg0 +4) | copies the shifted 88 words and **0** at the requested range → the range check bites |

**Finding F89's content claim ("all 88 words … are zero") STANDS.** (Its scope
already excludes PA `0xB34`: VA `0x3F000B34` is the identity-mapped PA
`0x3F000B34`, not the low-VA service — T-319's note. That scope point is
unaffected here.)

### 4.4 `boundedread-stage3b` (S35) — **SOUND**

Same image, `(mode 2, arg0 0x3F000000, arg1 0x160)`, check word
`0x995A5BBC`. Canary copies **88/88**; the observed-source run reproduces the
capture (a mapping check); the +4 read mutant bites. The live data is nonzero
(60/88 words; `0x4950432D` at word 1, `0xABCDEF01` at word 4), so this capture
is also self-verifying.

### 4.5 `coldboot-stage3` (S36) — **SOUND**

Same image, `(mode 2, arg0 0x3F000080, arg1 0x160)`, check word `0x995A5C3C`.
Canary **88/88**; observed-source mapping reproduces the capture; the +4 read
mutant bites. The live data is 88/88 nonzero (the SCTLR/`TLBIALL` routine at
word 0: `0xEE113F10 0xEE083F17 0xF57FF06F 0xF57FF04F`), matching the S36 MATCH.

### 4.6 `t300-strap-block` (S65) — **SOUND**

m2s v6 `40837405…` (the ABI-clean variant; the S65 crash was the v5, not this
one). The writeback reloads the shift from `OUT+0x3C` **after** `ip = OUT` is
restored (`w97 E59C203C; w98 E1A03233`), so it does **not** have the m4c defect;
`RES_COUNT` is derived (`>> shift`), so each round's captured count is itself
proof of that many loads/stores.

| Round | Range | Canary (bytes) | Copied | Derived count | Live data |
|---|---|---|---|---|---|
| 1a | `0x10004054`, LDRH, 2 B | `0xA0…` distinct | **2/2** | 1 | `0x0100` (bit 7 clear; bit 8 set) |
| 1b | `0x100040B4`, LDRB, 16 B | distinct | **16/16** | 16 | **all zero** — the key-gate descriptor and the NUL filename |
| 2a | `0x10001300`, LDR, 4 B | distinct | **4/4** | 1 | `0x12345678` |
| 2b | `0x10001304`, LDRB, 1 B | distinct | **1/1** | 1 | `0x01` |

The padding bytes (`0x10004056–57`, `0x10001305–08`) are never read: the model
must serve exactly the planted actual-range bytes, and it does (any read outside
would abort). **Failure-F107 read-mutant:** the m2s refuses any `(base, len)`
not in its 4-entry whitelist, so the mutant moves the read base in the request
**and** in the image's table word (`w80: 0x100040B4 → 0x100040B8`); the shifted
copy then returns 16/16 bytes from `0x100040B8..0x100040C7` and 0 bytes from the
requested range. The check bites.

**H13's "the strap name is not live / no key gate" therefore rests on measured
zeros, not on a no-op copy.**

---

## 5. Impact map — the two UNSOUND captures (the m4c pair)

Same class as X113, now with the per-capture record. **A record is affected iff
its claim rests on PA content read by the m4c rounds** (S45 rounds 2–9; captures
`013ab714…` and `2e4ac05d…`; image `76a9fef7…`). **Mechanism claims from those
rounds are not affected** — the image reached state 1, count 88 (hard-coded),
the `L1[0]` map/restore, `n==2` and the free-head contract; only the **data** is
unmeasured.

| Record | Verdict | Deciding evidence |
|---|---|---|
| **Finding F102 (XHF-493)** — PA 0 populated; the boot-ROM vector table | **NOT affected** | The promoted core comes only from S44 round 1 (m4 `2f583e99…`, fixed `cmp r1,#0x160`); the script reproduces that capture bit-for-bit, checksum `0xFE7C267B` |
| **Finding F89 (XHF-452)** — the `0x3F000B34` region is zero | **NOT affected** | A different capture (m2 `f394cb07…`) at VA `0x3F000B34`, graded **SOUND** here (§4.3). Finding F89 never measured PA `0xB34` |
| **Finding F109 (XHF-542) C1** — "PA `[0,0xC60)` reads successfully … then zeros" | **PARTIAL** | The dormant-table leg (live L2 capture) and `[0,0x160)` vectors-then-zeros (round 1) stand. "Then zeros" over `[0x160,0xC60)`, and **readability** there, are unsupported. C1 is proven to `0x160` only |
| **Finding F110 (XHF-546)** — implication premise ("expected zeros, exactly as `[0x2C,0xC60)` read") | **PARTIAL** | The DTB/ATAGS/link-time-constant core is static and stands; the expected-zeros premise survives only to `0x160`. Reasons (ii)/(iii) for keeping `[0xC60,0x5000)` are static and stand |
| **H13 (XHF-27)** + the checkpoint-2 §4 parenthetical | **PARTIAL** | Every static leg (heap bound, handoff equality, bit-1 difference, RTC tail) stands. Only "zeros at runtime, including `0xB34`" falls |
| **T-296 (XHF-503)** §6/§10 | **PARTIAL** | The FAIL verdict (no reachable early point) and the absence searches stand; "zeros through `0xC60`" and "the handler bodies + the service pair are not reachable" narrow to `[0,0x160)` |
| **T-291** C9f/C9g/C9i | **AFFECTED** (content claims) | The static mapping chains (T291-1–4, the `0x4000186C` map, the `blx 0xB34` precedences) stand; the content claims (incl. "PA `0xB34`=0") are unmeasured |
| **T-292** §4.2; validation T-292 | **AFFECTED** (content) | "PA `[0x2C,0xC60)` = 0; PA `0xB24` = PA `0xB34` = 0" → unsupported beyond `0x160`; the round-1 half and the call-site chains stand |
| **T-319 / T-320** (the Finding F109 source) | **AFFECTED** beyond `0x160` | T319-6, §2.4, C1(d)(f), T-320 V4d and the risk annotations narrow to `0x160` |
| **T-321 / T-322** (the Finding F110 source) | **PARTIAL** | Only the §10 implication premise narrows; V1–V5 stand |
| **T-323 plan** §§1/2/5/8 | **AFFECTED** (premise) | The read-window premise ("start+len", `[0x4FC0,0x40)` short round) is already superseded by T-324 §2; the plan is pre-T-324 |
| **Runbook §45** | **AFFECTED** (content) | The PASS/restore mechanism sentences stand; the content sentences ("ZEROS through `0xC60`", "ALL ZEROS — including `0xB24/0xB34`", "answered NEGATIVELY", "the loader must establish its own low mapping first") do not |
| **Checkpoints** | **AFFECTED / PARTIAL** | The morning map's PA-0 row ("zeros through ≥ `0xC60`") and checkpoint-2 §4's parenthetical; the "vector-table installer absent from every held input" searches stand |
| **T-289c audit as vehicle evidence** | **AFFECTED** | It pins the defective words as correct; it is a valid pin suite, not evidence that the image copies |

**What turns these back into passes:** a corrected vehicle re-reading
`[0x160,0xC60)` with a nonzero canary control in the same session.

**What must *not* be swept into the correction:** Finding F89's
`0x3F000B34` zeros (sound, different capture), every static leg above, and the
m4c rounds' mechanism claims.

---

## 6. Re-take list (no live work performed)

| Range | What it would measure | Which image could take it |
|---|---|---|
| PA `[0x160,0x2C0)` | the reset handler's head | **none currently** |
| PA `[0x2C0,0x420)` | the exception handlers | none currently |
| PA `[0x420,0x580)` | the FIQ common handler | none currently |
| PA `[0x580,0x6E0)` | service region 1 | none currently |
| PA `[0x6E0,0x840)` | service region 2 | none currently |
| PA `[0x840,0x9A0)` | service region 3 | none currently |
| PA `[0x9A0,0xB00)` | service region 4 | none currently |
| PA `[0xB00,0xC60)` | service region 5, incl. `0xB24/0xB34` | none currently |

Why no existing image can take them:

* **m4 / m4i** are fixed to `[0,0x160)` (`cmp r1,#0x160` immediate; the m4i only
  adds the DCCIMVAC sweep). Extending them is an **image change**.
* **m2** is range-gated to the identity-mapped `0x3F000000` page
  (`arg0 − 0x3F000000 < 0x10000`) and checks the `0x3F005415` descriptor
  before any copy; PA 0 is outside its model.
* **m2s** is range-gated to its 4-entry strap whitelist.

A corrected mode-4 image needs two properties proved together: (1) the copy end
must live in a register the loop body does not reuse, or be a fixed immediate
(the m4/m2 form), and (2) the request must carry a planted nonzero canary
control in the same session (T-325 §10). Any corrected image requires the full
gate pipeline and a fresh independent validation before an owner go — this
report does not propose a session, and none is approved.

---

## 7. Self-check

1. **Bytes, operands, ranges.** Every image is re-hashed against its selector
   constant (fail closed); the decisive words of each image are printed and the
   critical ones pinned (`w62/w63/w64/w65` of m4c, `w73 = 0xE3A00058`;
   `w57/w60/w61/w65` and `w71/w72` of m2; `w97/w98` of m2s). All ranges are
   end-exclusive `[start, start+len)`; the capture files are re-hashed.
2. **Branch target / CFG, and the instruction-accurate check.** The executor
   computes `pc + 8 + 4*off`; the m4c loop-back `EAFFFFF8` was recomputed to
   `w63` (the reload) — not to `w64` — and the m2 loop-back `EAFFFFF9` to `w60`
   (the compare against `r3`). The m4c's `RES_COUNT` is a hard-coded `0x58`;
   the m2/m2s's is derived from the destination cursor — verified by executing
   both derivations, not by reading the comment.
3. **Value/length flow.** Source = the request `arg0` (the image loads it from
   `OUT+8`; the script mutates the *request block*, not just a Python
   argument); length = the request `arg1`; the m4c end = `*(VA 0x3C)` **after**
   `r12 = 0`; the destination = `OUT+0x40`. There is no pointer slot or runtime
   target gap in these payloads; the only runtime value the m4c loop consumes is
   PA `0x3C`, taken as 0 from the sound round-1 capture (and forced by the
   rounds' own PASS-with-zeros, T-325 §2.3).
4. **One credible alternative interpretation.** "The zeros are real PA content
   copied by the image" is tested by a nonzero canary at the same range: a
   no-op copy cannot produce the canary. For stage-3 it is additionally tested
   without emulation — the derived `RES_COUNT=88` proves 88 stores. "The m4c
   copies a little" is excluded by the canary (0/88) and by the mutant (1/88
   then abort when the read base moves).
5. **Grade labels and stop condition.** SOUND requires `copied == words`; the
   two m4c captures copy 0, the four others copy all; no capture is
   INCONCLUSIVE (the host pre-state and the image identity are both decidable
   from the record).

**Failure-F107 gate (read-mutant).** Each capture carries a mutant that changes
**what is read**: the request base for the four SOUND captures (m2/m2s:
the request block; m2s additionally its whitelist table word), and the reload
base register's contents for the m4c (`w62 mov ip,#0` → `nop`). All six bite.
No mutant is a branch-only flip.

**Limits.** (a) The executor is a superset of t289's, written here; it is not
independently validated (that is the validator's job). It covers exactly the
forms the six images execute, and raises on anything else. (b) The m4c's 0-word
result depends on the measured `PA 0x3C = 0`; if a future session found it
nonzero, the same image would copy 1 word and abort (not 88). (c) The m2s round
1b "all zero" conclusion is about *content*, not about the descriptor's
meaning. (d) Negative results here are scoped to these six images and ranges.

---

## 8. Relation to the T-305 negatives inventory

T-305 (`research/audits/negatives-inventory-2026-12-04.md`) lists static/parser
negatives. **No T-305 row changes.** This report adds the leg T-305 did not
cover: the *capture-provenance* leg of any "reads zero / reads nothing" claim
that rests on an in-memory payload's copy. In T-305 terms:

* **N11** (the PA-0 vector sequence absent from all held inputs) is a byte
  search — unaffected.
* **N12** (no RAM-resident RawCBoot copy) is static/physical — unaffected.
* **N13** (no PA-0 mapping below `L1[0x10]`) rests on the L1/L2 captures, which
  are self-verifying (nonzero predicted entries in the same capture) — unaffected,
  but its capture-provenance leg is now explicit (§3, S33/S40).
* The m4c content claims are **not** in T-305; they belong to the same
  unsupported class as Failure F107's correction (X113), and are now enumerated
  in §5.

---

## 9. Failures, dead ends, and honest limits

* **The first S4 install failed closed, correctly.** The m4 executor in
  `t289_cprime_image.py` is specialised (no `TST`/`AND`, no byte/halfword
  transfers, no register shifts, no `DCCIMVAC`, PC-relative `LDR` only via its
  own `rn=15` special case). Running the m2/m2s images needed a superset
  executor; the m2 model also needed the `0x3F006400` descriptor seeded *after*
  the source window (the source map covers that address in `stage3b`'s page).
* **The m2s read-mutant first failed** because the image refuses any
  `(base, len)` outside its 4-entry whitelist; the request-only shift could not
  bite. Fixed by mutating the image's table word **and** the request together —
  the same class (what is read), now correct.
* **The strap file's SHA moved after the live round** (a dated correction note
  was appended). Recorded in §1; the data body is unchanged and pinned.
* **Two capture files are gitignored `.bin` blobs** (`t294-dual-read`,
  `b2p-window-tables`); the committed `.txt`/`.log` renderings are what the
  script pins. `t294-dual-read-2026-12-03.bin` was present locally and its SHA
  matches runbook §57 (`c5a856ae…`).
* **I did not re-derive** the m4i's DCCIMVAC semantics beyond "a cache op the
  model records as an event"; the H-c conclusion is out of scope here (the m4i
  capture is self-verifying through its nonzero vector words).
* **No live work of any kind**; no session proposed or approved.

---

## 10. Single best next step

**For the lead:** record the m4c pair as an X-series Failure whose impact map is
§5 — it is the same defect as X113, but the per-capture record (continuation
`013ab714…` vs service `2e4ac05d…`) and the "Finding F89 is *not* affected" boundary are
new and must be stated so the Finding F89 correction does not over-reach.

**For the technical line:** the smallest decisive experiment is **not** a new
live round; it is the **corrected mode-4 image plus its dry-run canary proof**
(the T-324/T-325 stop condition). Until that image exists, PA `[0x160,0xC60)`
is unmeasured, and no claim about the PA-0 handler bodies, the `0xB34` service
or "zeros through `0xC60`" should be graded above UNKNOWN.
