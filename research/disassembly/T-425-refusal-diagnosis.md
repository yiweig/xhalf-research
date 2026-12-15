# T-425 — T-424 §5 sweep refusal: ranked diagnosis and REQ ownership map

**Task:** T-425 (Linear `XHF-670`). **Role:** `disassembly-analyst`. **Date:** 2026-12-15.
**Mode:** offline, read-only, Tier 0. No camera/USB/flash/execution; no Linear writes; no
firmware bytes modified or committed. Inputs were read from the committed records and the
existing git-ignored `build/payloads/` artifacts (hashed in place).

**Question.** T-424 §5 sweep round 1 wrote code+REQ, then refused at chunk base `0x78000000`
with status `0xE0`, count 0, counter `0x5A5A0002` (sitting log `b8b347f`). All three entry gates
return the same `0xE0`. This report ranks the causes D1–D4 with the record evidence and gives the
REQ relocation decision input.

## 0. Ranked verdict

| Rank | Cause | Verdict / grade | One-line evidence |
|---:|---|---|---|
| **1** | **D1 — REQ clobber at `0x40E4ECE0..0x40E4ED60`** | **CONFIRMED — the record favors this cause** (static path DIRECT; live exact write not directly captured, PROVISIONAL timing detail, but deterministic and matches the observed signature) | REQ magic (`[0x40E4ECE0]`, bytes 0–3) is `OBJ0+0x428`, a field **written by `FUN_40034D48` on every successful FS open** (`str r3,[r4,#0x428]` at `0x40034E68`/`0x40034EE8`, value = zero-extended byte `node+0x71`, 0..255; cannot equal magic `0x31505753`). A `0x1008` on a JPG performs **two opens** (header + stat; T-283), each calls the writer. The T-424 driver writes REQ **once at round start**, then runs the warm-up `0x1008` before arming the payload; the warm-up's opens clobber REQ magic before the payload executes. The payload then refuses on the magic gate (`0xE0`), count 0. |
| **2** | **D2 — descriptor/index arithmetic** | **REFUTED as cause; arithmetic + held map CONFIRMED consistent** | Payload computes slot `0x3F004000+((base>>20)<<2)` = `0x3F005E00` for `0x78000000` and compares the full word to `(0x780<<20)|0x1D406 = 0x7801D406`; held `L1[0x780] = 0x7801d406` (F99 map SHA-verified; all 124 window entries and all 62 chunk bases match). T-285/T-290/T-413 re-confirm; T-422 accepted this base's descriptor every round. No later capture shows a different `L1[0x780]`. |
| **3** | **D3 — built literal pool** | **REFUTED as cause; all literals CONFIRMED byte-exact** | 488-B payload `ad41a50a…`: REQ VA `0x40E4ECE0` at pool `0x40E4F0E0`; magic `0x31505753` at `0x40E4F0E4`; `0x200000` as `mov r3,#0x200000` (`E3A03602`) at `0x40E4EF4C`; `0x3F004000` at `0x40E4F0E8`; `0x1D406` at `0x40E4F0EC`; all LDR-literal targets resolve correctly and match `t424_sweep.s`/`t424_build.py`/manifest. |
| **4** | **D4 — counter `0x5A5A0002`** | **CONFIRMED normal (not a cause); lead's reading confirmed with one refinement** | One `0x1008` on a JPG = **2** k=1 AllocNode hook invocations (open #1 + stat open #2, T-283), so seed `0x5A5A0000` → `0x5A5A0002`. T-422's identical 3-call (`0x1008`) round structure accepted **183,080** sweep rounds (168,463 + 14,617) with 0 FAIL/REFUSED. Refinement: invocation #2 never re-evaluates the gates — it increments to `seed+2`, `cmp #0x5A5A0001` fails, `bne exit_tail` is a pure no-op; status `0xE0` remains from invocation #1. The refusal is therefore persistent state at invocation #1, not a transient race. |

**Overall: PASS (diagnosis).** The record favors **D1** as the refusal cause. Because the census
**does** show the REQ range is firmware-touched, the owner's fix condition is met: **the REQ must
relocate** (or the design must otherwise remove the firmware-writer interaction; the owner's
specified default is relocation to a writer-safe, live-proven span). §4 gives the exact ownership
map and the relocation constraints; §5 gives the counter confirmation.

---

## 1. Provenance

| Input | Size / hash | Notes |
|---|---|---|
| APP slice `main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B; `80350bd2…2f1d923` | verified by `xhalf.load_slice("app")` |
| F99 L1 map `research/captures/l1-map-complete.json` | 22,657 B; `a3a49196…992a4aae` | 1,030 entries, sum `0x75339074` |
| T-424 payload `build/payloads/t424_sweep_code.bin` | 488 B; `ad41a50a…08bb5a1` | code 456 B + 8-word pool |
| T-424 REQ blob `build/payloads/t424_example_req.bin` | 128 B; `273bb3de…7c70e325` | magic/base/len + 3 pattern literals |
| T-424 driver `scripts/patches/t424_session_driver.py` | `a1d30888…d3e6c8396` | validated `f1d8b2e` / critic `6b78e3a` |
| `scripts/patches/t424_sweep.s` / `t424_build.py` | `f8fb231e…96f17d99` / `eab4f7fc…e7267e33` | assembler source / builder |
| T-424 sitting log `research/sessions/logs/t424-run-2026-12-14.log` | 908 B; `70fb7e82…c7939576` | refusal record (`b8b347f`) |
| T-422 logs attempt 2 / attempt 3 | 80 MB / 7 MB | parsed: 168,463 + 14,617 sweep records; 0 FAIL / 0 REFUSED |
| T-350/T-354 prestates `t350_buffer_prestate.bin` / `t354_buffer_prestate.bin` | 304 B each | host-written artifacts, not captures of REQ |

**Script:** `scripts/disassembly/t425_refusal_diagnosis.py`, SHA-256
`dcb364c5e94445318f2cbd07b9f05dffb491452e50fce087691c5a028b5afe5a`.

```sh
.venv/bin/python3 scripts/disassembly/t425_refusal_diagnosis.py             # 24 check IDs, 24 PASS
.venv/bin/python3 scripts/disassembly/t425_refusal_diagnosis.py --self-test # 24/24 + 15/15 mutants
```

Baseline output is byte-identical on repeat; the script writes nothing and fails closed on any
pinned input hash mismatch.

---

## 2. D1 — the REQ range is firmware-touched (the lead suspect)

### 2.1 Geometry and exact window-offset ownership map

Fixed VFS geometry re-derived from the held bytes:
- selectors: pool `0x4005C444 = 0x40E4E8A0` (`VFS`), `0x4005C448 = 0x40E4ECE8` (`OBJ1`),
  `0x4005C488 = 0x40E4E8B8` (`OBJ0`); stride `0x430`; table end `OBJ0 + 2×0x430 = 0x40E4F118`.
  `FUN_4005C3B4` returns `OBJ0` (`VFS+0x18`) for state 1/3 and `OBJ1` (literal `0x40E4ECE8`) for
  state 2 (`0x4005C404..0x4005C448`; raw words asserted in the script).
- Writer `FUN_40034D48` (`0x40034D48`) fields (raw stores asserted): `+0x000..+0x200` long-name
  buffer (`strcpy 0x40008D10` from `node+0x9c`, gated only by `node+0x30 > 0x20`; not a length
  clamp), `+0x200..+0x210` short name (`strb r3,[r2,#0x200]` at `0x40034DE4`), `+0x400..+0x406`
  six attribute bytes, `+0x406..+0x416` 16-byte timestamp `memcpy`, `+0x418` word, `+0x420`
  `strd`, `+0x428` word `str r3,[r4,#0x428]` (`E5843428` at `0x40034E68` and `0x40034EE8`).
  The `+0x428` value is `ldrb r3,[r1,#0x71]` zero-extended to a 32-bit word (`0..255`).

Window base `REC_BASE = 0x40E4DF02` (`0xDDE`-relative offsets below are `VA − REC_BASE`; all ranges
end-exclusive):

| Window offset | VA range | Size | Containing object / field | Firmware writer / status |
|---|---:|---:|---|---|
| `0x000..0x400` | `0x40E4DF02..0x40E4E302` | 0x400 | COLDDATA record | protected no-write zone |
| `0x9B6..0xBB6` | `0x40E4E8B8..0x40E4EAB8` | 0x200 | `OBJ0+0x000..+0x200` long-name buffer | `FUN_40034D48` `strcpy` if `node+0x30>0x20` (F71 exposure; T-255/T-356) |
| `0xBB6..0xBC6` | `0x40E4EAB8..0x40E4EAC8` | 0x10 | `OBJ0+0x200..+0x210` short name | `0x40034DE4` loop; **live-observed** `USBSTR.TXT` at `0x40E4EAB8` (T-251/T-252) |
| `0xBC6..0xDB6` | `0x40E4EAC8..0x40E4ECB8` | 0x1F0 | `OBJ0` middle writer-safe span | no writer field in `FUN_40034D48` (T-255); holds T-424 output `[0xBFE,0xD9E)` (`0x40E4EB00..0x40E4ECA0`) |
| `0xDB6..0xDE2` | `0x40E4ECB8..0x40E4ECE4` | 0x2C | `OBJ0+0x400..+0x42C` metadata fields | `FUN_40034D48`: attrs, timestamps, `+0x418`, `+0x420` strd, `+0x428` word |
| **`0xDDE..0xDE2`** | **`0x40E4ECE0..0x40E4ECE4`** | **4** | **`OBJ0+0x428` metadata word** | **`0x40034E68` / `0x40034EE8`: `str r3,[r4,#0x428]`, value 0..255 — REQ bytes 0–3 = magic!** |
| **`0xDE2..0xDE6`** | **`0x40E4ECE4..0x40E4ECE8`** | **4** | `OBJ0+0x42C..+0x430` tail gap | no field in `FUN_40034D48`; T-255's 4-B safe span; REQ bytes 4–7 = base |
| **`0xDE6..0xFE6`** | **`0x40E4ECE8..0x40E4EEE8`** | **0x200** | **`OBJ1+0x000..+0x200` long-name buffer** | `0x40034E0C` `strb 0` at OBJ1+0; then `FUN_40034D48` `strcpy 0x40008D10` if `node+0x30>0x20`. **REQ bytes 8–127 are `OBJ1+0..+0x78`: len at +8, patterns at +0x28/+0x42/+0x5A** |
| `0xFE6..0xFF6` | `0x40E4EEE8..0x40E4EEF8` | 0x10 | `OBJ1+0x200..+0x210` short name | `0x40034DE4` loop if object 1 selected |
| `0xFF6..0x11E6` | `0x40E4EEF8..0x40E4F0E8` | 0x1F0 | `OBJ1` middle writer-safe span | no `FUN_40034D48` field (T-255); holds T-356 install span `[0x100E,0x11BE)` and T-422 live-proven image `[0x100E,0x117E)` |
| `0x11E6..0x1212` | `0x40E4F0E8..0x40E4F114` | 0x2C | `OBJ1+0x400..+0x42C` metadata fields | `FUN_40034D48` fields if object 1 selected; T-424 code tail `[0x11E6,0x11F6)` overlaps this (see §3.6 note) |

**REQ range exact split:** `[0x40E4ECE0,0x40E4ED60)` = window `[0xDDE,0xE5E)`:
- `[0xDDE,0xDE2)` = **4 B REQ magic** in `OBJ0+0x428`, a writer field;
- `[0xDE2,0xDE6)` = **4 B REQ base** in the 4-B unowned tail gap;
- `[0xDE6,0xE5E)` = **120 B** (`REQ+8..+128`) in the first 120 B of `OBJ1` long-name buffer
  (`REQ len` at +8, reserved words, PEM/DER/B64 patterns at +40/+66/+90).

**The single APP raw literal whose value lies in the REQ range** is the selector literal
`0x4005C448 = 0x40E4ECE8` (`OBJ1` base, at REQ+8); there is no literal to `0x40E4ECE0`,
`0x40E4ECE4`, or `0x40E4ED60`. T-356b's constant census over the three **older** spans
(`[0x9FE,0xBAE)`, `[0xBFE,0xD9E)`, `[0x100E,0x11BE)`) found 0 constants of six classes; the REQ
range was not one of those spans and its writer is a **pointer-argument write**, which that census
explicitly cannot see (T-252/T-255).

### 2.2 Writer path from `0x1008` and timing in the T-424 round

Byte-anchored path (all raw words/targets asserted in the script):
- SIDC dispatcher `0x402E778C` switch: `0x402E7988 movw r3,#0x1008` / `cmp` / `beq 0x402E7AF8`;
  literal `0x402E7E1C = 0x402E9A38` (`GetObjectInfo` handler, T-276).
- Handler `0x402E9A38` **open #1** for a `fileType == 0x3801` JPG at `0x402E9BF8`
  (`blx r3` from literal `0x402EA170 = 0x401B8D08`).
- Wrapped open → `vfs_open_like` → `posix_open 0x4002ED9C` → `[rec+0x264]` → `[desc+0x38]`
  (`0x4002EE2C/38/68`); held descriptor slots `0x40D64FD4 = 0x4005A428` (FAT open) and
  `0x40D65078 = 0x4005ECD0` (exFAT open).
- **Both open implementations call the status selector and then `FUN_40034D48`**:
  - FAT `0x4005A428`: `FsOpenFile_S 0x40033664` at `0x4005A498`; selector `0x4005C3B4` at
    `0x4005A58C`; **writer at `0x4005A59C`**.
  - exFAT `0x4005ECD0`: `FsOpenFile_S` at `0x4005ED40`/`0x4005EE18`; selector at
    `0x4005EE34`; **writer at `0x4005EE44`**.
- Handler dataset tail calls stat at `0x402E9F4C` (`0x401B918C` → `0x40011BF0`), which does
  **open #2** `0x40011BF0`: `movw r1,#0x8001` at `0x40011C24`; `bl 0x4002ED9C` at `0x40011C28`
  → same `posix_open` → same FAT/exFAT open → same writer. **One `0x1008` on a JPG = 2 opens =
  2 writer calls** (T-283 C4 established the same count for k=1 `AllocNode`).

**Order within one open:** `FsOpenFile_S` (which triggers the k=1 AllocNode hook / payload) is
called before the writer within that open implementation. That does **not** save the T-424 round:
the T-424 driver calls `0x1008` three times per round and REQ is written only at the very start:

```
run_sweep_round (t424_session_driver.py):
  wr_blocks(INST_OFF, img)          # code
  wr_blocks(REQ_OFF, req_blob)      # REQ written ONCE, readback immediate
  io.cmd_data(0x1008, [chosen])     # WARM-UP (2 opens -> 2 FUN_40034D48 calls)
  arm(MERGED_GADGET) ; io.cmd_data(0x1008) ; restore   # gadget pop (2 more opens)
  read counter; seed [seed,0,0,0]
  arm(0x40E4EF10) ; io.cmd_data(0x1008)                # TRIGGER (payload hooks + 2 more opens)
  read status/count; REFUSED check; restore
```

The **warm-up** `0x1008` already runs the writer twice, so by the time the gadget is armed and the
payload trigger executes, REQ has been clobbered and is never re-written or re-read. The script
asserts this exact source order and that `REQ_OFF` is written only once per round.

**Clobber is value-independent for object 0:** `str r3,[r4,#0x428]` writes a zero-extended byte
`0..0xFF`, which can never equal the 32-bit magic `0x31505753` (checked for all 256 values). The
payload's first gate (`ldr r1,[r0]; cmp r1,0x31505753; bne refuse`) therefore fails deterministically,
writes status `0xE0` at `[BUF+0x24]`, leaves count 0, and tail-calls the worker. This matches the
sitting log record `REFUSED/STALE (status 224, counter 1515847682, count 0)` (224 = `0xE0`;
1515847682 = `0x5A5A0002`).

**Object selector (object 0 vs object 1):** `FUN_4005C3B4` returns `OBJ0` by default (state 3;
init flags 3; T-255 §Q4; live `USBSTR.TXT` write observed at `OBJ0+0x200 = 0x40E4EAB8` in the
2026-12-01 round, `memread-stage1-diff`). In T-424 the sitting log has no selector read, but the
payload behaved consistently with object 0: if object 1 had been selected, `FUN_40034D48` would
also have written `OBJ1+0x400..+0x410` (`0x40E4F0E8..0x40E4F0F8`), which overlaps the payload's
pool words `0x3F004000`, `0x1D406`, `0x52454144`, `0x4005B8C4` at
`0x40E4F0E8..0x40E4F0F7`; the observed clean counter advance (two payload entries) and clean
restore to the worker make that unlikely. **Grade: object 0 selected CONFIRMED static default,
PROVISIONAL live (no direct selector capture)**. Regardless of selection, both paths hit the REQ
range: object 0 overwrites REQ bytes 0–3; object 1 overwrites REQ bytes 8+ via the long-name copy
(a non-empty name changes the length word at `REQ+8`, failing the `len == 0x200000` gate).

### 2.3 Prior live captures / pre-states

- **No live capture in the record covers `[0x40E4ECE0,0x40E4ED60)`**: the T-245 readout capture
  covers `[0xBFE,0xD9E)` (`0x40E4EB00..0x40E4EC9F`); the T-251 forensics capture has only one
  `0x40E4ED00` block from the old layout (payload data, not a pre-state of REQ); the T-350 and
  T-354 `*_buffer_prestate.bin` files are **host-written images** (304 B at `0x40E4EB70` and
  304 B at `0x40E4EB00` respectively; their logs record `WROTE ... + readback PASS` of our own
  data), both ending well below `0x40E4ECE0`. No m2s/T-350/T-354 capture shows writes at
  `0xDDE–0xE5E`.
- The T-424 sitting log records the write+immediate readback at round start, then no REQ readback
  after any `0x1008`. The clobber timing is therefore **static/path CONFIRMED + live signature
  matching**, not a direct live capture of the post-warm-up bytes (PROVISIONAL on that instrument
  detail; UNKNOWN only if one rejects the deterministic open-path argument).

### 2.4 D1 conclusion

**D1 CONFIRMED — the REQ range is firmware-touched**, by `FUN_40034D48` on every successful
`0x1008` JPG open, twice per `0x1008`, starting at the round's **warm-up** before the payload is
armed (and again at the gadget pop and trigger). The writer's `OBJ0+0x428` store overwrites the
REQ magic deterministically; the REQ cannot survive the round's own three `0x1008` calls.

**Secondary layout observation (not the refusal cause, relevant to the fix):** the T-424 payload
code is 488 B at `[0x40E4EF10,0x40E4F0F8)` (`window [0x100E,0x11F6)`). The `FUN_40034D48`-safe
`OBJ1` middle span is `[0x40E4EEF8,0x40E4F0E8)` (`0x1F0 = 496` B); the T-424 code starts
`0x18` B into that span, so its last 16 B (`[0x40E4F0E8,0x40E4F0F8)`, pool words at `0x11E6..0x11F6`)
overlap `OBJ1+0x400..+0x410` writer fields. This did not fire because object 0 was selected;
if object 1 were selected, those pool words (including the `0x3F004000` / `0x1D406` gate literals
and the `0x4005B8C4` tail literal) would be overwritten. Any relocation/rebudget should fix this
too.

---

## 3. D2, D3, D4 — re-checks

### 3.1 D2 — descriptor arithmetic vs live map (REFUTED as cause)

- Held F99 map: `L1[0x780] = 0x7801D406`, `L1[0x781] = 0x7811D406`; all 124 sections
  `0x780..0x7FB` are `0x<idx>1D406`; `0x7FC..0x7FF` are `0x<idx>15406` (no different value in
  the committed map; 1,030 entries, checksum `0x75339074`).
- Payload path (code offsets, raw words asserted): `0x40E4EF58 ldr r1,[r0,#4]` (base);
  `lsr r3,r1,#20`; `lsl r3,r3,#2`; `add r2, =0x3F004000`; `ldr r2,[r2]`; `lsr r3,r3,#2`;
  `lsl r3,r3,#20`; `ldr r1,=0x1D406`; `orr r1,r3,r1`; `cmp r2,r1`; `bne refuse`.
  For base `0x78000000` (index `0x780`): slot = `0x3F004000 + 0x1E00 = 0x3F005E00`;
  expected = `(0x780<<20)|0x1D406 = 0x7801D406`; held map matches. All 62 sweep bases
  `0x78000000 + i*0x200000` (last `0x7FA00000`) match their held descriptors.
- Descriptor bits: `0x1D406` = section, base identity, AP=`101`, `XN=0`. Under the measured
  `SCTLR.AFE=1` (T-290), AP[2:1]=`10` ⇒ **PL1 RO / PL0 no access** (not PL0 RW); the payload is
  CPU0 PL1 read-only, so the READ is permitted. T-413's re-confirmation records the same live
  `0x780..0x7FB = 0x<idx>1D406`; T-416 validation confirms 124/124. The critic's F5 correction
  stands: held `0x7FC` is `0x7FC15406`, not `0x7FC1D406`; that index is only a potential
  31-B over-read target for the final chunk, not a base check (last base is `0x7FA00000`).
- Live re-confirmation: T-422 attempt 2/3 sweep records at base `0x78000000` (and the following
  bases through `0x7b88cc40`) all returned `status=1, count=352`; a different `L1[0x780]` would
  have made the payload refuse (`0xE0`). No later capture in the record shows a different
  `L1[0x780]`. The T-424 sitting log has no R0 live descriptor read (D2-04 check passes: only the
  R1 sweep line/refusal is present); a live map shift is possible in principle but has no record
  support.
- **Verdict D2: arithmetic and literals correct; descriptor is not the cause.**

### 3.2 D3 — build literal pool (REFUTED as cause)

Built payload `ad41a50a…` (488 B, SHA verified against both manifests and `code_len`), 456 B code
+ 32 B pool:

| Required literal | Where in built bytes | Value / decode | Source |
|---|---|---|---|
| REQ VA `0x40E4ECE0` | pool `0x40E4F0E0` (file off `0x1D0`); loaded at `0x40E4EF34` and `0x40E4EF88` | `0x40E4ECE0`; both loads resolve to that slot | `t424_sweep.s` `ldr r0, =__REQ_VA__`; builder substitutes `0x40E4ECE0` |
| REQ magic `0x31505753` | pool `0x40E4F0E4` (off `0x1D4`); loaded at `0x40E4EF3C`; compared at `0x40E4EF40` | `0x31505753` (bytes `53 57 50 31` = "SWP1") | `cmp r1, r2` vs magic literal |
| `0x200000` | **not a pool word**: `0x40E4EF4C mov r3,#0x200000` raw `0xE3A03602`; compare at `0x40E4EF50` | ARM rotated immediate decodes to `0x200000` | `.ldr r3, =0x200000`; clang encoded it as MOV (still exact/consistent) |
| `0x3F004000` | pool `0x40E4F0E8` (off `0x1D8`); loaded at `0x40E4EF64`; added at `0x40E4EF68` | `0x3F004000` | `.ldr r2, =0x3F004000` |
| `0x1D406` | pool `0x40E4F0EC` (off `0x1DC`); loaded at `0x40E4EF78`; OR at `0x40E4EF7C` | `0x0001D406` | `.ldr r1, =0x1D406` |

Other pool words also exact: OUT `0x40E4EB00` (`0x40E4F0D8`), counter compare `0x5A5A0001`
(`0x40E4F0DC`), marker `0x52454144` (`0x40E4F0F0`), worker `0x4005B8C4` (`0x40E4F0F4`). The
example REQ blob header is `magic=0x31505753, base=0x78000000, len=0x200000`, patterns byte-exact
at +40 (PEM 26 B), +66 (DER 24 B), +90 (B64 32 B). Builder constants and source placeholders match
(script checks). **Verdict D3: no build-literal defect.**

### 3.3 D4 — counter semantics (CONFIRMED normal; refines lead reading)

- **Mechanism:** T-283 C4 established — and the APP bytes assert — that one `0x1008` on a
  `0x3801` JPG performs **two** opens: open #1 at handler `0x402E9BF8` (header read) and open #2
  at the stat tail `0x40011C28` (`stat` → open `0x8001`), each reaching one k=1
  `AllocNode`/hook invocation. The k=1 hook therefore fires twice per `0x1008`. The T-424/T-422
  payload counter guard increments `[BUF+0x20]` on every invocation and acts only at
  `0x5A5A0001`; invocation #1 is the action, invocation #2 is a no-op (`bne exit_tail`).
- **T-424 two invocations:** seed `0x5A5A0000` → invocation #1 increments to `0x5A5A0001`, passes
  the guard, hits the clobbered REQ magic gate, writes status `0xE0` (`0x40E4F0C4/C8`), leaves
  count 0; invocation #2 increments to `0x5A5A0002`, `cmp #0x5A5A0001` fails, `bne exit_tail`
  with no status/count write. Final observed state = `(counter 0x5A5A0002, status 0xE0, count 0)`
  — exactly the sitting log. **Only invocation #1 evaluates the gates**; the "refusal across both
  invocations" is persistence of invocation #1's status through invocation #2's no-op, not two
  independent gate failures and not a transient race.
- **Prior rounds:** T-422 attempt 2 = 168,463 sweep records (168,464 `CAPTURED` including R0),
  attempt 3 = 14,617 sweep records (14,618 `CAPTURED`), total **183,080** accepted sweep rounds,
  0 FAIL / 0 REFUSED/STALE. Each T-422 round used the same three-call `0x1008` structure
  (warm-up, gadget pop, trigger) and the driver accepts any counter `!= seed` (`_ctr ==
  COUNTER_SEED` is the refusal condition); T-424's driver has the same counter condition and
  refuses on `_status != 1`. The counter `0x5A5A0002` is therefore **normal** (seed + 2 opens).
- **Verdict D4: CONFIRMED normal; not a cause.**

### 3.4 Alternative interpretations / blind spots

- **D1 alternative:** the observed `0xE0` could in principle come from the `len` gate or a live
  descriptor mismatch rather than the magic gate. The len gate could also be hit if object 1 is
  selected (long-name copy overwrites `REQ+8`), but the record's object-0 default + live
  `USBSTR.TXT` evidence + object-1 code-tail corruption argument favor object 0. The live
  descriptor gate is supported by the held map and T-422 live rounds, and no contradictory
  capture exists. The 0xE0 cannot distinguish magic vs len vs descriptor on its own; the writer
  path proves at least the magic word is overwritten before the payload regardless of object
  content, and the timing (warm-up before arm) makes a pre-payload clobber certain.
- **No direct live REQ bytes capture:** the sitting log has no readback of `0x40E4ECE0..ED60`
  after warm-up; the clobber-timing conclusion rests on the deterministic `0x1008`→open→writer
  path plus the matching live signature. A future read-only `0x1027` read of the REQ range after
  warm-up would be the direct confirmation, but no live work was done here.
- **Blind spots:** pointer-argument writers other than `FUN_40034D48` are not enumerated by the
  constant census (T-252/T-255 state); the object-selection state is a runtime value; T-424's log
  is the only live record of the refused round. No claim is made that a different writer could
  not also touch the range; D1 only requires the evidenced writer, which is sufficient.

---

## 4. REQ relocation decision input

**Decision:** the REQ range is **firmware-touched** (D1 CONFIRMED), so under the owner's fix spec
the **REQ relocates** to a span with live proof of being untouched by firmware (or the round must
otherwise eliminate the writer interaction; relocation is the owner's default).

**Constraints from the ownership map (all offsets relative to `REC=0x40E4DF02`):**
- **Forbidden directly:** `[0xDDE,0xDE2)` (`OBJ0+0x428` writer word = current REQ magic) and
  `[0xDE6,0xFE6)` (`OBJ1` long-name buffer; current REQ bytes 8–127), plus the other
  `FUN_40034D48` fields: OBJ0 `[0x9B6,0xBB6)` long-name and `[0xBB6,0xBC6)` short-name and
  `[0xDB6,0xDE2)` metadata; OBJ1 `[0xFE6,0xFF6)` short-name and `[0x11E6,0x1212)` metadata.
- **Writer-safe spans (from T-255/T-252):** `OBJ0` middle `[0xBC6,0xDB6)` = 496 B
  (`0x40E4EAC8..0x40E4ECB8`), `OBJ1` middle `[0xFF6,0x11E6)` = 496 B
  (`0x40E4EEF8..0x40E4F0E8`), and the 4-B gap `[0xDE2,0xDE6)` (`0x40E4ECE4..0x40E4ECE8`).
  Note the T-424 output `[0xBFE,0xD9E)` occupies part of OBJ0 middle.
- **Live proof across the T-422 168k rounds:** the T-422 sweep image `[0x40E4EF10,0x40E4F080)`
  (368 B, window `[0x100E,0x117E)`) lies inside OBJ1 middle writer-safe span and was written +
  executed successfully on all 183,080 accepted rounds after the same three `0x1008` calls. That
  is the strongest live proof of a firmware-untouched executable span in the record; it is
  **occupied by code** in the T-424 build (code+pool 488 B spans `[0x100E,0x11F6)`), and its tail
  16 B `[0x11E6,0x11F6)` also cross into `OBJ1+0x400` fields. There is **no 128-B empty span
  with a 168k-round live proof** in the record: a relocation must repack/shrink code and REQ
  within the writer-safe live-proven region, or add an explicit per-round post-`0x1008` rewrite +
  readback/stability check (a design change, not just an address swap), or otherwise create live
  proof for a chosen span. The T-356 spans (`stubs [0x9FE,0xBAE)` inside OBJ0 long-name buffer;
  `output [0xBFE,0xD9E)` in OBJ0 middle; `install [0x100E,0x11BE)` in OBJ1 middle) have zero
  constant references but are not all safe: stubs are in the long-name write span; the other two
  are in writer-safe middles.
- **T-424 canary note:** the validator's arithmetic canary address range
  `[0x40E4ECA0,0x40E4ECE0)` (`[0xD9E,0xDDE)`) overlaps `OBJ0` metadata fields
  `[0x40E4ECB8,0x40E4ECE0)` (`[0xDB6,0xDDE)`) on its last 0x28 B; the T-424 driver does not
  actually write those bytes (the S4 emulator's canary was a test-only device), but any future
  live canary placed there would itself be exposed to the same writer.

---

## 5. Grades / handoff

| Claim | Grade |
|---|---|
| D1: REQ range is firmware-touched by `FUN_40034D48`; object-0 writer at `OBJ0+0x428` = REQ magic; object-1 writer overwrites OBJ1 long-name = REQ+8 | **CONFIRMED (static bytes + path)** |
| D1: clobber occurs during the warm-up `0x1008` before payload arm; T-424 rounds never rewrite/re-read REQ after warm-up | **CONFIRMED (driver source + deterministic writer path); live exact write PROVISIONAL (no direct post-warm-up REQ capture)** |
| D1: T-424 object 0 selected (not object 1) | **PROVISIONAL** (static default + T-251 live object0 observation + clean code-tail return; no selector read in sitting log) |
| D2: descriptor arithmetic/literals correct and held map matches all 62 bases; no different live `L1[0x780]` in record | **CONFIRMED** (held map + T-422 live acceptance + T-413/T-290/T-416 re-confirmations; T-424 log has no R0 capture) |
| D3: all required literals byte-exact in built payload and consistent with source/builder | **CONFIRMED** |
| D4: counter seed+2 is the normal two-open (`0x1008`) pattern; invocation #2 is a no-op; refusal is persistent from invocation #1 | **CONFIRMED** (T-283 + T-422 183,080 records + payload bytes + T-424 log) |

- **No Linear writes; no firmware bytes changed.** Deliverables: this report and
  `scripts/disassembly/t425_refusal_diagnosis.py`.
- **Single best next input for the T-424 fix design:** the exact ownership map in §2.1/§4 (REQ
  magic at `OBJ0+0x428`; REQ+8..127 in `OBJ1` long-name buffer; writer path/warm-up timing) and
  the relocation constraint: choose a writer-safe span with live proof (the T-422-proven
  `[0x40E4EF10,0x40E4F080)` region is the only 183k-round live-proven range and is occupied by
  code; 488 B code + 16 B overrun also needs repacking). A read-only `0x1027` read of
  `[0x40E4ECE0,0x40E4ED60)` after warm-up in a future owner-approved round would directly observe
  the clobber bytes and complete the PROVISIONAL live-timing step.

*Offline, read-only. Report defects; do not fix them in others' files. The lead owns canonical
grades and Linear integration.*
