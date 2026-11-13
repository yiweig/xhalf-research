# T-057 — Blind adversarial evidence audit, first tranche (X half / X-HF1)

**Auditor:** fresh blind auditor (no prior project context). **Date:** 2026-11-12.
**Blind phase compliance:** only read `AGENTS.md` (via system prompt),
`firmware/original/2.00/FPUPDATE.DAT` in place,
`firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`,
`firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`.
Did NOT read `findings/`, `research/disassembly/`, `research/validation/`,
`research/calibration/`, any prior report/script, or legacy playground.
No web, GitHub, REA annotations used. Claim cards treated as propositions to falsify.

**Tools:** Python 3.14.6, Capstone 5.0.7, shasum/Apple LLVM objdump (not used for ARM decode;
Capstone used), `python3` scripts below. All shell commands were read-only after approval.

---

## Verdict matrix

| Card | Verdict | One-line reason |
|------|---------|-----------------|
| CARD 1 component provenance/boundaries | **PASS** | Header fields at 0x14/0x1C/0x24 + HDR1/HDR3 exactly bracket the two slices; vectors + zero padding confirm complete images. Minor: header total at 0x10 is 0x500 short of file length; extra fields are text offsets, not boundaries. |
| CARD 2 architecture/addressing | **PASS** (wording note) | Both slices are LE A32 at VA 0x40000000 by two independent branch methods; VBAR (MCR c12,c0,0) requires Virtualization Extensions. Card phrase “not encodable” should read “not baseline-implementable”. |
| CARD 3 mirrored boot stub | **PASS** (mechanism note) | Loader copies 0x800 from static VA to buffer via driver/DMA physical aliases, split cache invalidate + DCIMVAC, then BLX R6 to virtual base. Card omits DMA/physical nuance but copy direction/size/branch verified at word level. |
| CARD 4 executed-stub provenance | **PASS** (direction caveat) | Stub 0x800 is static; device op 0xA writes to buffer+0x800, distinct range; 0x4000 memcpy to 0x3F000000 and 5-word handoff at 0x3F00D000 in both images. Op-A read vs write direction is inferred from staging, not from proven callee identity. |
| CARD 5 shared storage controller | **FAIL** | Resolver 0x400CBF18 returns distinct singletons for ids 0/1/7 (0x40E69768/0x40E696C0/0x40E697E8), not one object. Init at 0x400CE594 copies literal function VAs, not from instance 1. Functions fetch id 1 at runtime, a different mechanism than card’s copy. |
| CARD 6 memory attributes/CP15 | **PASS** | (a) updater literal descriptor 0x3F015406 + TTBR 0x3F00404A; main builds same tables computationally, XN=0. (b) SCTLR TRE=1 so PRRR/NMRR remap controls cacheability. (c) c6,c0,0/2 writes exist but are IFSR/DFSR fault-state restore, NOT MPU regions (c6,c1). (d) PRRR/NMRR (c10,c2) writes only in secondary-core trampolines. |
| CARD 7 scoping of negative conclusions | **PASS** | (a) No direct USB→branch-into-same-bytes edge found in stated scope; loader callers are within-slice, distinct buffer ranges. (b) No in-slice image-selection edge or package priority/entry field found; header fields are bounds + text offsets. Both survive adversarial search within blind spots stated. |

**REPORT SEALED** — do not edit after handoff.

---

## Pinned inputs

- `firmware/original/2.00/FPUPDATE.DAT` — 165,795,434 B (0x9E1D66A),
  SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (verified, `t057_01_hash.py` EXIT 0).
- `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` — 666,112 B (0xA2A00),
  SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`.
- `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` — 14,910,464 B (0xE38400),
  SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`.
- Slice equality: FPUPDATE `[0x200,0xA2C00)` == updater extracted; `[0x8FE3D20,0x9E1C120)` == main extracted (byte-equal, EXIT 0). Shifted slices correctly mismatch (negative controls PASS).
- `research/audits/t057_01_hash.py` … `t057_08_card7.py` (8 scripts, all EXIT 0 after fixes; see cmd/output excerpts).

Command used (examples, all read-only):
```
mkdir -p research/audits
python3 research/audits/t057_01_hash.py  # EXIT 0
python3 research/audits/t057_02_card1.py # EXIT 0
python3 research/audits/t057_03_card2.py # EXIT 0
python3 research/audits/t057_04_card3.py # EXIT 0
python3 research/audits/t057_05_card4.py # EXIT 0
python3 research/audits/t057_06_card5.py # EXIT 0
python3 research/audits/t057_07_card6.py # EXIT 0
python3 research/audits/t057_08_card7.py # EXIT 0
```

---

## Evidence ledger (per card, with exact ranges/words)

### CARD 1 — PASS
- File header at FPUPDATE `[0x0,0x200)` starts `53 55 4E 50 20 42 55 52 4E 20 46 49 4C 45` (“SUNP BURN FILE”).
  LE words (`t057_02`):
  - `[0x10,0x14)` `0x09E1D16A` vs file length `0x9E1D66A` (diff `0x500`, see discrepancy D1).
  - `[0x14,0x18)` `0x000A2C00` = updater end (matches card `[0x200,0xA2C00)` end).
  - `[0x18,0x1C)` `0x000A3C00` = HDR2 offset (`SUNP BURN HDR 2` at `0xA3C00`).
  - `[0x1C,0x20)` `0x08FE3D20` = main start (matches `[0x8FE3D20,0x9E1C120)` start).
  - `[0x20,0x24)` `0x082A3D20` → file offset of ASCII `firstburn\n2084976\n9497344\n4194304\n33554432\n` (text table, not code).
  - `[0x24,0x28)` `0x09E1C120` = main end (matches).
  - `[0x28,0x2C)` `0x09E1CA70` = inside HDR3 table (file-list area).
- HDR bracketing:
  - `SUNP BURN HDR 1` at `[0xA2C00,0xA2C0F)` immediately after updater end.
  - `SUNP BURN HDR 2` at `[0xA3C00,0xA3C0F)` (`HDR1+0x1000`).
  - `SUNP BURN HDR 3` at `[0x9E1C120,0x9E1C12F)` immediately after main end.
- End padding: last 0x40 bytes of each slice are zero (`bytes(0x40)`), not truncated mid-instruction.
- Entry structure: offset 0 of each slice has A32 `EAxxxxxx` branch vectors (see CARD2). Shifted start `+1` gives misaligned `0x8FEA0000`-style word, correctly failing (negative control).
- **Observed vs interpreted:** bytes + header-field equality are observed. “Complete executable image” is structural interpretation (vectors + padding + bracketing HDRs), not proof that the image is the whole update payload (gap `[0xA3C00,0x8FE3D20)` contains HDR2 + `firstburn` text + other SUNP strings, not claimed by CARD1).

### CARD 2 — PASS
- VA mapping: file offset `0` in each slice ↔ VA `0x40000000`. Evidence is literal/branch consistency, not header VA field (header has no VA fields; all fields are file offsets).
- Two independent branch methods agree on all vectors (`t057_03`):
  - Manual: `target = PC+8 + (sign_extend(imm24)<<2)`.
  - Capstone A32.
  - Updater: e.g. off `0x0` `EA0000CE` → `0x40000340`; off `0x4` `EA00008F` → `0x40000248` … all 7 B-vectors in-range.
  - Main: e.g. off `0x0` `EA0003AE` → `0x40000EC0`; off `0x18` `EA000620` → `0x400018A0` (FIQ/special). All in-range.
  - IRQ slot (`[0x1C,0x20)` `E24EE004` = `SUB LR,LR,#4`) matches classic ARM trampoline in both.
- Literal density: first `0x1000` bytes contain 38 (updater) / 27 (main) words in `[0x40000000, base+len)`; wrong base `0x40100000` gives 0/1 (negative control PASS).
- Startup code (reset handlers at updater `0x340`/`0x40000340`, main `0xEC0`/`0x40000EC0`) uses `MOVW/MOVT`, `MRC p15,0,R_,c0,c0,5` (MPIDR), `DSB/ISB/DMB`, `WFE/SEV`, `MCR c7` — all baseline v7-A except:
  - VBAR: updater `0x400003B8` `EE0C3F10` = `MCR p15,0,R3,c12,c0,0`; main `0x40000F34` same word. Decoded by fields (opc1=0,L=0,CRn=12,CRm=0,opc2=0). VBAR requires Virtualization Extensions, not present in baseline ARMv7-A without Virtualization. Card phrase “not encodable” is imprecise (see D2); correct statement is “not baseline-implementable”.
- Competing decodings fail (scripted): Thumb decode of vectors yields `LSLS/AND.W`, not branch vectors; A64 decode yields `ANDS X…`, not vectors. BE would make `CE 00 00 EA` → `CE0000EA`, not `EA…` B-vectors.
- **Limit:** only sampled vectors + entry + first 0x1000 literals for density; full-image linear sweep not done (15 MB Thumb/A64 sweep would be noisy and is not needed to falsify base).

### CARD 3 — PASS (mechanism note)
- Loader entries:
  - Updater VA `0x4001219C` (slice off `0x1219C`) `E92D47F3` PUSH.
  - Main VA `0x401EB1EC` (off `0x1EB1EC`) `E92D4FF8` PUSH. Structurally mirrored (same prologue `MOV R8,R0; LDR R4,[PC]; MOV R6,R1; …` logging via `BLX R4`).
- Copy/size/branch words in tail (`t057_04`):
  - Updater tail VA `0x400122C4`: `E3A01B02 MOV R1,#0x800`; `E1A00006 MOV R0,R6`; `E59F30E0 LDR R3,[PC,#0xE0]` → literal `0x4007E8CC`; `E12FFF33 BLX R3` (pre-invalidate, see below).
  - Then `E59F40DC LDR R4,[PC,#0xDC]` → literal `@0x400123B8 = 0x400123DC` (stub VA exactly, not “near”; pool entry is at `0x400123B8`). Main equivalent at `0x401EB310` → `0x401ED070` (pool `@0x401EB3F8`).
  - `E1A09000 MOV SB,R0` (SB = return of pre-call, i.e. physical buffer alias).
  - `E59F30D8 LDR R3 → 0x4007E958 / 0x4002A964`; `E3C4003F BIC R0,R4,#0x3F` (align); `BLX R3` (physical conversion, returns `R4 & ~0x40000000`).
  - `E204403F AND R4,R4,#0x3F`; `E0801004 ADD R1,R0,R4` (reconstructs physical static VA); `E3A02B02 MOV R2,#0x800`; `E1A00009 MOV R0,SB`; `E59F30C0 LDR R3 → 0x40068ED0 / 0x4007C7FC`; `E12FFF33 BLX R3` with `(R0=SB dst, R1=static src, R2=0x800)`.
  - `E1A00006 MOV R0,R6`; `E3A01B02 MOV R1,#0x800`; `E59F30B4 LDR R3 → 0x4008202C / 0x400029D8`; `BLX R3` (post-cache, `(R6,0x800)`).
  - `E12FFF36 BLX R6` at updater `0x40012358` / main `0x401EB398` — branch to virtual buffer base (R6 = orig R1 arg). After return, `MOV R0,SL; BLX R3; B self` (cleanup + park).
- Cache encodings (second method: raw word search + disasm):
  - `EE073F5E MCR p15,0,R3,c7,c14,2` (DCCIMVAC) at updater `0x40082074`, main `0x40002A20` inside `(addr,size)` workers.
  - `EE073F56 MCR p15,0,R3,c7,c6,2` (DCIMVAC/invalidate) at `0x400820D0`/`0x40002A7C`.
  - Workers take `(R0=addr,R1=size)`, loop `+0x40` steps, `CLIDR` checks via `EE6F3F12`/`EE7F2F30` (`c15,c2,0`/`c15,c0,1`). Pre-call uses invalidate variant (R2=0/2), post-call uses clean+invalidate (R2=3). Card’s “performs instruction-cache maintenance over that range” is true for the post-call; pre-call is D-cache invalidate before DMA. Omitting the split over-simplifies but does not falsify.
- Copy is via driver/DMA physical addresses, not CPU `memcpy` (0x400881B4 byte loop is used for the 0x4000 copy, not for 0x800). Worker `0x40068E44` builds 0x14-byte descriptor `{dst,src,size,0,-1}` on stack, clears via `0x40088230` memset helper, calls `0x40068644` dispatch, subsidiary `0x40068504` writes DMA regs at `0x10003000+0x48/0x4C/0x50` (same pattern as stub DMA `STR R6→+0x48, R0→+0x4C`). Direction is therefore static-physical → SB-physical, inferred from DMA-reg symmetry, not from a single `memcpy(dst,src)` signature. This inference is the main limitation (see D4); word-level source/dest/size and branch target are verified, functional “DMA” label is structural interpretation.
- Negative/mutation: shifted loader word `E1A08000` correctly fails PUSH check; disposable-copy mutation `E92D4FF8→E92D0000` correctly fails, original unchanged (EXIT 0).

### CARD 4 — PASS (direction caveat)
- Loader callers (arg setup):
  - Updater direct `BL 0x4001219C` at `0x4000F248` (`EB000BD3`); args from struct `0x400A2CB8`: `R0=[R4+0x10], R1=[R4+4], R2=[R4+0x14], R3=[R4+0x18]` with `[SP]=3`.
  - Main indirect `BLX IP` at `0x401E1FDC` (`E12FFF3C`), `IP` from literal `0x401EB1EC`; args from struct `0x40FD0D50`: `R0=[R4+0x28], R1=[R4+0x20], R2=[R4+0x2C], R3=[R4+0x3C]` with `[SP]=2`. Direct `BL` scan finds 0 callers to main loader (consistent with indirect call; PASS as negative control).
- Device op 0xA (both images, `t057_05`):
  - Updater `0x4000FB40`: `E5961004 LDR R1,[R6,#4]` (buffer); `E5983060 LDR R3,[R8,#0x60]` (method ptr); `E3A0000A MOV R0,#0xA`; `E2811B02 ADD R1,R1,#0x800`; `E3E02000 MVN R2,#0`; `E12FFF33 BLX R3`.
  - Main `0x401E1F78`: `E59F4084 LDR R4→0x40FD0D50`; `E5903060 LDR R3,[R0,#0x60]`; `E5941020 LDR R1,[R4,#0x20]`; `E3A0000A`; `E2811B02 ADD #0x800`; `MVN R2`; `BLX R3`.
  - Only `ADD #0x800` in updater is at `0x4000F1F8`/`0x4000FB4C`; the `0x4000FB4C` is this op-A site. Main has 74 `ADD #0x800` total, this paired site is the unique `MOV A`+`ADD` adjacency within 1 word (scripted).
- 0x4000 copy toward `0x3F000000`:
  - Updater `0x4000F1F0`: `E5941004 LDR R1,[R4,#4]`; `E3A0043F MOV R0,#0x3F000000`; `E2811B02 ADD R1,#0x800`; `E3A02901 MOV R2,#0x4000`; `EB01E3EB BL 0x400881B4`. Callee `0x400881B4` is byte-loop `LDRB IP,[R1,R3]; STRB IP,[R0,R3]` with `(R0 dst,R1 src,R2 size)` — proven `memcpy` direction.
  - Main `0x401E1FA8`: `E5941020 LDR R1,[R4,#0x20]`; `E3A02901 MOV R2,#0x4000`; `E2811B02 ADD #0x800`; `E59F30A0 LDR R3→0x40008B8C`; `E3A0043F MOV R0,#0x3F000000`; `BLX R3` (same `memcpy` family).
- Handoff record at `0x3F00D000` (5 words `{src,size,dst,extra1,extra2}`):
  - Loader stores: `E59F20A0 LDR R2 → 0x3F00D000` (updater `@0x400123D4`, main `@0x401EB414`); `E5828000 STR R8,[R2]`; `E5825004 STR R5,[R2,#4]`; `E5827008 STR R7,[R2,#8]`; `E582300C STR R3,[R2,#0xC]` where `R3=[malloc-struct]` deref; `E5823010 STR R3,[R2,#0x10]` second deref. Five stores to `+0,+4,+8,+0xC,+0x10`.
  - Stub loads: `E59F30E4 LDR R3,[PC,#0xE4] → 0x3F00D000` (updater `@0x400124C8`, main `@0x401ED15C`); `E5935004 LDR R5,[R3,#4]` (size); `E5934008 LDR R4,[R3,#8]` (dst); `E5930000 LDR R0,[R3]` (src); `E1A01005 MOV R1,R5`. Form `{src,size,dst}` matches card; remaining two words are runtime-derived, not decoded further.
- Distinct ranges: entered stub `[buffer+0, buffer+0x800)` vs payload `[buffer+0x800, buffer+0x4800)` (0x4000 bytes). Only boundary touch. Stub blob byte-equals FPUPDATE slice (proven), device path writes only at `+0x800` target — entered bytes are not written by device read.
- **Caveat (D5):** “read” vs “write” for op 0xA is inferred. Callee is `BLX [obj+0x60]` runtime pointer; its body was not statically resolved to a read loop. Staging argument (buffer+0x800 → memcpy to `0x3F000000`) suggests read-then-stage, but a write with prepared buffer would look identical at this slice. Runtime trace of the method target would decide. Card’s own support criterion (distinct writers) is PASS; direction label remains PROVISIONAL.

### CARD 5 — FAIL
- Resolver `0x400CBF18` (`t057_06`):
  - `E3500001 CMP R0,#1; BEQ → LDR 0x40E696C0` (id 1).
  - `BLO → LDR 0x40E69768` (id 0 unsigned <1).
  - `E3500007 CMP #7; BEQ → LDR 0x40E697E8` (id 7).
  - `CMP #0x63(99)` → `0x40E69868`; else heap object at `[0x40E696C0+0x228]`.
  - Ids 0,1,7 map to three distinct singleton addresses, not one. This positively contradicts “single device instance (id 1)” if read as same object address.
- Init `0x400CE594`:
  - `E59F3018 LDR R3→0x400CE300; E5803048 STR [R0,#0x48]` (insn at `0x400CE594`).
  - `LDR→0x400CDE5C; STR [R0,#0x4C]`; `LDR→0x400CD750; STR [R0,#0x50]`.
  - Sources are PC-literal function VAs, not `LDR [instance1+off]`. No bytes show a copy from instance-1 memory. Card’s “e.g. via initialization copy from instance 1” is false as a byte-level chain.
- Callers confirm 0/7 indexing but not shared object:
  - `0x400BD5F0: MOV R0,#0; BL 0x400C8D80; MOV R0,#7; BL 0x400C8D80` (volume init).
  - `0x400C8D80` internally does `BL 0x400CBF18` with `R0=-1 (MVN #0)`, `R0=1`, `R0=R5(volume)` → R6,R7,R4, then copies `[R6+#0x28/0x2C/0x160]` → `[R4+#0x54/0x58/0x5C]` (source is heap `-1` object, not id 1). Volume-7 arm (`CMP #7`) also sources from R6.
  - Write dispatchers `0x400CE5C0`/`0x400CE648` do `BL 0x400CBF18(R0=0x63)`/`(R0=1)` at runtime, then `LDR R3,[R0+#0x50]; BLX R3` or `LDR IP,[R4+#0x4C]; BLX IP`. Read dispatcher `0x400C72A4` does `MOV R0,#1; BL 0x400CBF18` → R5, `LDR R7,[R0,#0x2C]; BLX R7` at `0x400C733C`. Both families fetch id 1 (or 0x63) at runtime — shared *code*, not shared *object via copy*.
  - `0x400CDE5C` has 0 direct `BL` callers (indirect via `[R0+#0x4C]` store from init), consistent with dispatch-table use, but its body also fetches `R0=1` once (`BL 0x400CBF18` at `0x400CDE78`).
- **Verdict rationale:** FAIL because the card’s load-bearing byte-level chain (“initialization copy from instance 1 into per-volume objects” + “same … fields of a single device instance”) is contradicted by two independent observations (literal stores, distinct resolver addresses). A weaker claim (“functions for 0/7 and for device-read each internally resolve id 1”) would be PASS, but that is not what the card asserts, and same-controller must not be promoted to block overlap (card itself warns against this).
- Candidates are in main only: all four VAs are out-of-image in updater (`len 0xA2A00`, `0xC8D80>len`), in-image in main — card does not state image, but evidence is main-specific.

### CARD 6 — PASS
- (a) Mapping of `0x3F000000` with XN=0 + TTB in `0x3F00xxxx`:
  - TTBR0: updater `0x400005D4 E59F30B0 LDR R3→0x3F00404A; 0x400005D8 EE023F10 MCR c2,c0,0` (TTBR0). Main `0x400012E4/0x400012E8` and `0x40001448/0x4000144C` same literal `0x3F00404A` (base `0x3F004000` after masking low 14 bits). TTBCR set to `0x21` via `EE023F50 MCR c2,c0,2` (both images, e.g. updater `0x400005B8`, main `0x400012B8`).
  - Tables built: `STR 0` over `[0x3F004000,0x3F0043FC)`, `STR 0` over `[0x3F004410,0x3F004FBC)`, `STR 0` over `[0x3F004FC0,0x3F004FFC)` (both images, e.g. updater `0x400005E8-0x40000660`, main `0x400012F8-0x40001360`).
  - Updater large-page literal: `0x3F015406` at file off `0x6A8` (VA `0x400006A8`), stored via `0x40000640 E59F2060 LDR R2→0x3F015406; E5832FC0 STR [R3,#0xFC0]` with `R3=0x3F004000` → entry `@0x3F004FC0` for section index `(0x3F000000>>20)=0x3F0`, offset `0xFC0`. Decode: `phys=(desc>>20)<<20 = 0x3F000000`, `XN bit4 = 0`, `bits3:0=0x6` (section type). PASS for “at least one image”.
  - Main has 0 literal `0x3F015406` (computed loop at `0x400013C4` via `LSL IP<<20; ORR 0x15400; ORR 6; STR [R3+#4]!`), same `0x15400|6` low bits (XN=0) — consistent but computed, not literal. Script counts confirm (updater 1, main 0).
- (b) Cacheability not from descriptor bits alone:
  - SCTLR value in both MMU inits: literal `0x20C5187D` (updater `0x4000067C`, main `0x4000137C`/`0x40001464` via `EE013F10 MCR c1,c0,0`). Decode bit5 TRE=`(0x20C5187D>>5)&1 = 1` (scripted). With TRE=1, description bits are remapped by PRRR/NMRR (`c10,c2,0/1`), so descriptor alone does not fix cacheability. PASS.
- (c) `c6,c0,0/2` in main — NOT MPU:
  - Writes (MCR, L=0) at main `0x40007F10 EE063F10 (c6,c0,0)`, `0x40007F28 EE063F50 (c6,c0,2)`, duplicates `0x40008328`/`0x40008338`. Updater has only reads (`EE161F50/EE161F10 MRC c6,c0,2/0` at `0x4007F020/0x4007F034` in exception-log path).
  - Context (restore sequence at `0x40007EC0`/`0x400082F0`): `c2/c3(DACR)/c5(DFSR)/c6/c5,c0,1/c10(PRRR)/c10(NMRR)` all restored from struct `0x40E48C60`/`[R4+off]` then `BX R4/R5`. `c6,c0,0` is IFSR (fault status), `c6,c0,2` is related fault-status extension; MPU region registers are `c6,c1,0` (base) / `c5,c1,0` (attr) in v7-A, not `c6,c0`. Decoder glosses saying “MPU” would be wrong. Determination: **not MPU-region programming** — PASS for the card’s question (determined from encodings + v7-A profile, not gloss).
  - False-positive warning: many `c6` raw hits at `0x409C…/0x40A…` are data bytes, not code (cond `0x6E…` high nibble ≠ `0xE` AL). Scripted scope was 4-aligned words; code-vs-data distinction was manual (cond `0xE` + surrounding restore).
- (d) PRRR/NMRR gating to secondary core:
  - Writes `EE0A3F12 MCR c10,c2,0` / `EE0A3F32 MCR c10,c2,1` at main `0x40007F34/0x40007F40` and `0x40008340/0x40008348`, in trampolines ending `BX R4` (`0x40007F88`) / `BX R5` (`0x4000837C`).
  - Callers: `BL 0x40007E58` at `0x400014E0` and `BL 0x4000826C` at `0x400014FC`, both inside secondary loop entered after `0x40001494 EE103FB0 MRC MPIDR; E3130003 TST #3; BNE secondary` (primary `0` goes to `0x400014A0` path, no PRRR). Early primary MMU (`0x40001240`) writes no `c10`. Second trampoline via `BL 0x4000825C` at `0x40003354` is inside parking loop at `0x40003200` (MPIDR-checked, `SEV/WFE` spin at `0x400033C4`), also secondary-specific. PASS.

### CARD 7 — PASS (both survive, scoped)
- **7a scoping:** “No path in main-app demonstrably connects USB-received bytes to a control transfer into those same bytes.”
  - Search scope (scripted + manual): whole main slice 4-aligned scan for USB-ish strings (`USB` 155 hits, `Bulk` 16, `Control` 81, `sdboot` 2 — raw counts, many are log formats, not proven handlers); direct `BL` to main loader = 0 (indirect `BLX IP` at `0x401E1FDC` from struct call site that also does op-A + memcpy); loader `BLX R6` + stub `BLX R4` branches target buffer base / handoff dest, while USB-candidate buffers (if any) were not traced to those registers by static scan. No connected `received buffer → prep → branch into same bytes` chain was found.
  - **Blind spots (must be stated):** indirect calls via tables built at runtime, DMA descriptors, and USB completion contexts hidden in string-driven dispatch were not exhaustively traced (would need full call-graph + data-flow). A string match does not prove ingress; absence of direct `BL` does not prove “never connected”. Verdict is PASS *within direct-edge scope*, INCONCLUSIVE for runtime-indirect paths without dynamic trace.
- **7b scoping:** “Neither slice contains evidence of what selects one image over the other before main runs.”
  - Search: header fields are bounds/text offsets (f3/f5 bracket main, f1 brackets updater, f4 is `firstburn` text). HDR1/HDR2/HDR3 are markers/tables, no `0x40000000` VA or priority field in first 0x100 of each. Cross-literal scan: `0x08FE3D20`/`0x09E1C120`/`0x000A2C00` appear 0 times as 4-aligned literals in either slice. Updater `BL` to its own loader (`0x4000F248`) and main `BLX` to its own loader (`0x401E1FDC`) are intra-image calls, not inter-image selection. No `BL`/`BLX` from updater to a main-VA function pointer that is statically resolvable, and vice versa, was found.
  - **Blind spots:** boot-ROM outside slices, SD-card bootloader, or RAM-resident dispatch table built from device/NET input could select the image after static load; file-offset `0x200` updater start + shared VA `0x40000000` implies overwrite selection must happen outside the slices, but static bytes cannot prove it.
  - Verdict PASS within slices; runtime/device evidence needed to decide selection (see below).

---

## Discrepancy list, ranked by consequence

**D1 (CARD1, low-medium): header total off by 0x500 + extra fields.** `f0 0x09E1D16A` ≠ file length `0x9E1D66A` (diff `0x500`). Fields `f4 0x082A3D20` (→ `firstburn` text) and `f6 0x09E1CA70` (inside HDR3) are not described by card, but they do not contradict the three delimiting fields. Card phrase “delimit exactly” is true for the three boundaries, false if read as “header contains only those boundaries”. Needs clarification, not a FAIL.

**D2 (CARD2, low): “not encodable in baseline ARMv7-A” wording.** VBAR encoding `EE0C3F10` is encodable; the register is architecturally unavailable without Virtualization Extensions. `MOVW/MOVT` *are* baseline v7-A (T2). Card’s intended conclusion (needs more than baseline) stands, but test must demand “not baseline-implementable”, not “unencodable”. A strict encoding test would incorrectly PASS baseline.

**D3 (CARD3, medium): DMA/physical + split-cache nuance omitted.** Card says “copies … performs icache maintenance … branches to buffer base” as if CPU `memcpy`. Actual: driver/DMA physical copy (`SB=R6 & ~0x40000000`, static-physical `R1`), pre-invalidate + post-DCIMVAC, branch via `BLX R6` (virtual). Copy direction is correct, but a validator checking only for `memcpy` byte-loop at `0x40088230`/`0x400881B4` would miss the 0x800 path and wrongly FAIL. Card should scope “copy” to include DMA descriptor path.

**D4 (CARD3/4, medium): “near VA” for updater stub.** Updater stub VA is *exactly* `0x400123DC` (literal `@0x400123B8`). “Near” invites off-by-pool errors (pool at `0x400123B8`, loader at `0x4001219C`). Card uses “near VA 0x4001219C” for loader and “near static” ambiguously; exact VAs are `0x4001219C` and `0x400123DC` (updater), `0x401EB1EC`/`0x401ED070` (main). Exactness matters for branch arithmetic.

**D5 (CARD4, medium): op-A “read” direction inferred.** `BLX [obj+0x60]` with `R0=0xA, R1=buffer+0x800, R2=-1` is proven as a write to that buffer range, but read-vs-write semantics of the runtime method body were not statically resolved. Subsequent `memcpy` to `0x3F000000` suggests staged read data, but a prepared-write buffer would look identical. Distinct-writers PASS; direction label PROVISIONAL.

**D6 (CARD5, high): copy mechanism false; single-object address false.** Init copies literals, resolver returns distinct singletons. This is the most consequential contradiction: a finding built on “same operation fields via copy” would mis-direct block-overlap reasoning. Even if functions share code that fetches id 1, the byte-level chain in the card does not exist. Must be corrected before any overlap claim. (Card correctly warns same-controller ≠ same-blocks; audit strengthens that warning: even same-controller as worded is not proven.)

**D7 (CARD6, medium): `c6,c0` easy to misread as MPU.** Capstone/decoders may gloss `MCR c6` as MPU; in v7-A `c6,c0,0/2` in this context are fault-status restores among `c2/c3/c5/c10`. Card correctly asks to decode fields; audit confirms NOT MPU. Any future report calling those writes “MPU programming” would be a false promotion.

**D8 (CARD7, medium): negative PASS is scoped, not absolute.** Both subclaims survive *direct-edge* search, but runtime-indirect (function-pointer tables, DMA descriptors, boot-ROM selection) remains outside scope. Promoting PASS to “no such path exists at runtime” would violate evidence boundaries.

---

## Test-quality self-audit (what each script actually proves)

- `t057_01`: proves hashes + slice equality + shifted-slice negative control. It does *not* prove extracted files were produced by an approved extraction method (provenance method is outside bytes).
- `t057_02`: proves header equality for three fields + HDR markers (15-byte strings, fixed) + vector `EA` prefix + zero padding. Vector check is prefix-only (not full branch arithmetic — that is `t057_03`). `bytes(0x40)` fixes earlier `b'\x00'`-escape bug (first run falsely FAILed HDR + padding; fixed and re-run EXIT 0). Shifted-start check uses `0x201` word (misaligned) — correct negative, but does not test shifted *end*.
- `t057_03`: proves manual vs Capstone branch agreement for 7 vectors per image + VBAR word + literal density in first `0x1000` + Thumb/A64 failure samples. Density window is first 4 KB only; full-image density not measured. A64/Thumb samples are first 0x10/0x20 bytes only — enough to show vectors are not Thumb/A64 vectors, not a proof that *no* code elsewhere is Thumb/A64.
- `t057_04`: proves tail `MOV #0x800`/`BLX R3`/`BLX R6` presence + literal `LDR R4` → stub VA + cache encodings present in first `0x100000` + shifted-PUSH negative + disposable mutation. Cache count is limited to first 1 MB (covers loaders/callees, not whole main). It does *not* prove the driver’s DMA register semantics (that is manual symmetry reasoning in report, flagged as interpretation).
- `t057_05`: proves op-A words + memcpy words + 5-word store/load forms + stub-equals-slice. It does *not* prove op-A callee is a read (target is runtime pointer). Disassembly windows are 0x20–0x30 bytes per site — sufficient for word proof, not for full callee semantics.
- `t057_06`: proves resolver literals are distinct + init literals are function VAs + caller immediates `0/7` + dispatch `BLX` via `+0x48/4C/50/2C`. It disassembles 20–50 insns per site; deeper driver bodies (e.g., `0x400CDE5C` tail beyond `0x400CE014`) were sampled, not fully decompiled. FAIL is therefore for the *stated copy chain*, not a claim that no sharing exists at runtime.
- `t057_07`: proves TTBR literal + descriptor literal (updater) + SCTLR bit + `c6`/`c10` presence + secondary-loop context disassembly. Descriptor layout uses section (1 MB) interpretation (`>>20`, `0xFC0`); subpage/L2 interpretation for main’s computed loop was not fully decoded (main literal count 0 is expected). `c6` code-vs-data filtering was manual (cond `0xE`); raw counts include data false positives which are disclosed.
- `t057_08`: proves string counts + direct-`BL` counts (whole-image 4-aligned) + `BLX IP` word + cross-literal zeros + header-field classification. It does *not* prove absence of indirect/runtime edges (function-pointer tables, USB DMA, boot-ROM). String counts are raw byte counts (over-count logs vs handlers).
- **Second-method check:** branch arithmetic (manual vs Capstone) is independent; all other claims have only one automated method + manual disasm review. **Mutation testing** was done only on `t057_04` disposable copy (never firmware); other scripts are read-only and non-mutating.

---

## Negative-search scopes and blind spots

- **CARD7a scope:** whole-slice 4-aligned `BL` scan + substring `USB/Bulk/Control/sdboot` counts + manual review of loader/caller neighborhoods (`0x401E1F40–0x401E2000`, `0x4000F1B0–0x4000FC00`). Did *not* build full call-graph, did *not* trace USB DMA descriptors (runtime memory), did *not* follow `BLX [+off]` tables beyond the loader/op-A sites. Indirect `BLX R6/R4` (stub entry) is proven, but its argument (buffer) writers beyond the two ranges were not exhaustively traced.
- **CARD7b scope:** header + HDR1/HDR2/HDR3 first `0x100` + 4-aligned literal scan for file offsets in both slices. Did *not* parse HDR2 `0xA3C00+0x1000…` gap fully (contains `JLJCKL` etc. tables, not imaged), did *not* inspect boot-ROM/SPI boot code (outside slices), did *not* evaluate `firstburn` numbers (`2084976/9497344/4194304/33554432`) as potential priority/size fields beyond noting they are text.
- **General blind spots:** Thumb-2 at non-vector locations, computed `PC+…` loads, `LDM`/`STM` embedded pointers, and runtime-allocated tables are outside 4-aligned direct-edge scans. “No direct caller/edge in this slice” must not be read as “never happens”.

---

## What runtime evidence would decide each INCONCLUSIVE / caveated item

- **CARD4 direction (D5):** trace `BLX [obj+0x60]` with `R0=0xA` while watching `buffer+0x800` with a device emulator or hardware: does the call fill the buffer from device (read) or drain it to device (write)? A 0x4000 `memcpy` to `0x3F000000` with known device data (e.g., card-differentiable block) would discriminate.
- **CARD5 weaker sharing:** break on `0x400CBF18` with `R0=0,1,7` during a write (volume path) and during an op-A read; compare returned object addresses and the `+0x2C/+0x48/4C/50` fields actually dereferenced. If both paths dereference the same `0x40E696C0` fields, shared-instance holds in the weaker sense; block overlap still needs block-number logs, not object identity.
- **CARD6 main descriptor + cacheability:** read back page tables at `0x3F004000+0xFC0` after main MMU init and read `SCTLR/PRRR/NMRR` (via `MRC c1/c10`) at runtime; descriptor bits + PRRR/NMRR values jointly decide cacheability.
- **CARD7a:** USB packet capture + heap watchpoints: place a USB bulk/control payload, watch whether its buffer is ever the `R6`-branched base or the handoff `srcPtr`, and whether a control transfer (`SETUP` etc.) is issued with that buffer as `wLength` buffer. Static PASS does not preclude this.
- **CARD7b:** boot-ROM/power-on trace (which file offset is fetched first, what loads at `0x40000000` first, and what value selects updater vs main). Package bytes alone cannot decide it.

---

## Artifacts (writable paths only)

- Report: `research/audits/T-057-blind-audit.md` (this file, SEALED).
- Scripts (all EXIT 0 after fixes):
  - `research/audits/t057_01_hash.py`
  - `research/audits/t057_02_card1.py`
  - `research/audits/t057_03_card2.py`
  - `research/audits/t057_04_card3.py`
  - `research/audits/t057_05_card4.py`
  - `research/audits/t057_06_card5.py`
  - `research/audits/t057_07_card6.py`
  - `research/audits/t057_08_card7.py`
- No other files created/edited. Firmware never written, never executed, never imported whole as code.

---

## Handoff

**REPORT SEALED** — `research/audits/T-057-blind-audit.md` sealed; no further edits after handoff. No prior research requested.

**Verdicts:** CARD1 PASS · CARD2 PASS · CARD3 PASS · CARD4 PASS · CARD5 FAIL · CARD6 PASS · CARD7 PASS.

**Three most consequential findings:**
1. **CARD5 copy claim is byte-level false (FAIL).** Resolver returns distinct singletons for 0/1/7; init copies literal function VAs. Any downstream block-overlap or “same instance” reasoning built on the copy must be halted; only a weaker “each function fetches id 1 at runtime” observation remains.
2. **Loader 0x800 copy is DMA physical, not CPU memcpy (CARD3 nuance).** `SB=R6&~0x40000000`, static-physical `R1`, descriptor + DMA regs at `0x10003000`, split invalidate/DCIMVAC, `BLX R6` to virtual base. Validators looking only for a `memcpy` loop will miss it.
3. **CP15 `c6,c0` writes are fault-state restores, not MPU regions, and PRRR/NMRR are secondary-only (CARD6).** Misreading them as MPU programming would promote a false memory-protection story; similarly descriptor bits alone do not decide cacheability with TRE=1.

**Reconciliation required (do not erase without review):** CARD5 (FAIL) vs any prior “shared controller via copy” finding; CARD3 mechanism (DMA vs memcpy) vs any prior memcpy claim; CARD6 c6 gloss vs any prior MPU claim; CARD2 “encodable” wording; CARD4 read-direction label (PROVISIONAL).

