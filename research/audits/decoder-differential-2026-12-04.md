# T-303 (XHF-517) decoder differential: xhalf.py vs Capstone 5.0.7 vs Ghidra 12.1.4, every aligned A32 word of the 2.00 APP and UPD slices

Date 2026-12-04. Static/offline. Investigator 1 of 2 (the second investigator is independent). No device, no Linear writes, no edits to any existing file. Written directly to this path per the lead's amended instruction (the blind audit is sealed); nothing was staged under `$TMPDIR/xhf-t303-report/`.

**VERDICT: PASS for the question that matters.** On xhalf.py's own classes (B, BL, BLX-imm, LDR-literal, MOVW, MOVT) xhalf.py agrees field by field with **both** Capstone and Ghidra on **all 787,211 words it claims** and on **all 3,106,933 words it does not claim** (both directions; zero disagreements; table in section 3), and on 1,009 synthetic edge-case words against an independently written spec reference. So there is no "class where xhalf.py is wrong", and no committed finding can depend on one (section 7: a scoped negative, with its blind spots named). Separately, the Capstone-vs-Ghidra full-text comparison finds many real differences (section 4), none of them in xhalf's classes. They matter only to anyone relying on Ghidra/Capstone output for those encodings. Several Ghidra defects were found (section 5).

## 1. Provenance

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (verified fail-closed by `t303_01_dump.py` and again by `xhalf.load_slice`), base VA 0x40000000, **3,727,616 words** |
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B, SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` (same double check), **166,528 words** |
| Ghidra | `/Users/yiweigao/Downloads/ghidra_12.1.4_PUBLIC` (pin: `research/tooling/ghidra-pin.md`; 12.2 not used; `GHIDRA_INSTALL_DIR` unset, absolute path used). `ARM:LE:32:v8`, BinaryLoader, `-loader-baseAddr 0x40000000`, `-noanalysis`, `-deleteProject`, project dir under `$TMPDIR/xhf-t303-r1/` |
| Capstone | 5.0.7 (`CS_ARCH_ARM`, `CS_MODE_ARM`, asserted in the script), one 4-byte `disasm_lite` per word (no linear sweep) |
| Third decoder (tiebreak only) | Apple LLVM via `xcrun clang`/`llvm-objdump`, triples armv7ve-none-eabi and armv8a-none-eabi |
| Java | Temurin 25.0.5 |
| xhalf | `scripts/analysis/xhalf.py` unmodified; `Slice.decode_word` called for every word; `literal_refs` index cross-checked (section 6) |

**Ghidra method (measured).** `t303_Sweep.java`, a postScript that decodes **every word in place** with `ghidra.app.util.PseudoDisassembler.disassemble(addr)` (no program mutation, no linear-sweep truncation). Pseudo mode: APP 16 s, UPD ~3 s. Validation of the fast path: the same sweep run with `ArmDisassembleCommand` restricted to one word (instruction cleared afterwards), APP 50 s, UPD 6 s, produced **byte-identical output on all 3,727,616 + 166,528 words** (`cmp` clean), and on the 1,009 synthetic words. No sampling was needed; **the full Ghidra pass was done**.

Dump files (large, kept in `$TMPDIR/xhf-t303-r1/`, deleted after this report; regenerate with the commands below). SHA-256 of the dumps used: APP-capstone `a1e517b3...3b4b`, APP-ghidra `a52980bd...65cd`, APP-xhalf `9a25b7d7...f77`... (full values in section 8).

**Commands (run from the repo root, `O=$TMPDIR/xhf-t303-r1`):**
```
python3 -I research/audits/t303_01_dump.py APP $O ; python3 -I research/audits/t303_01_dump.py UPD $O      # Capstone + xhalf dumps
analyzeHeadless $O/proj b -import <slice> -loader BinaryLoader -loader-baseAddr 0x40000000 -processor ARM:LE:32:v8 \
  -noanalysis -scriptPath research/audits -postScript t303_Sweep.java $O/<S>-ghidra.txt pseudo -deleteProject   # (and mode cmd)
python3 -I research/audits/t303_02_xclass.py $O research/audits/t303_out_xclass.json
python3 -I research/audits/t303_03_controls.py gen $O/ctl     # + Ghidra sweep on $O/ctl/control.bin, then:  ... run $O/ctl
python3 -I research/audits/t303_04_fulltext.py $O research/audits/t303_out_fulltext.json 100
python3 -I research/audits/t303_05_llvm_vote.py $O ... ; t303_06_counterfactual.py ... ; t303_07_litindex.py $O ; t303_08_normtest.py ; t303_09_spot.py <ghidra> <work>
```

## 2. How the comparison is defined

* **xhalf classes** (read from the module, no others exist in `decode_word`): B/BL (`cond != 1111`, bits 27:25 = 101), BLX(imm) (`cond == 1111`, 101, both H), LDR literal (`cond != 1111`, 27:26 = 01, I=0, P=1, B=0, W=0, L=1, Rn=PC, both U), MOVW/MOVT (`cond != 1111`, 27:24 = 0011, 23:20 = 0000/0100). Everything else is `unknown`.
* For every word, each external decoder's text is parsed into the same tuple as xhalf's fields: `(b|bl, cond, target)`, `(blx_imm, 15, target incl. H<<1)`, `(ldr_literal, cond, Rt, pool VA)`, `(movw|movt, cond, Rd, imm16)`, or "not an xhalf class". The two are **equal iff the tuples are equal**, so both directions are covered: a word xhalf claims that a decoder rejects or reads differently is a disagreement, and so is a word a decoder reads as one of these classes that xhalf does not claim. LDR forms with writeback/post-index/B=1/register offset (which both external decoders print as other forms) count as "not the literal class".
* **Capstone vs Ghidra full text**: normalised with syntax-only rules R1 to R5 inherited from the two 12-04 smokes plus R6 to R19 added here (section 4.1), then equality. Every rule has a planted must-match and near-miss must-differ control (section 6).

## 3. Result on xhalf's classes (the primary question)

`t303_out_xclass.txt`. Counts are words; "agree" = identical tuples.

| Slice | words | xhalf claims | vs Capstone: agree / disagree | vs Ghidra: agree / disagree |
|---|---|---|---|---|
| UPD | 166,528 | 41,764 (b 17,638; bl 12,485; blx_imm 3; ldr_literal 9,746; movw 1,752; movt 140) | **166,528 / 0** | **166,528 / 0** |
| APP | 3,727,616 | 745,447 (b 245,410; bl 262,203; blx_imm 2,723; ldr_literal 184,945; movw 42,155; movt 8,011) | **3,727,616 / 0** | **3,727,616 / 0** |

The 3,106,933 unclaimed words are UPD 124,764 + APP 2,982,169. The "agree" counts include the unclaimed words (UPD 124,764; APP 2,982,169) where all three say "not one of the six classes". Also: for every one of the 787,211 xhalf-claimed words (41,764 + 745,447) the Capstone and Ghidra **full texts also agree** after normalisation (0 residual). Disagreement classes on xhalf's classes: **none (0 words, 0 classes)**, so there are no examples to list for a "wrong" xhalf.

Synthetic edge cases (`t303_03_controls.py`, 1,009 words, hash `61bd5029...7f24`, decoded by xhalf, Capstone, Ghidra, and an **independent spec reference written from the DDI0406C diagrams**, not from xhalf): B/BL for every cond 0000 to 1110 x L x 9 offsets including 0x7FFFFE/0x800000/0xFFFFFF (negative) and 0 (135+135 words); BLX imm with H=0/1 x 9 offsets (18); LDR literal for cond {EQ,NE,AL} x U=0/1 x imm12 {0,1,4,0x7FF,0x800,0xFFF} x Rt {0,3,13,14,15} (180, includes U=0 with imm 0); 13 negatives with Rn=PC variants: P=0 U=0/1, P=0 W=1 (LDRT) U=0/1, P=1 W=1 U=0/1, LDRB, register offset, STR, Rn=r14, Rn=r13, cond=1111 (PLD literal) U=0/1; the 16-way 23:20 sweep under 0011xxxx; MOVW/MOVT for all 16 conds including 1111 x Rd {0,12,13,15} x imm16 {0,0xFFFF,0x1234,0x8000} (241+241). Result: **xhalf 1009/1009, Capstone 1009/1009, Ghidra 1009/1009 agree with the reference** (`t303_out_controls.txt`). MOVW/MOVT with Rd=15 and P=1,W=1 LDR with Rn=PC are UNPREDICTABLE; the three decoders and xhalf all treat them the way the reference does (Rd=15 MOVW is still a MOVW record; P=1,W=1 is printed with `!` by Capstone/Ghidra and is not claimed by xhalf), so there is no divergence even there.

## 4. Capstone vs Ghidra, full text, every word

### 4.1 Normalisation rules (syntax-only; each has a planted control)
R1 `cpy`==`mov`; R2 Capstone `[pc,#i]`/`[pc]` resolved to the literal address (no writeback); R3 `[rN,#0]`==`[rN]` (but `#-0` is **not** collapsed: kept distinct); R4 numeric literals by value (sign kept textually); R5 whole-token core-register aliases (`sb sl fp ip sp lr pc`); R6 condition aliases `hs/cs`, `lo/cc` (mnemonic token only); R7 UAL shift aliases (`lsl rd,rm,x` == `mov rd,rm,lsl x`, also `rrx`); R8 `pop`/`push` list forms == `ldmia`/`stmdb sp!`; R9 `svc`==`swi`; R10 S-flag/condition order; R11 `c<n>`==`cr<n>`; R12 `mrs rd,apsr`==`cpsr`; R13 `ldm/stm`==`ldmia/stmia`; R14 Capstone's `imm8, rot` == the expanded value (ARMExpandImm, A5.2.4); R15 `vldr/vstr.32/.64` data-type suffix; R16 `vmrs apsr_nzcv`==`apsr` and MRC `Rt=1111`; R17 single-register `pop {rt}`/`push {rt}` == `ldr rt,[sp],#4` / `str rt,[sp,#-4]!`; R18 `add/sub rd,pc,#i` == `adr`, address mod 2^32; R19 PSR field-mask letters as a set. R1-R5 are the smoke rules. Controls: **30 must-match + 46 must-differ, 0 failures** (`t303_out_normtest.txt`); every rule has both kinds, including near-misses that would hide a real difference (wrong register through an alias, `sp_irq` vs `r13_irq`, `bics` vs `bic`, `add` vs `adds`, wrong rotate value, `#-0` vs `#0`, `svc 1` vs `swi 2`, `ldr [pc]!`).

### 4.2 Totals (`t303_out_fulltext.json`)
| Category | UPD (166,528) | APP (3,727,616) |
|---|---|---|
| both undefined (agreement) | 2,025 | 122,580 |
| text identical after whitespace/case/`#` only | 75,661 | 1,558,399 |
| equal only after R1-R19 | 85,416 | 1,923,048 |
| **agreement total** | **163,102 (97.95%)** | **3,604,027 (96.68%)** |
| Capstone decodes, Ghidra `<undefined>` ("C-only") | 3,195 | 111,486 |
| Ghidra decodes, Capstone `<undefined>` ("G-only") | 92 | 5,470 |
| both decode, named residual syntax/semantic classes | 140 | 6,383 |
| both decode, unattributed residual ("resid-other") | 0 | 250 (214 shapes) |

Rule necessity (ablation on every 100th agree-by-rules word: UPD 854, APP 19,230 words): R4 and R5 dominate (APP 10,674 / 7,880); R1 2,253; R2 1,819; R10 1,483; R3 1,379; R11 1,081; R6 989; R9 823; R8 754; R13 209; R14 165; R7 138; R15 58; R16 13; R18 6; R12, R17, R19 were not necessary in the sample.

### 4.3 One-sided decodes: attribution by family
Attribution basis, stated honestly: **no DDI0406C text is available offline in this repo** (only `research/hardware/t226-ddi0406c-tre-semantics.md`, a note). Section names below are the analyst's reading of the DDI0406C.d encoding diagrams from knowledge and are **not re-checked against the document**; the supporting evidence that *is* mechanical is (a) the counterfactual test `t303_06_counterfactual.py` (465 sampled words, 17,670 variants decoded by both tools: for the C3 to C6 families a single-nibble repair makes Ghidra decode to exactly Capstone's original text, e.g. forcing bits [15:12]=0 for cmn/cmp/teq/tst/mul/smul*, [11:8]=0 for the halfword/dual forms and QADD/QSUB, [11:8]=F for the parallel add/sub family, [19:16]=0 for mov/mvn), (b) a third decoder vote (LLVM decodes 110,784 of the 111,486 APP C-only words under armv7ve, i.e. LLVM sides with Capstone on SBZ/SBO violations; it rejects 5,444 of 5,470 G-only words, i.e. sides with Capstone there too), and (c) spot controls with AL-condition words (section 5). "UNPREDICTABLE" below means the architecture assigns no defined behaviour, so decode-or-reject is a tool choice, not a correctness defect.

| Fam | Words UPD / APP | What | Example (VA, word, Capstone / Ghidra) | Basis, decided by | Attribution |
|---|---|---|---|---|---|
| C3 | 1,092 / 35,556 | cmn/cmp/teq/tst/mul/muls/smul*: Rd/Ra field [15:12] should be 0000 | 40000a5c 53534129 `cmppl r3,#0x4000000a` / undef; 4008bfc4... | counterfactual: nib[15:12]=0 repairs Ghidra; A8.8 (CMP imm, TST, MUL "(0)(0)(0)(0)") | UNPREDICTABLE; Ghidra enforces SBZ, Capstone/LLVM ignore. Neither wrong |
| C4 | 1,513 / 45,889 | LDRH/LDRSH/LDRSB/LDR*T (halfword), STRH, LDRD/STRD, QADD/QSUB/QDADD/QDSUB: bits [11:8] should be 0000 | 40000790 40000ad0 `ldrdmi r0,r1,[r0],-r0` / undef; 4000079c 0098b3ff `ldrsheq fp,[r8],pc` | counterfactual nib[11:8]=0; A8.8.74/A8.8.208 etc. | as C3 |
| C5 | 156 / 7,087 | parallel add/sub (SADD16...USUB8), SEL: [11:8] should be 1111 | 402a4abc 667124ff `uhsub8vs r2,r1,pc` / undef (word has [11:8]=4, not 1111) | counterfactual nib[11:8]=F; A8.8.? "(1)(1)(1)(1)" | as C3 |
| C6 | 8 / 2,428 | MOV/MVN(S): Rn [19:16] should be 0 | 40009ed4 01ff0000 `mvnseq r0,r0` / undef | counterfactual nib[19:16]=0 | as C3 |
| C2 | 46 / 5,863 | plain MRS with [19:16] != 1111 or [11:0] != 0 | 40002368 01010101 `mrseq r0,apsr` / undef | B9.3.8 SBO/SBZ | as C3 |
| C8 | 356 / 12,828 | STM(DA/DB/IB) user-registers form `^` with writeback `!` | 40000a7c 29642528 `stmdbhs r4!,{...}^` / undef | B9.3.? "W must be 0"; no single-field repair needed | UNPREDICTABLE |
| C7 | 0 / 10 | STREXD/STLEXD with odd Rt | 40a82afc 01aa2f9d `strexdeq r2,ip,sp,[sl]` / undef | counterfactual bit0 | UNPREDICTABLE |
| C1 | 0 / 69 | **banked MSR/MRS** (`msr sp_irq,r3`) | 40000ee0 e121f303 `msr sp_irq,r3` / undef | DDI0406C B9.3.9/B9.3.10 define them; previously proved Ghidra-gap (banked smoke) | **Ghidra wrong** (pre-attributed class, counted) |
| C12 | 1 / 1 | ERET (cond EQ example 40021530 0160006e) | `ereteq` / undef; **AL form e160006e also rejected by Ghidra** (spot control) | ERET (Virtualization/v7VE, B9.3.?) | **Ghidra gap** |
| C11 | 17 / 543 | HVC with cond != AL | 40643abc 414d7d74 `hvc #0xd7d4` / undef; **AL forms e1400070/e14b2c7a decode in Ghidra** (spot) | HVC condition handling | Ghidra's cond-restricted decode; Capstone's cond!=AL decode is UNPREDICTABLE territory. Neither defect established |
| C13 | 6 / 261 | FLDMX/FSTMX with long lists | 402a4a94 8c964bff `fldmiaxhi r6,{d4..}` / undef | deprecated FLDMX/FSTMX, list-length UNPREDICTABLE | UNPREDICTABLE |
| C9, C10 | 0 / 249; 0 / 541 | RFE with non-canonical fields; SWP/SWPB with SBZ [11:8]!=0 or Rt=PC | 40a4ee24 f9300a83 `rfedb #4!`; 401f7f08 4101f190 `swpmi pc,r0,[r1]` | SWP spot: `swp` AL form decodes in Ghidra, `e1021f93` (SBZ[11:8]=F) rejected | UNPREDICTABLE (SWP deprecated v7) |
| C14, C15 | 0 / 153; 0 / 8 | cond=1111 coprocessor/CPS words; vfms/vmin `.f16` | 4098e038 f1009a80 `cps #0`; 40a8d8b8 f27e6fb8 `vrsqrts.f16 d22,d30,d24` | `.f16` data-processing is ARMv8.2, not in DDI0406C | Ghidra's rejection of `.f16` conforms to DDI0406C; CPS/coproc words: unresolved, low volume |
| G1 | 10 / 386 | LDM/STM with empty register list | 400214f8 092d0000 / `stmdbeq sp!,{}` | empty list is UNPREDICTABLE | UNPREDICTABLE (Ghidra decodes) |
| G3 | 0 / 1,929 | STRD/LDRD with P=0 W=1 | 400043c4 40e38af8 / `strdmi r8,r9,[r3],#0xa8` | counterfactual bit21 | UNPREDICTABLE |
| G5 | 0 / 188 | REV16/REVSH with SBO [19:16],[11:8] not 1111 | 4099e604 b6b5b4b3 / `rev16lt r11,r3` | A8.8.? "(1)(1)(1)(1)" | UNPREDICTABLE; note Ghidra enforces SBO for the parallel family (C5) but not here, so it is inconsistent |
| G2 | 33 / 1,797 | generic MRC/MCR/CDP/LDC/STC/MCRR/MRRC on CP10/11 (and cond=1111) | 401827dc 3efb2a70 / `mrccc p10,0x7,r2,cr11,cr0,0x3` | DDI0406C: CP10/11 non-VFP/ASIMD coprocessor words are UNDEFINED | **Ghidra over-decodes** (medium confidence, spec text not re-read) |
| G7 | 0 / 98 | NEON VLDn/VSTn/VEXT/VMUL.i64/VPADD Q/VQDMULL.S8 ... that Capstone rejects | 402a4a44 f4e892ff / `vld3.8 {d25[0x7],d26[0x7],d27[0x7]},[r8]` (other members: `vld1.32 {d7,d8,d9},[sp:256],r12`, `vmul.i64`, `vpadd.i16 q8,...`, `vext.8 ...,#0xd`) | each is an UNDEFINED encoding in the ASIMD tables (alignment bits, size=11, Q=1 forms) | **Ghidra over-decodes** (medium confidence) |
| G4, G6, G8 | 49 / 1,028; 0 / 33; 0 / 6 | SMC; ARMv8-only (HLT, SEVL, VMAXNM, VDOT.BF16, SHA1C); FLDMX forms | 40000ab8 61637073 / `smcvs 0x3`; 408f56d0 e10c2473 / `hlt #0xc243` | SMC needs Security Extensions; HLT/VDOT are ARMv8+ | Ghidra's v8 language decodes beyond DDI0406C; Capstone default mode does not. Not defects |
| G99 | 0 / 5 | `msreq ,#0x21000000` (empty register operand printed) | 40a4e698 0320f584 | MSR imm with mask=0 is UNPREDICTABLE | Ghidra prints a malformed operand; UNPREDICTABLE input |

Sums: UPD 3,287 = 3,195 + 92 and APP 116,956 = 111,486 + 5,470 (`t303_out_fulltext.json`, `families`).

### 4.4 Both-decode residuals (named; one stated transformation each)
| Class | UPD / APP | Example | Nature |
|---|---|---|---|
| neg-zero-imm | 115 / 3,663 | 40009acc 04020000 `streq r0,[r2],#-0` / `streq r0,[r2],#0x0` | U=0, imm=0: Ghidra prints +0 (sign lost; same effect, not round-trippable) |
| stm-user-regs-wb-dropped | 0 / 896 | 4003d7d8 88e368f1 `stmhi r3!,{...}^` / `stmiahi r3,{...}^` | Ghidra drops `!` on the UNPREDICTABLE user-regs+W form |
| vfp-reglist-count | 17 / 856 | 40021510 0d2d0a00 `vpusheq {s0}` / `{s0,s1,...,s31}` | imm8 list length: UNPREDICTABLE; the two tools disagree on the count |
| fp16-vldr/vstr-vs-coproc, fp16-dp-vs-cdp-p9 | 1+4 / 277+159 | 4098caec dd0019c0 `vstrle.16 s2,[r0,#-0x180]` / `stcle p9,cr1,[r0,#-0x300]` | Capstone reads ARMv8.2 FP16; Ghidra reads generic STC/CDP p9 (the DDI0406C reading) |
| legacy-p-suffix | 0 / 229 | 400ad500 433fffff `teqmi pc,#0x3fc` / `teqmip pc,#0x3fc` | TEQ/TST/CMP/CMN with Rd=1111: pre-v7 `P` form |
| bfi-negative-width | 0 / 105 | 409c5620 67c66810 `bfivs r6,r0,#6,#1` / `#0x10,#-0x9` | msb<lsb, UNPREDICTABLE; Ghidra prints a negative width |
| usada8-ghidra-rd-ra-swapped | 0 / 28 | 409e1324 57845714 `usada8pl r4,r4,r7,r5` / `usada8pl r5,r4,r7,r4` | **Ghidra defect**, section 5 |
| swp-bracket-syntax, pli-postindex-syntax, neon-vldst-list-syntax, vmov-fp-imm-print-format, fldm/fstm-x-syntax | 2 / 170 | `swpeq sb,ip,[lr]` / `swpeq r9,r12,lr`; `pli [r5,#0x4d5]` / `pli [r5],#0x4d5` | print-format only |
| resid-other (unattributed) | 0 / 250 | 401af604 f22241f2 `vorr q2,q9,q9` / `vmov q2,q9` (VORR Vn==Vm is the VMOV alias); 401af7b4 ee107b90 `vmov.32` / `vmov.s32`; smladx/smuadx; vtbl | mostly aliases or the section-5 SMLAD/VTBL issues; not normalised further |

## 5. Ghidra defects found (spot controls `t303_out_spot.txt`, AL-condition words built from the field layouts)
1. **USAD8/USADA8 Rd and Ra swapped**: `e781f312` (USAD8 Rd=r1,Rn=r2,Rm=r3) prints `usad8 pc,r2,r3`; `e7814312` (Rd=r1,Ra=r4) prints `usada8 r4,r2,r3,r1`. Capstone is right. 28 APP words in the named residual plus the one-sided counts above.
2. **SMLAD/SMUAD alias selected on the wrong field**: `e701f312` (Ra=1111) prints `smlad r1,r2,r3,pc` where DDI0406C A8.8 says SMUAD; `e70f0033` (Rd=15, Ra=0) prints `smuadx pc,r3,r0`. SMLSD/SMUSD are right. Capstone is right on both.
3. **ERET** (`e160006e`, AL form) is rejected (also the cond-EQ form in APP at 40021530).
4. **Banked MSR/MRS** rejected, 69 APP words (known, pre-attributed).
5. **NEON/coprocessor over-decode** (G2, G7), and sign/writeback losses (neg-zero, STM user-regs).
Capstone: accepts SBZ/SBO violations (UNPREDICTABLE, acceptable) and decodes ARMv8.2 FP16 words (beyond DDI0406C); `smlad ... ,pc`-style aliasing is correct. No Capstone defect was found on a defined encoding.

## 6. Controls (do they bite?)
* **Comparator, xhalf side and both external decoders** (`t303_03_controls.py`, in-memory mutation of copies of the synthetic streams; baseline flags 0): xhalf stream mutated with target+4, cond^1, Rt+1, pool+4, Rd+1, imm16^1, kind swap (b/bl, movw/movt), drop-class; Capstone and Ghidra text mutated (target/imm+4, first register +1, cond flip, kind swap, to-undefined) on the words xhalf claims; reverse direction (a decoder claims `b 0x40000000` on a word xhalf leaves unclaimed). **20 of 20 mutation controls BITE** (new flags >= rows changed in every case, e.g. xhalf cond^1: 950 rows changed, 1,900 flags (2 decoders x 950); Capstone cond-flip 932/932; reverse direction 43/43 and 39/39).
* **Normaliser**: 30 + 46 controls, 0 failures (section 4.1).
* **Fast path**: pseudo vs `ArmDisassembleCommand` identical on all 3,894,144 + 1,009 words.
* **Internal consistency of xhalf**: `Slice.literal_refs`'s inline LDR-literal test vs `decode_word`: the site/Rt/pool sets are **equal** (UPD 9,746 = 9,746; APP 184,945 = 184,945; 0 only-index, 0 only-decode) (`t303_out_litindex.txt`).
* **Own-tooling defects found and fixed during the run** (no effect on the final numbers, all re-run): (1) the first normaliser removed whitespace before alias/condition rules, merging mnemonic and first operand (`ldrsb`+`sb`), which made R5/R6/R10 misfire; fixed with a mnemonic delimiter. (2) R6 first mapped `cs->hs`/`cc->lo` by suffix and mis-parsed `stccs` (`stc`+`cs`) and `eorccs`; replaced with the canonical hs->cs, lo->cc direction. (3) `int(x,0)` on `01`-style literals threw; replaced with explicit base detection. (4) the first ablation was too slow (every word x 19 rules); now memoised and sampled 1 in 100, so rule-necessity counts are a sample, not a census. (5) the dump scripts were edited (main guards) after a first dump; both dumps were regenerated before the final run.

## 7. Dependency check (scoped negative)
Search: `grep -rIlE 'xhalf\.py|import xhalf|from xhalf|locate\.py|from locate|import locate'` over `scripts/`, `tools/`, `tests/`, `research/` (excluding `research/audits/`, and not touching `research/audits/negatives-inventory-2026-12-04.md` or `tests/t305-*`): **scripts 102, tests 41, research reports 87, tools 0** files reference xhalf.py or locate.py; 230 files (non-audit) mention `decode_word`/`literal_refs`/`branch_target`; `locate.py` only imports xhalf (it has no decoder of its own; it uses `xhalf.load_slice`, `Slice.strings`, `FunctionIndex`). Many `scripts/disassembly/t*.py` also contain their own B/BL/LDR/MOV decoders (e.g. `t074_lib.py`, `t119_lib.py`, `t141_...`, `t225_...`, `t017_...`).

**Result: xhalf.py is never wrong on any class it decodes, so there is no disagreement class in which any script or report used a wrong decode, and no finding conclusion can depend on one. The dependency check is the scoped negative it is: it does not examine** (a) decoders re-implemented inside individual scripts, (b) Thumb or non-A32 interpretation (everything here is A32; the differential says nothing about whether a word executes as ARM), (c) xhalf functionality that is not word decoding (strings, `FunctionIndex`, `find_prologue`, MOVW/MOVT pairing, which is explicitly lexical), (d) instruction classes xhalf does not decode (conditional data-processing, BLX register, loads/stores other than literal): for those, findings that rest on Ghidra or Capstone text are exposed to the section 4.3/5 classes, in particular C1 (banked MSR/MRS), USAD8/USADA8, SMLAD/SMUAD, ERET and the NEON over-decodes; I did not search the reports for such words, and it is the obvious follow-up. No specific word or finding is named as affected.

## 8. Artifacts (all under `research/audits/`)
Scripts: `t303_Sweep.java` `3196f95a3e8470c30261c6971ecad0c36946ae695f118968be9eafe8827ed75e`; `t303_01_dump.py` `8c843197205fc7a72bf856b3d9e1045c467205f9bd5e05462350fbdb1c59ea3b`; `t303_02_xclass.py` `893c00bdb592595cd87cb077b06cf5d7adca423e38450084540855b82ab0cfb3`; `t303_03_controls.py` `e9ebc3479978c6ad9d241d39861c7e802e1f08b7753fd5486250783c11455747`; `t303_04_fulltext.py` `b548a20e9140608dfef8de03c82d4573efe809078696743e9cb4ec57134190de`; `t303_05_llvm_vote.py` `ceea7efe8f16e7a769d71202b928b0f308eeeabe9b6c7f5224c2ae26bd9a2118`; `t303_06_counterfactual.py` `8ff1189adcaf8db4e0972dbd2e9ea544ab7626594a1aadfd702a3028c8e8c4e4`; `t303_07_litindex.py` `79b4792cb25eb124854302b7b9e3a287faeef44c7ec339021e512fabcf7960f3`; `t303_08_normtest.py` `5925a46d4e01ab8cd76a4b6d35051ef2a748b19da89e2dcab48c74f1ae0e8a2a`; `t303_09_spot.py` `183dfa0b2ae134b5754e99c89c9a11cf557a2881da935b4ed3cea8bcd71bf69e`; `t303_norm.py` `1a5b8c2b6f5648af656ecfc48aefff89d91e41b5ad0f7fc566b4ad7d9d7ded78`.
Outputs: `t303_out_xclass.{txt,json}`, `t303_out_controls.txt`, `t303_out_normtest.txt`, `t303_out_litindex.txt`, `t303_out_fulltext.{txt,json}` (families, residual examples, root tables), `t303_out_llvm.{txt,json}`, `t303_out_counterfactual.json`, `t303_out_spot.txt`.
Dump SHA-256 (regenerable): APP-capstone `a1e517b356e630c3167493b05ce23ce10f76ba454df1a6988cbcfdc7c28b3b4b`, APP-ghidra `a52980bd7f684831a6f77a1ebc707add1fbf8c503261387946b9ae1e7c3465cd`, APP-xhalf `9a25b7d78ae00abfb62983b6bcfbf9182308edce8fd11233961ff196fc8b4f77`, UPD-capstone `2d87bfb50c545b1f6594be1a6d9aea277c9f1dc64e02e287a3d7f2b516514ec8`, UPD-ghidra `357c6d03b26174c11224e5018ab0ba38bdda8626aa0d12a737c1c5fda1380894`, UPD-xhalf `922e98cd7bf1356472d193466aadb6a3c56a2aad15ef2bc815c70f78a395d61a`.

## 9. Limits and next experiment
Limits: the DDI0406C attributions in 4.3 rest on the analyst's reading of the encoding diagrams plus the mechanical counterfactual/LLVM/spot evidence, not on a re-read of the spec text (not available offline); the 250 `resid-other` words are unattributed syntax/alias cases; rule-necessity is sampled. "Agreement" on a data word is agreement only. Nothing here says any word is executed code.
**Next smallest experiment:** grep the committed disassembly reports and `scripts/disassembly/` own decoders for any word whose decode was taken from Ghidra/Capstone text in the section 4.3/5 classes (USAD8/USADA8, SMLAD/SMUAD, ERET, banked MSR/MRS, NEON over-decodes), and run the same per-word differential against those scripts' private B/BL/LDR/MOV helpers using the already-built dump files.
