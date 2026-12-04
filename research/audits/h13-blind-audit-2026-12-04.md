# T-304 blind audit (tooling audit item B): UPD cold-boot dispatch and card-ISP claims C1–C6

**Phase:** blind first pass. I read only `AGENTS.md`, the hash-verified primary inputs below, and my own `research/audits/t304_*` files. I did not read findings/, research/ outside my own files, other audit reports (T-057/T-303 files sit in the same folder; I did not open them), git history, Linear or Notion. AGENTS.md mentions `D:\firmware.brn`, `0x40001048 → 0x4000FC70 → 0x400172AC` and the `0x10004054` bit-7 force. I treated those as claims to test, not as evidence.
**Date:** 2026-12-04. **Auditor:** evidence-auditor (Claude Code port).

## 0. Inputs (hashes verified fail-closed by `t304_common.load`)

| Input | Size (B) | SHA-256 | Result |
|---|---|---|---|
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (UPD) | 666,112 | 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976 | match; also byte-identical to 2.00 container `[0x200,0xA2C00)` (`cmp`, SLICE_MATCH) |
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (APP) | 14,910,464 | 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923 | match |
| `firmware/original/1.01/FPUPDATE.DAT` | 162,254,474 | a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d | match |
| `firmware/original/1.20/FPUPDATE.DAT` | 163,727,242 | a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9 | match |
| `firmware/original/1.30/FPUPDATE.DAT` | 163,630,698 | 72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b | match |
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | 3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68 | match |

The same digests are pinned in `t304_common.py`. The containers were opened `rb` only. They were never copied, written or executed. Mutations happened only on in-memory `bytearray` copies.

**Tools:** Capstone 5.0.7 (python3, ARM mode). Ghidra 12.1.4 at `/Users/yiweigao/Downloads/ghidra_12.1.4_PUBLIC` was called by absolute path because GHIDRA_INSTALL_DIR is unset. I ran `analyzeHeadless … -loader BinaryLoader -loader-baseAddr 0x40000000 -processor ARM:LE:32:v7 -noanalysis -postScript t304_GhidraDis.java`. Temurin 25.0.5. No REA, web, Linear, Notion or persistent databases.

**Deviation (disclosed):** pass 1 omitted `-deleteProject`. I deleted its project directory by hand right after the run. Pass 2 used `-deleteProject`. Both `$TMPDIR/xhf-audit-t304-{1,2}` directories are now deleted. Python created `research/audits/__pycache__/t304_*.pyc`. I deleted those files; the `t303_norm` pyc in the same folder belongs to another task and I left it alone. All later runs used `-B`.

## 1. Load address (established, not given)

- **UPD: base 0x40000000.**
  - Slice offset 0 is an ARM vector table: `b 0x340`, `b 0x248`, and so on.
  - The reset handler at offset 0x340 does `movw/movt r3,#0x40000000; mcr p15,0,r3,c12,c0,0` at 0x3b0–0x3b8. That writes VBAR = 0x40000000, so the vector table at offset 0 is mapped at 0x40000000.
  - String-pointer scoring (`t304_base.py`): with base 0x40000000, 2,874 of 2,973 NUL-terminated strings are the exact target of an aligned literal word. The next-best 64 KiB-aligned base scores 208.
- **APP: base 0x40000000** on the same scoring: 37,366 of 39,558, against 2,804 for the runner-up. Both stages are linked at the same base. The APP base is not used further in this audit.
- **Instruction set:** every address below decodes as A32. Capstone and Ghidra agree on all 1,427 compared words with 0 semantic mismatches (§7). The only `BLX(imm)` decodes in the slice (3, at 0x4008b1c0–0x4008b2b4) sit in the data/string area. No Thumb code is on any path analysed here.

## 2. Reconstructed control/value flow (all addresses UPD, base 0x40000000; slice offset = addr − 0x40000000)

**Reset to dispatch.**
1. Reset handler 0x40000340 reaches `b 0x400013cc` at 0x40000434.
2. 0x400013f0 loads the literal 0x4000125c, and 0x400013f8 tail-calls 0x40082210 with it. I believe this starts the first task; the RTOS semantics are not verified.
3. 0x4000125c calls 0x400009c4 at 0x40001390. This is a direct BL. I call 0x400009c4 the dispatch.

**Dispatch 0x400009c4 – 0x400010e8** (single return at 0x400010e8):

| Address | Behaviour |
|---|---|
| 0x400009d0 | If `[0x10001300] == 0`, go to 0x400010c0 → `bl 0x40069374` → return. This skips both auto-boot and the card path. |
| 0x400009dc–e4 | `bl 0x4006b194`, which returns `ldrh [0x10004054]`. If bit 0x80 is set, jump straight to the card path at **0x40000d0c**. This confirms the "bit-7 force". |
| 0x400009e8–c64 | A key/timeout gate built from bytes at 0x100040b4..b7 ("Button pressed", " for %d/%d ms"). `r5 == 0` prints "skip load FW" and goes to 0x40000d0c. |
| **0x40000c68** | `ldr r0,=0x40000888`; `bl 0x4000e558`. This stores `[0x400a3a78] = 0x40000888`: 0x4000e558 → 0x4001c76c → `str r0,[0x400a3a6c+0xc]`. It registers the **auto-boot callback**. |
| 0x40000c70–cf0 | `0x4001aaac(3)`, `0x4001b4e4`, `0x4001b744`, then a switch on `ldrh [0x10000058] & 0xe0` into a media-init function: 0x00/0x40 → `0x4002bde8(1/2)` then 0x4001be6c (NAND); 0x20 → 0x4001be6c; 0x80 → 0x4001baa8; 0xa0 → 0x4001d7f0; 0xc0 → 0x4001dbe8; anything else prints "IOtrap %x unknown media". |
| 0x40000d04 | "no FW" message, then fall-through to 0x40000d0c. |
| **0x40000d0c** | Card-file path. `memcpy(sp+0x18, "D:\firmware.brn" @0x4008f105, 16)`; name-override logic (§4); media re-init only if `0x4001ad68()==0` (returns `[0x400a3a30]`); SD detect; "card file %s"; file-exists check 0x40041728; `.brn` test 0x40001004–0x40001038 → `bl 0x4000fc70` at **0x40001048** (ISP), otherwise `bl 0x4000f270(name,0)` at 0x40001084 ("FW boot error"). |

**Media-init routines.** Each one registers a driver (0x4001aba0) and then calls a per-driver "boot" routine: NAND 0x4001bd44, 0x80 → 0x4001ba40, 0xa0 → 0x4001d788, 0xc0 → 0x4001dac0. Each boot routine runs a driver gate and then `if (getter 0x4001c77c()) blx getter()`, at 0x4001be34–44 for NAND and 0x4001ba54–64 for 0x80. The media-init return value is discarded by the dispatch (0x4001be6c returns the 0x4001aba0 result, not the gate result).

**Auto-boot callback 0x40000888.**
- Prints "rawC ready". For idx 0..5 it calls `0x4000ed70(0x29, idx, buf)`.
- An entry equal to ":NO_BOOT" means free and return, with no boot.
- A drive prefix A:/B:/C:/D: selects media through 0x4000e5a4. Otherwise it calls `0x4000f270(buf, 0x40000000)`.
- After the loop it tail-calls `0x4000f270(":DEF_FW2", 0x40000000)`.

**Boot loader 0x4000f270.**
- The intraprocedural CFG has one exit: the return at 0x4000fbe4.
- Early failures (open error, FW checksum error, read error) return 1.
- "Header read error" (0x4000fb60) and "chksum:%08x != %08x" (0x4000f9a4) are **not fatal**. Execution continues.
- On the commit path it creates task "boot" with entry 0x4000f1b0 (0x4000fbac) and then waits on "bootSem" with timeout −1 (0x4000fbc0).
- The boot task calls 0x4001219c. That function has **no return exit**: it ends `blx r6` (0x40012358) then `b .` (0x40012368).
- So once the boot task is created, the dispatch task never resumes. This assumes the inferred RTOS semantics; the names come from the string arguments 'boot' and 'bootSem'.

## 3. Verdict matrix

| Card | Reading tested | Verdict | Decisive evidence |
|---|---|---|---|
| **C1** | Within dispatch 0x400009c4, every path that begins at the auto-boot registration (0x40000c68) and **returns** into the dispatch reaches 0x40000d0c. The auto-boot attempt is the callback 0x40000888 invoked inside media-init. | **PASS (scoped)** | `t304_cfg.py 400009c4 400009c4 400010ec 40000c68 40000d0c`: 41 instructions reached, **0 exits** (no return or tail-call avoids 0x40000d0c). The control without the avoid set reaches the return at 0x400010e8. Planted `b 0x400010e4` at 0x40000d04 makes the same query report a return (K1). All four media-init functions have a single return. 0x4000f270 has a single return. Scope limits: (a) the boot-task handoff is a commit point with no continuation, so a loaded image that fails after handoff does not fall back to the card path; (b) the pre-registration exit at 0x400009d8 (`[0x10001300]==0`) bypasses the card path but lies before the auto-boot attempt; (c) whether this image is what the boot ROM runs at cold boot is NOT TESTED (external, unheld stage). |
| **C2** | On the NAND media path (0x10000058 & 0xe0 ∈ {0x00, 0x20, 0x40}), a failing reserved-header check stops 0x4001bd44 before any auto-boot callback, and the dispatch continues to 0x40000d0c. | **PASS (scoped; wording corrected)** | 0x4001bd4c `bl 0x4002b7fc(1)`; 0x4001bd50 `subs r5,r0,#0`; 0x4001bd54 `bne 0x4001be58` → return. The `blx r0` callback at 0x4001be44 and the priority-table writes are skipped (K4). 0x4002b7fc returns 1 on device-detect failure (0x4003d94c==1). Otherwise it returns `0x4002f834(hdr)`. 0x4002f834 returns 1 if `ldrh[+8] != 0xBEEF` ("NAND header signature err"), `ldrb[+0x40] != 0x32` ("NAND header chksum err") or `[+0x24] != tolblk` ("Hdr tolblk wrong"); its success path sets `r5=0` (0x4002faac) and returns 0. **Correction:** the reserved-header read itself (`blx r7` at 0x4002b9d0) has its return value ignored. A "failing read" suppresses boot only when the buffer then fails validation. 0x4001d304 is a table store, not a boot attempt. The return is ignored at 0x40000cd8 → 0x40000d04 "no FW" → 0x40000d0c. |
| **C3a** | The card path's default name is `D:\firmware.brn`. | **PASS** | 0x40000d14 `ldr r1,=0x4008f105` ('D:\firmware.brn'); 0x40000d18 `bl 0x400881b4` (byte memcpy, 16 bytes). A 'G' drive variant is written at 0x400010d8 for SD2. |
| **C3b** | A `.brn` extension selects the flash-writing routine. | **FAIL as stated (conditional)** | The test at 0x4000100c–0x40001034 compares `name[3+i..6+i]` with ".brn", where `i` is the number of override characters copied from 0x100040b9.. (literal 0xefffbf47 = −0x100040b9). With all-zero override bytes, `i = 0` and the test reads `name[3..6] = "firm"`. **The default `D:\firmware.brn` then goes to the generic boot loader 0x4000f270, not to the ISP** (`t304_name_model.py`, pinned to 42 instruction/literal words). The ISP branch 0x40001048 → 0x4000fc70 → (tail) 0x400172ac is reached only when an override name is present and the extension bytes are empty (then "brn" is appended) or exactly lowercase "brn". "BRN" does not match. The bytes at 0x100040b9..c3 are in the 0x10004000 register block; their runtime values are unknown. Writer evidence: the engine's FW write uses driver op 6, which for NAND is 0x4001bb80 case 6 → 0x4002c9cc, a function whose error strings name "nandFwWrite". It verifies by reading back. That makes the flash-write identity DETECTED/PROVISIONAL (naming plus behaviour), not proven at hardware level. |
| **C4** | The ISP path accepts a file iff the magic checks pass and the additive checksum over `[0, hdr[0x10])` is 0, with no signature/MAC/hash. | **PASS for the checks named and the absence of crypto (scoped); "accepts" is necessary, not sufficient** | Parser 0x40016758: strcmp `[0]` with "SUNP BURN FILE" or "ICAT BURN FILE". If `hdr[0x14]≠0`, the HDR1 copy must strcmp **"SUNP BURN HDR 1"** (there is no ICAT HDR1 variant). If `hdr[0x18]≠0`, HDR2 must be "SUNP/ICAT BURN HDR 2", and its entries are XOR-0x7a decoded. If `hdr[0x24]≠0`, HDR3 must match "ICAT/SUNP BURN HDR 3" (strncmp of 15). Checksum 0x400183f8–0x40018404: `r8 += 0x4006b130(chunk)` over `[0, hdr[0x10])`; nonzero → "BRN file chksum err", error 9. 0x4006b130 is a mod-2^32 LE u32 sum with a zero-padded tail; my transcription matches the fast model on 300 random buffers. Other gates that must also pass (not crypto): storage type `hdr1+0x20` vs the detected flash ("storageType %d mismatch"), driver size-fit ops ("Card update size not fit", "FW size not fit"), the "DRAMPAR3" tag, `hdr[0x10]` ≤ file size, and allocations. **No crypto found:** the whole-slice scan for SHA-1/SHA-2/MD5/CRC32/TEA/ChaCha/SM3 constants, AES S-boxes, DER digest prefixes and crypto strings finds **0 hits** (the "signature" strings print 16-bit header magics). The decode hook `[0x400a38ac]` setter 0x40016c58 has no direct caller or literal reference. Blind spots: MMIO crypto engines, custom algorithms with no standard constants, code outside the slice. |
| **C5** | (A) No flash-write path in the engine sources data from container `[0x200, 0xA2C00)`. (B) The flash location of the first stage is never written. | **(A) PASS for the four owner containers only; (B) INCONCLUSIVE** | Source ranges reconstructed from 0x40017618/0x400176cc (FW1, FW2), 0x4001976c (rawC), 0x40019b8c (DRAM) and the HDR2 entries (RES). For 2.00: FW1 `[0x08fe3d20,0x09e1c120)` (= the APP slice), rawC `[0x082a3d20,0x08fe3d20)`, DRAM `[0x09e1ca70,0x09e1d16a)`, RES0 `[0x000a3d20,0x078a3d20)`, RES1 `[0x078a3d20,0x082a3d20)`. FW2 is skipped because `hdr1+0xa0 = 0` ("keep original Firmware2"). None overlap `[0x200,0xA2C00)` in any of the four containers. **Not structural:** every offset comes from the header, and no code excludes `[0x200,0xA2C00)`, so a crafted header could source it. (B) Destinations are chosen through the indirect driver ioctl `[ops+0x60]`, including op 1 (0x4002d4fc, reserved-area allocation with HDR1 sizes 0x07800000/0x00a00000/0x04000000), op 3 (FW header/checksum), op 7 (DRAM parameter) and the "damage/restore FW1 checksum1" header writes. Where (if anywhere) the first stage lives in flash, and whether these ops touch it, is not resolved. |
| **C6** | Each owner container passes the C4 checks unchanged. | **PASS (modelled checks)** | `t304_brn_check.py`: M1–M5 are True for 1.01, 1.20, 1.30 and 2.00; the word sum over `[0,hdr[0x10])` is 0x0 for each. Storage type (`hdr1+0x20`) = 5 in all four (index 5 maps to the 'Nand' compare at 0x40018494). Mutations on the 2.00 copy, all rejected: magic, HDR1, HDR2 and HDR3 byte flips; one payload byte flip; `hdr[0x10]` past EOF. Mutations accepted: an ICAT magic with compensation in the 0x1fc word; a changed APP payload word with 0x1fc compensation; a changed first-stage byte with compensation. This demonstrates that only the additive sum protects content. Note: 1.20, 1.30 and 2.00 carry 0x500 bytes after `hdr[0x10]` that the checksum does not cover. The runtime gates (storage match on the actual device, size fit) are not modelled. |

## 4. Exact evidence for the consequential discrepancy (C3b)

The pinned words are asserted by `t304_name_model.py pin_check`. Branch targets are recomputed from imm24.

```
40000d14 e59f13f0 ldr r1,=0x4008f105 'D:\firmware.brn' ; 40000d18 eb021d25 bl memcpy(16)
40000f0c e59f3204 ldr r3,=0x100040b9   40000f18 e59f4200 ldr r4,=0xefffbf47
40000f14 e5d31000 ldrb r1,[r3]         40000f20 e0834004 add r4,r3,r4   ; r4 = r3-0x100040b9 = i
40000f1c e3510000 cmp r1,#0            40000f24 0a000009 beq 0x40000f50
40000f50 e3540000 cmp r4,#0            40000f54 0a000020 beq 0x40000fdc   ; i==0: name untouched
40001008 e0834004 add r4,r3,r4 (r3=sp+0x28) ; 4000100c e554300d ldrb r3,[r4,#-0xd] = name[3+i]
40001010 e353002e cmp '.' ... 40001034 e353006e cmp 'n' ; any mismatch -> 4000107c -> 40001084 bl 0x4000f270
40001048 eb003b08 bl 0x4000fc70 ; 4000fca8 ea001d7f b 0x400172ac
```

Model output (`t304_out_name_model.txt`):

- All-zero override bytes give name `D:\firmware.brn`, idx 0, **ISP branch False**.
- Override "firmware" + empty extension gives `D:\firmware.brn`, idx 8, ISP True.
- Override "FW" gives `D:\FW.brn`, ISP True.
- Extension "BRN" gives ISP False.

This is a hand transcription, not emulation. Nothing was executed.

## 5. Commands (all read-only; run from /tmp; `-I -B`)

```
shasum -a 256 <inputs>; cmp <(tail -c +513 2.00/FPUPDATE.DAT | head -c 666112) updater…bin
python3 -I -B research/audits/t304_base.py upd|app            -> t304_out_base.txt
python3 -I -B research/audits/t304_xref.py --dis <s> <e> | <hexaddr…>
python3 -I -B research/audits/t304_cfg.py 400009c4 400009c4 400010ec 40000c68 40000d0c   -> t304_out_cfg.txt (+controls)
python3 -I -B research/audits/t304_controls.py                -> t304_out_controls.txt (K1–K4 PASS)
python3 -I -B research/audits/t304_name_model.py              -> t304_out_name_model.txt
python3 -I -B research/audits/t304_brn_check.py               -> t304_out_brn_check.txt
python3 -I -B research/audits/t304_reach.py 400172ac --crypto -> t304_out_reach_crypto.txt
analyzeHeadless $TMPDIR/xhf-audit-t304-N/proj … -import updater…bin -loader BinaryLoader -loader-baseAddr 0x40000000
   -processor ARM:LE:32:v7 -noanalysis -scriptPath research/audits -postScript t304_GhidraDis.java <out> <ranges…> [-deleteProject]
python3 -I -B research/audits/t304_cmp.py <ghidra_out>        -> t304_out_ghidra_cmp.txt
```

## 6. Script and output SHA-256

```
311cf93256c4feaa0a25bfa35df5163ce9a6e8d366266a66fa12c56be1fa8e16  t304_base.py
9a91b684455b7e184b69db06a4a62f86558bf9c9a8100d83985e862c344514be  t304_brn_check.py
6e5e1d8ca07c6b66c672eaabe619b456742a1bd6c27cb18e4601d3b80e0d6d2f  t304_cfg.py
e9fd70dfeea3263f8dc9ae063e0db18f3734db8ff52f8066d4497a3bc4a71ec0  t304_cmp.py
7e6ac8867ea79b82e0bf653eabf952e4867dbe0022644626a5ecc2460ff56c9a  t304_common.py
678dc7843056d2676ad4ee4e584aa2bbafdc47a9802f7ab384ac95f43dab915d  t304_controls.py
e6f0941041bc79f1d783597de9f1b62df5f5f2060b56a55878427b7d2a02e779  t304_GhidraDis.java
05a8f34060177717302ec5832cc0f6f15d1e22b0b5c7a3af9c42adfd5d5ce50e  t304_name_model.py
7edbe4b5484808256b5f5418523e4ed08bd3b2e536c900892d92943aad77d8fe  t304_reach.py
c487f0686d1bcedc2a496ee9bda56354459c167a3fc885e7ede8c301b0ba139d  t304_xref.py
7e61c72b3715b779f52edb30f11543518b5a7b1227ad897f805c3f88a79e8003  t304_out_base.txt
7b4d178fb347de2a1360490eaa23093da1df301f1b23a13ef90b63338f39ff6d  t304_out_brn_check.txt
4dba4179eca2b7bd8725f21ff1f35eb74283c78dac191f590ebb915e73969887  t304_out_cfg.txt
aabd59757c7f3f9c458ec65f2cd46b6823a414662b3e7ea0fdb37825b71ae8c1  t304_out_controls.txt
e3c06b87a54c1cd179b3516f883350ef2a8540551b79d97f95ca8db1df57395e  t304_out_ghidra_cmp.txt
d0575b4484f5a772b05402f47bf3dab1da95cba4abcd5e5343fbc4b8abe1c350  t304_out_name_model.txt
bc2d876fc68aaf515c7084fb597aaacabe4f6e2bc2145353f4bd90be0b511271  t304_out_reach_crypto.txt
```

Ghidra listings were not kept, to avoid persisting disassembly. Their hashes are recorded in `t304_out_ghidra_cmp.txt`: pass 1 cbc70243…d5c7 (1,283 lines); pass 2 f0bb2cd0…b021 (235 lines).

## 7. Independent decoder cross-check

- **Ghidra 12.1.4 vs Capstone 5.0.7**, linear per-word disassembly (`followFlow=false`) of the dispatch, the callback, the boot loader's head/tail, the handoff, the ISP entry, the header parser, the checksum loop, `0x4006b130`, the NAND gate (0x4001bd44, 0x4002b7fc, 0x4002f834), the FW-writer heads, the rawC/DRAM heads, `strcmp`/`strncmp`/`memcpy`, and the callback setter.
- **Normalisation** is syntax only: push=stmdb sp!, pop=ldmia sp!, `mov rd,rm,<sh> #n` = `<sh> rd,rm,#n`, cs=hs, cc=lo, cpy=mov, r9–r12 aliases.
- **Compared fields:** mnemonic, B/BL absolute target, PC-relative literal address, immediates.
- **Results:** pass 1 compared **1,192 words with 0 mismatches**; pass 2 compared **235 words with 0 mismatches**. A planted mutation is detected in both passes, so the comparator does catch a real difference.
- **Ghidra artefact:** in pass 1, Ghidra left the two jump-table case bodies (0x40000ad0–0x40000b58 and 0x40000d78–0x40000df4) undefined after earlier words in the same run had been disassembled. Pass 2 decoded them standalone, plus 0x40000dfc–0x40001094, and they agree. I did not use any banked MSR/MRS encodings.

## 8. Three most consequential contradictions or limitations

1. **C3b mechanism.** The default `D:\firmware.brn` is *not* routed to the card ISP when the override bytes at 0x100040b9.. are zero. An index bug makes the ".brn" test read `name[3..6]`. In that case the file goes to the generic boot loader 0x4000f270. This contradicts the mechanism wording in the AGENTS.md standing `.brn` rule. The rule itself stays prudent, for three reasons: the override bytes are runtime MMIO values that are unknown here; what 0x4000f270 does with a BURN-format file is NOT TESTED; and the shell `isp` command path (0x40009e64 → 0x4000fc70) also reaches the writer. The AGENTS chain `0x40001048 → 0x4000FC70 → 0x400172AC` itself is confirmed as direct BL then tail-B.
2. **Auto-boot commit point (H13-relevant).** The card path is reached only for pre-handoff failures, or by bypassing auto-boot: the bit-7 force, the key gate, a failed NAND header, or ":NO_BOOT". Once 0x4000f270 spawns the "boot" task, the dispatch blocks on bootSem forever, and the handoff ends in `blx r6; b .`. A bad image that passes or skips the pre-checks therefore never falls back to the card path. "Header read error" and one "chksum … !=" mismatch are non-fatal. The RTOS semantics of 0x40082474 and 0x40082868 are inferred from names, so this is PROVISIONAL.
3. **C5 scope.** Only source-range non-overlap is proven, and only for the four owner containers. Header offsets are file-controlled. The flash destinations (driver ops 0, 1, 3, 6 and 7 via `[ops+0x60]`, reserved-area reallocation, the FW1 header checksum "damage"/"restore") and the flash location of the first stage are not established. The boot ROM, which decides what runs at cold boot, is unheld.

## 9. Claims requiring reconciliation (for the lead's separate, non-blind phase)

- **C3b:** any prior statement that the default `D:\firmware.brn` is routed to the ISP, including the mechanism in the AGENTS.md `.brn` rule. Reconcile against 0x40000f18/0x40000f54/0x4000100c, and against any evidence on the runtime values of 0x100040b9..c3.
- **C2 wording:** the gate is header *validation* (0xBEEF, byte 0x40 = 0x32, tolblk) plus device detect. The read's own return value is ignored.
- **C4 wording:** "accepts" should read "necessary checks". Additional runtime gates are storage type, size fit and DRAMPAR3. HDR1 accepts only the SUNP variant. HDR2 and HDR3 are conditional on nonzero offsets.
- **C5:** say which reading the prior finding meant (container source or flash destination). Only (A), for the owner containers, is supported here.
- **C1:** add the commit-point caveat and the 0x400009d8 `[0x10001300]==0` early exit. "Cold boot" identity of this image depends on the unheld boot ROM.
- **Naming for reconciliation:** "Firmware1" in the engine is sourced from `hdr[0x1c]`, which equals the APP slice. The cold-boot callback falls back to ":DEF_FW2". The FW1/FW2 slot semantics are unresolved and may conflict with prior labels.

## 10. Negative-result scopes and blind spots

- **"0 exits" in C1:** intraprocedural over 0x400009c4–0x400010ec. It covers direct branches and the two jump tables, whose entries are read until a non-code word appears. It does not model exceptions, watchdog resets, or callee non-termination beyond the functions named.
- **"No crypto":** constant, byte-pattern and string scan over the whole UPD slice. The reachability over-approximation saturates at 56.1% of text words, so it is not used for discrimination. It does not see MMIO crypto engines, custom algorithms or code outside the slice. The scan was not run on the APP or other stages.
- **Decode-hook setter 0x40016c58:** no direct BL and no literal reference anywhere in the slice. Computed or runtime pointers are not excluded.
- **Runtime values not determinable statically:** `[0x10001300]`, `[0x10004054]`, `[0x10000058]`, `0x100040b4..c3`, the NAND contents, and bss initial state. I assume bss is zero for the hook and callback pointers.

**SEALED** — T-304 blind first-pass report, 2026-12-04. Any later change made after seeing prior reports must be labelled NON-BLIND.
