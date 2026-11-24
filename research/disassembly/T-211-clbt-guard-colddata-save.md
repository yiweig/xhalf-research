# T-211 — The Clbt guard (`0x4029A364`) and what the COLDDATA save writes

**Task:** T-211 (Linear XHF-375). **Analyst:** disassembly-analyst. **Mode:** offline, read-only static analysis.
**Command:** `python3 -I scripts/disassembly/t211_clbt_guard_colddata_save.py` → **60 PASS, 0 FAIL, 3 INCONCLUSIVE (informational)**, exit 0.
Exit 2 on slice-hash mismatch, exit 1 on any FAIL.

## 0. Provenance

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (0xE38400) |
| SHA-256 | `80350bd2bc37b4ce…62f1d923` (the script verifies the full hash through `xhalf.load_slice`; `locate.py` printed VERIFIED) |
| Address map | `va = 0x40000000 + file_offset`, **PROVISIONAL**. A32 little-endian is inherited. Ranges are end-exclusive. |
| Tools | `scripts/analysis/xhalf.py` (slice, branch decode, literal-pool census), `locate.py`, Capstone 5.0.7 for register fields. |
| Not used | `research/calibration/`, web searches, the legacy repo, Linear writes, any device or trigger work. |

Role names (CalibData, InitClbtData, Lens_GoDef) come from prior reports or in-binary strings. They are PROVISIONAL labels, not symbols.

## 1. Bottom line

* **Q1 (guard).** `0x4029A364` returns `uxtb` of the **error byte at `[0x40D65170+0xA]`** after first waiting for a pending LENS operation. That state belongs to the **lens driver** (strings `FastBootProcessLens`, `Boot ZHP:%d FHP:%d`, `Lens_GoDef`, `Set LENS close event`). It has nothing to do with SD, USB or calibration data. Nonzero means a lens error code. Statically, the value at Clbt power-on is **INCONCLUSIVE, leaning 0 (MEDIUM)**. Every reset store writes 0, and nonzero is written only in lens-failure paths. A healthy lens therefore lets the guard pass, and then the save runs.
* **Q2 (save).** The save writes the **whole 0x400-byte RAM record** from `0x40E4DF02` to offset 0 of `A:\RO_RES\COLDDATA.BIN`. Before writing it overwrites exactly three halfwords (+4/+6/+8 = 2/0/6) and **recomputes the checksum u16 at +0x3FE** as the mod-256 byte sum of bytes 0..0x3FD. The record is **re-read from the same file by InitClbtData itself** (`0x405DAA5C`) just before the save. Within the code reached from the Clbt path (direct B/BL, depth ≤ 4), the only stores into the record are those three halfwords. If the load succeeded, the stored +4/+6/+8 are already 2/0/6, and the stored checksum is already the byte sum, then the file is rewritten **byte-identical**. I could not check any of these three conditions, because I do not have the file. A failed or short load is the one way to write wrong content.

## 2. Claim table

Grades: PASS = demonstrated by the cited bytes. INCONCLUSIVE = depends on runtime state or data outside the slice.

### Guard (Q1)

| ID | Claim | Grade | Evidence (VA: word) |
|---|---|---|---|
| T211-G1 | calibration_entry branches on the guard result: zero continues to `0x405DD684`, nonzero posts `0xF2000083` and returns, skipping USB start and the save | PASS | `0x405DD660 EBF2F33F` bl `0x4029A364`; `0x405DD664 E2504000` subs r4,r0,#0; `0x405DD668 0A000005` beq `0x405DD684`; `0x405DD670` pool = `0xF2000083`; `0x405DD680 EAEA472A` b `0x4006F330` |
| T211-G2 | `0x4029A364` is a thin wrapper: `bl 0x401F2104`, then `uxtb r0,r0` | PASS | `0x4029A364 E92D4008`; `0x4029A368 EBFD5F65`; `0x4029A36C E6EF0070` |
| T211-G3 | `0x401F2104`: if `[0x40D65170]` (a pending flag) is nonzero it logs `W2 T:%d`, **waits with timeout −1** on event group `0x40E658A4` through `0x4006E4A4` (event-flags-get shape, PROVISIONAL), clears the flag, and logs `W2 OK err Code:%d T:%d`. Either way it returns `ldrb [0x40D65170+0xA]` | PASS | `0x401F2108 E59F4070` (pool `0x40D65170`); `0x401F2110 E3530000`; `0x401F2114 0A000015` → `0x401F2170`; `0x401F212C E3E03000` (r3 = −1) → `0x401F2134 E58D3000`; `0x401F2140 EBF9F0D7`; `0x401F214C E5C43000`; `0x401F2150 E5D4400A`; `0x401F2174 E5D3000A`; strings `0x40B19100`, `0x40B19109` |
| T211-G4 | The struct is the **lens-driver state**. The +0xA store sites are exactly 10. Resets write 0: `0x40044058`, `0x400458BC`, `0x40298D6C`. Error constants: `0x90` at `0x4004502C` (`E3E0206F` mvn #0x6F; the "Boot ZHP/FHP" failure site), `0x11` at `0x40045CE0`, `0x14` at `0x40045EFC`. Other sites store a variable (`0x401F1708`, `0x401F19F0`, `0x405E6F68` in the UVC code, `0x40045238`) | PASS | script G4a–G4e (windowed census of the 280 literal refs to `0x40D65170`; Ghidra/locate show no names) |
| T211-G5 | calibration_entry calls `0x401F2098` (`Lens_GoDef`: a go-to-default command that re-arms the pending flag and the same state) and `0x401F2104` again right after the guard passes | PASS | `0x405DD684 EBF05283`; `0x405DD688 EBF0529D` |
| T211-G6 | Runtime value of the guard at Clbt power-on | **INCONCLUSIVE**, leaning **0** (MEDIUM) | Writers of 0 are the init, command-start and go-default paths. Nonzero values arise only in lens failure branches. **Missing:** the bit-1 setter of event group `0x40E658A4` (6 refs, not traced), the lens boot order on the Clbt arm, and whether the pending flag is ever left set with no completion (that would **hang** the wait forever, with no write) |

### Save (Q2)

| ID | Claim | Grade | Evidence |
|---|---|---|---|
| T211-S1 | `0x40518C10` stores `uxth` of the getters (2/0/6) at rec+4/+6/+8, then tail-`b 0x40125E4C(path, off 0, len 0x400, buf rec 0x40E4DF02)` | PASS | `0x40518C14 E1C300B4`, `0x40518C1C E1C310B6`, `0x40518C20 E1C320B8`, `0x40518C24 E3A01000`, `0x40518C28 E3A02B01`, `0x40518C2C EAF03486`; pools `0x40E4DF02`, `0x40C0366E`; getters `0x400DE164/16C/174 = E3A00002/E3A00000/E3A00006`. **r2 = 0x400 means 0x400 bytes** (see S3) |
| T211-S2 | **(a) bytes written = the whole record**, 0x400 B at file offset 0, from `0x40E4DF02`. No selected-field mode | PASS | `0x40125ECC..0x40125EDC` r3=buf, r1=offset, r2=len, r0=path → `bl 0x4015B928` = `b 0x4015B840` |
| T211-S3 | **Checksum at save time.** If path equals COLDDATA (case-insensitive compare `0x4015BB4C`) and len==0x400 and offset==0, it computes `0x4015BD58(buf,0x3FE)`, an **8-bit byte sum** of bytes 0..0x3FD, logs `Cold Data CheckSum re-conut. Org:%d New:%d`, and **stores it unconditionally as a u16 at +0x3FE**. There is no header and no other field. A checksum mismatch is repaired silently | PASS | `0x40125E8C E3560B01`; `0x40125E90 03570000`; `0x40125E98 E30053FE`; `0x40125EA4 EB00D7AB`; `0x40125EC8 E184A0B5`; `0x4015BD68 E0833002` + `0x4015BD6C E6EF3073` |
| T211-S4 | Writer: open mode **0x20** (`0x4015B87C E3A01020`), position(offset), `0x401408E8(h,buf,len)`, **return compared with len only** (`0x4015B8B0 E1500006`), close. No content compare, no skip when equal, status returned to InitClbtData and **discarded** | PASS | `0x4015B880`, `0x4015B89C`, `0x4015B8AC`; T-061 B5/B7 agree |
| T211-S5 | **(b) The record is re-read from the file inside InitClbtData** at `0x405DAA5C bl 0x40125D98` = `load(path, 0, 0x400, rec)`, before any record store. Its status is ignored | PASS | `0x405DAA5C EBED2CCD`; `0x40125D98..0x40125DA8` (r1=0, r2=0x400, r0=path, r3=rec); `0x405DAA60 E59F1330` is an unrelated literal load. Other reloads on the path: the DisableTest getter `0x405219A0` (`0x405219B8 EBF010F5`, called from the gate at `0x405175E4`) |
| T211-S6 | **Load failure modes.** Open failure → `0x4015BB08` (print, status 1). Size < off+len → `0x4015BAE4` (close, print, status 1). In both the destination buffer is **not written** and **not default-filled**. On a short read the buffer may be partly filled, because the read target is the live record. Nothing between the reload and the save checks any status | PASS | `0x4015BA74 E3A01010`; `0x4015BA80 0A000020`; `0x4015BA9C 8A000010`; the error exits `[0x4015BAE4,0x4015BB30)` contain only stack stores; `0x4015BAD4 E1560005` (count compare logs only) |
| T211-S7 | The record lies **outside this slice** (`0x40E4DF02 ≥ 0x40E38400`), so no static initial image exists here. Prior content is whatever RAM holds: zero/BSS-like after reset (PROVISIONAL), or the result of an earlier successful load in this boot | PASS (map-dependent) | `0x40E4DF02` vs slice end `0x40E38400`. The RAM-init and BSS-clear route is **not traced** |
| T211-S8 | **(c) No other record stores in the reached set.** From roots `0x40517454` (ProcessPowerOnEvent), `0x40517500` (gated block), `0x40517FC8` (case 0xF), `0x405179FC` (case 0xF tail), `0x405183FC` (case 0x12), `0x405DD4F0` (calibration_entry), following B **and** BL to depth 4 (31,456 instructions), the literal sites of `0x40E4DF02` are exactly 10: getters `0x4012526C`, `0x40125284`, `0x4051D918`, `0x405219A4`; loads `0x40125D9C`, `0x405DAA48`, `0x405DAB00`, `0x405DD874`, `0x405DD8A0` (reads); and the +4/+6/+8 wrapper `0x40518C10`. A register-tracking store scan over each site's neighbourhood finds stores only at `0x40518C14/1C/20`. InitClbtData's other stores go to `0x413E3D98` (UI state) and `0x40E13DEC` (a table). One derived record pointer, `0x40E4DF0E` at `0x405846AC` (barcode print via `0x40584E28`), only reads rec+0xC and prints | PASS (scoped, see §4) | script C1–C8, S5d–S5f; `0x405846D8 E245300C`, `0x405846DC E5D3400C` |
| T211-S9 | **(d) Content identity.** Written image = loaded image, with +4/+6/+8 forced to 2/0/6 and +0x3FE forced to the byte sum. It is byte-identical to the stored file **iff** (i) the load succeeded in full, (ii) stored +4/+6/+8 are already 2/0/6, (iii) stored u16@+0x3FE is already the byte sum, (iv) the file is exactly 0x400 B (the load requires ≥ 0x400, and the write is exactly 0x400, so a longer file would be rewritten at offset 0 and possibly truncated, depending on open-mode semantics) | INCONCLUSIVE | Needs the stored file. The decisive arithmetic is in the script (`clbt_sum`). The "Org/New" log shows the firmware expects a mismatch to occur sometimes |
| T211-S10 | Write atomicity, create/truncate semantics of open mode 0x20, and whether the NAND write reaches media | INCONCLUSIVE | `0x4015B87C`: mode semantics are not resolved. A power loss during a 0x400-byte file write is a separate risk that no static result covers |

## 3. What could make the written file differ from the stored one

Ranked by how likely each looks statically:

1. **The stored +4/+6/+8, or the stored checksum, differs from the firmware's expectation.** The write changes exactly those bytes. This is a normal "version stamp / re-sum" effect, and it is deterministic. It only matters if a factory file has other values and anyone relies on them.
2. **A failed or partial load.** If open or the size check fails, RAM keeps its old contents. If those are zero or default (all loads fail the same way, since all use the same file), the file is overwritten with a mostly-zero record plus 2/0/6 and a fresh checksum. This replaces the calibration data **and the DisableTest field**. The open failure also affects the path gate, because a failed read leaves the DisableTest byte at 0 and takes the Clbt arm without `EnableTest.txt` (alternative reading of T-207/T-210 §RA). Nothing static says the file is unreadable on a healthy camera, so this is a low-likelihood, high-impact branch.
3. **A short read leaves partly new, partly old bytes**, which are then saved (count mismatch only logs).
4. **File longer than 0x400.** The load accepts it; the save rewrites the first 0x400 bytes; the tail's fate depends on open mode 0x20 (UNKNOWN).
5. **Concurrent writers** (UI task, other tasks) modifying the record between reload and save: not excluded (blind spot).

## 4. Scoped negatives and blind spots

* **S8 negative (no other record writes)** is scoped to: direct `B`/`BL` closure from the six roots, depth ≤ 4, linear stop at returns, literal-pool references to `0x40E4DF02` and to derived addresses `0x40E4DF03..0x40E4E301`. **Not covered:** indirect calls (`blx reg`, `ldr pc`), jump tables inside the reached set, MOVW/MOVT-built record addresses (the script found no `movt #0x40E4` in reached code beyond the tick-reading helper `0x4000CC4C/0x4000CD10`, a different base `0x40E48EB0`), pointers passed as arguments from outside the set, other tasks and ISRs, depth > 4, and everything after USB start (the USB and UVC arm `0x405E6828` were **not** traced, per the brief). The unresolved calls inside InitClbtData (`0x40122460`, `0x405DA9FC`, `0x4023DB2C`, `0x405DA930`, `0x405DA858`, `0x40584E28`) fall in the depth-4 closure.
* **Guard value (G6)** depends on lens hardware and boot order. The wait is unbounded: a lens that never completes would make the camera hang before any write.
* **Order on the Clbt arm.** The reload at `0x405DAA5C` precedes the save by a few hundred instructions, with unrelated UI and printf calls in between. Preemption by other tasks is possible and was not analysed.
* The names "CalibData", "InitClbtData", "Lens_GoDef" are labels from strings and prior reports. The pointer `0x40E4DF02` is halfword-aligned, not word-aligned, which is consistent with the byte-offset field uses.

## 5. Alternative interpretations considered

* *The guard is a media or USB check.* Rejected: the state struct's neighbours print `Lens_GoDef`, `Set LENS close event`, `FastBootProcessLens` and `Boot ZHP/FHP` (G4d/G4e). The guard is a lens-error gate.
* *The save writes only the three changed fields.* Rejected: len 0x400, offset 0, buffer is the whole record (S1/S2).
* *The save is skipped when nothing changed.* Rejected: there is no compare of file or record content anywhere in `0x405DAA2C → 0x40518C10 → 0x40125E4C → 0x4015B840`. Only the byte-count of the write is checked (T-061 B5, re-verified here at S4).
* *The write is harmless because the loaded data equals the saved data.* Not demonstrated: it is true only under the four conditions in S9.

## 6. Risk statement for the SD test

If the owner runs the `D:\EnableTest.txt` + three-key power-on test, the Clbt arm reaches calibration_entry, which first waits on the lens error gate. If the lens is healthy (the gate returns 0, most plausibly), it then starts USB mode 4 and runs InitClbtData, which **reloads `A:\RO_RES\COLDDATA.BIN` into RAM and writes the whole 0x400-byte record back to the same file on internal NAND, every time, with no skip when unchanged**. Before writing, it stamps record +4/+6/+8 = 2/0/6 and replaces the u16 at +0x3FE with the byte-sum checksum. If the camera's current file was last written by this firmware's own save routine (or already carries those values), the rewrite should be byte-identical, so the test's persistent effect would be a rewrite of identical content. This is not shown, because I do not have the file. The file can differ if its +4/+6/+8 or checksum differ now (an intended, deterministic change), and, more seriously, if the load fails or reads short (open error, file under 0x400 B, I/O error): the failure is silent, RAM would then hold whatever it held before, and the save would overwrite the calibration record (including the DisableTest flag at +0x0A) with that stale or zero content plus the stamps. A power loss during the 0x400-byte write is a further, unquantified risk. **Backup/restore:** I found **no demonstrated restore route**. The shell writers recorded in T-159 §7 (`sys 37 <n>`, `clbt usbmode|boottype`, `DPC`; `sys 36` reads the file into RAM) set only +0x6A / +0x68 and then call the same whole-record save, so they can restore those flag fields but not arbitrary calibration bytes, and they depend on a good RAM record. The T-159 `vqlsc` "fixed-string file copy / COLDDATA path" is an unverified lead that I did not trace. Therefore treat the test as a one-way write: take an independent read-only copy of the file first.

## 7. Single best next experiment

Obtain a read-only copy of `A:\RO_RES\COLDDATA.BIN` (from an existing NAND or update-package image the owner already holds, or any non-writing dump), then check offline: size == 0x400, u16 at +4/+6/+8 == 2/0/6, and u16 at +0x3FE == `sum(bytes[0:0x3FE]) & 0xFF`. If all three hold, the SD test's COLDDATA write is a byte-identical rewrite (conditional on the guard and a successful load). If any fails, the write will change the file in exactly those fields. The script's `clbt_sum` is the reference for the third check.

## 8. Reproduction

```
python3 -I scripts/disassembly/t211_clbt_guard_colddata_save.py   # 60 PASS, 0 FAIL, 3 INCONCLUSIVE
python3 -I scripts/analysis/locate.py refs 0x40D65170              # lens state struct census
python3 -I scripts/analysis/locate.py refs 0x40E4DF02 --limit 300  # CalibData literal census
```
