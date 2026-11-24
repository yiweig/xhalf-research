# T-214 — The `D:\EnablePTPAP.txt` vendor command set (ops 0x1021..0x1027) and a no-write read of COLDDATA.BIN

**Task:** T-214 (`disassembly-analyst`, Linear XHF-379), 2.00 APP slice. Static, read-only, offline. **Status:** investigative, **pending independent validation**; the lead owns canonical grades.
**Script:** `python3 -I scripts/disassembly/t214_enableptpap_command_set.py` -> **56 PASS, 0 FAIL**, exit 0 (exit 2 on slice-hash mismatch, exit 1 on any FAIL).

## 0. Provenance and conventions

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (recomputed by `xhalf.load_slice("app")` on every run) |
| Address model | `VA = 0x40000000 + file offset` (**PROVISIONAL**; physical load address UNKNOWN). All ranges end-exclusive. |
| Decoding | A32 little-endian; every assertion compares the actual instruction word. Capstone 5.0.7 was used interactively only. |
| Reports used | T-081, T-163 (SIDC personality), T-206 (Wi-Fi dispatch), T-211, T-212, T-213, `research/runbooks/h12-live-session-log.md` |
| Not used | Linux rootfs / AbilityWiFi binaries, `research/calibration/`, web, device, Linear writes |

Link grades: DIRECT / DATA FLOW / INDIRECT TARGET RESOLVED / UNKNOWN.

## 1. Headline

1. `0x1021..0x1027` are registered by **`Ptp_Init` (0x405CA428)** into the **pima/SIDC command-handler table** `0x4136B684` (100 slots x 16 B). The only consumer is the **USB SIDC (still-image class) command path** (`sidc/pima_sidc.c` -> `sidc/pima.c`). The Wi-Fi/ThreadX PTP-IP dispatcher (`Hce_PTP_RecvPacket_Process`, 0x405802A0) does not consult this table and answers these ops with `0x2005` (scoped negative). **Transport = USB, not Wi-Fi.**
2. "AP" in `EnablePTPAP.txt` is **not** evidenced to be a Wi-Fi access point. Nothing in the registration, the flag, or the handler touches Wi-Fi. The firmware string is `" Enable PTP AP  !!!"`. The meaning of "AP" stays **UNKNOWN** (it is plausibly "application"; this is a guess, not evidence).
3. The vendor ops have **no data phase**. They are *command-parameter -> response-parameter* ops: up to five u32 command params in, up to five u32 response params out. **Op `0x1027` with `param1 = byte offset` (high 16 bits = 0) returns 16 bytes of the RAM record `0x40E4DF02+offset` in response params 2..5**, with no file access, no save and no store. Sixty-four such commands return the whole 0x400-byte record. This is a **viable no-write read route**, subject to the activation gates (section 3) and one UNKNOWN (section 8, item U1).
4. "ColdData Write" (`0x1025`, param1 = 1) does **not** take host data. It saves **whatever the RAM record currently holds** (T-213's "host data phase assumed" is wrong; there is none). The record can only be filled by `0x1027` with `param1 = 0x10000 | offset` (16 B per command), by `0x1024` (20 B at +0xC), or by `0x1021`/`0x1022` (small fields). A byte-exact restore of a backup is therefore possible *in principle* iff the backup's u16 at +0x3FE already equals its byte sum (section 6). Do not send any of these.
5. Side finding: the `0x1027` offset (`uxth`) has **no bound check** in either direction. "Send.." reads 16 B and "Write.." writes 16 B at `0x40E4DF02 + (0..0xFFFF)` in RAM.

## 2. Op table (Q3)

Handler for all seven: **`0x405CA67C`**, registered `REG(0x100, op, 1, 0x405CA67C)` at `0x405CA458..0x405CA4E0` (A17, A18). The handler copies the command container into staging `0x413E3308` (A34): `+0` op (u16 `[cmd+6]`), `+2` txid (u16 `[cmd+8]`), `+4` P1 `[cmd+0xC]`, `+8` P2, `+0xC` P3, `+0x10` P4, `+0x14` P5. It dispatches with `sub r3,#0x1000 ; sub r3,#0x21 ; cmp #6 ; ldrls pc,[pc,r3,lsl 2]` (jump table `0x405CA7FC`, A35). Unknown ops fall through to `0x405CAD70`, which clears the op field and **sends no reply** (A36). RAM record base `REC = 0x40E4DF02`. Replies go through `0x405E6AC0(code, n, p...)` -> `0x40334F34`, which only stages `{code u16 @0x4138DEBC, n u8 (<=5) @+2, params u32[n] @0x4138DEC0}` (A50, A51).

| Op | Arm | Params in | Data phase | Log string (title) | Action | Persists? |
|---|---|---|---|---|---|---|
| `0x1021` | `0x405CA818` | P1 = 1 write / 0 read; P2 | none | "Process Language Setting Write" / "...read" | P1=1: `u16 REC+0xC4 = low16(P2)`, reply `0x2001`/0 params. P1=0: reply `0x2001` with 1 param = `u16 REC+0xC4`. Else "Wrong Param1" | RAM only |
| `0x1022` | `0x405CA8AC` | P1 = 1 / 0; P2..P5 | none | "USER ID has no longer using in DSC model...", "Process User ID Setting Write" / "...Read" | P1=1: four 2-byte copies of P2..P5 (low halves) to `REC+0x3E/+0x40/+0x42/+0x44`. P1=0: reply 2 params (`REC+0x3E..0x45` as 2 dwords) | RAM only |
| `0x1023` | `0x405CA9D8` | P1 logged only | none | (none; logs `usBarCode 1..5`) | copy `REC+0xC..+0x1F` (0x14 B) to stack, reply `0x2001` with **5 params = those 20 bytes** | read-only |
| `0x1024` | `0x405CAA40` | P1..P5 | none | "Process Seaial number Setting Write" | `memcpy(REC+0xC, &P1, 0x14)` (P1..P5 as 20 bytes), reply `0x2001`/0 params | RAM only |
| `0x1025` | `0x405CAB14` | P1 = 1 write / 0 read | none | "Process ColdData Write" / "Process ColdData Read" | P1=1: `0x40125E4C(path, 0, 0x400, REC)` = **save RAM record to A:\RO_RES\COLDDATA.BIN**, then UI/state housekeeping, reply. P1=0: `0x40125D94(path, 0, 0x400, REC)` = **reload file into RAM**, reply `0x2001`/0. Else "Wrong Param1 setting!!!!" + reply `0x2001`/0 | P1=1 **writes NAND file** |
| `0x1026` | `0x405CAC4C` | P1 | none | (none) | P1=1: `0x2001`/0 params. P1=0: `0x2001` with 3 zero params. Else `0x200A`. A stub | none |
| `0x1027` | `0x405CAC80` | P1: low16 = offset, high16 = mode (0 = Send, 1 = Write..); P2..P5 for Write | none | "Process ColdData Send.." (hi16=0) / "Process ColdData Write.." (hi16=1) / "Wrong Param1 setting!!!!" | **Send..**: `memcpy(stack, REC+offset, 0x10)`; reply `0x2001`, 5 params = `{0, dw0, dw1, dw2, dw3}`. **Write..**: `memcpy(REC+offset, &P2, 0x10)` (P2..P5 = 16 B), reply `0x2001`/0 params | Send: none. Write..: RAM only |

Evidence: A35, A37-A49; raw words in section 9. String addresses match the lead census (`Process ColdData Write` string `0x40BFE8E2`, pool ref `0x405CAE40`; `Read` `0x40BFE911`/`0x405CAE64`; `Send..` `0x40BFE960`/`0x405CAE68`; `Write..` `0x40BFE9E7`/`0x405CAE80`). Language/User-ID/Serial strings at `0x40BFE40F..0x40BFE7A2` are in this same handler (the lead's "same code block" observation is confirmed: they are arms of one handler).

**Grades.** Op table and arm behavior: **PASS, DIRECT** (instruction words). The *wire* encoding of the params (command container +0xC.. little-endian u32, response container params) is **DATA FLOW** to the staging buffer `0x4138DEC0`; the actual USB bulk serialization of the response was not traced (UNKNOWN, USB controller layer, out of scope).

## 3. Q1 Transport: where the table lives and who consumes it

| Edge | Evidence | Link grade |
|---|---|---|
| `Ptp_Init` -> `REG(0x100, op, 1, handler)` x7 | A17-A19 | DIRECT |
| `REG 0x405E6868`, group `0x100` -> `0x402E753C` (add) / `0x402E75A0` (delete) | A20 | DIRECT |
| Add writes `{code, flag=1, handler, extra}` into 16-byte slots at `0x4136B650+0x34+16*i`, i < 0x64, first slot with handler==0 and extra==0 | A21 | DIRECT |
| Lookup `0x402E75E8` (handler `+0x3C`) and flag lookup `0x402E7668` (`+0x38`) read the same table | A22 | DIRECT |
| Lookup has exactly **one** direct caller: the pima command dispatcher `0x402E778C` at `0x402E7800`; every pool word for the table lies in `0x402E68BC..0x402E7DD0` (25 words) | A23, A24 | DIRECT (scoped to direct BL and pool words) |
| `0x402E778C` calls the handler as `blx sl` with `r0 = r2 - 0xC` (command container), `r1`/`r2` = data buffers | A25 | DIRECT |
| `0x402E778C` is invoked only via pointer words `0x402E56C8` and `0x402E6238`; the latter is loaded at `0x402E5E74` by `0x402E5D78` | A27, A28 | INDIRECT TARGET RESOLVED |
| `0x402E5D78` is the **USB SIDC command handler** (`sidc/pima_sidc.c`, "Not a command block"), pointer word `0x402E635C`; T-081 lists it as the SIDC (mode 3) handler | A28, A29 | INDIRECT TARGET RESOLVED (slot identity from T-081) |
| `0x402E778C` contains `sidc/pima.c` assert text | A26 | DIRECT |

So `Ptp_Init` registers into the **USB SIDC** command table. **Wi-Fi/ThreadX side (scoped negative, PASS):**

* The Wi-Fi tunnel dispatcher is `0x405802A0` (`Hce_PTP_RecvPacket_Process`, T-206 section 9.3). The window `[0x40580000,0x40583000)` has no `MOVW #0x1021..#0x1027` (A30), so its opcode switch cannot select these ops. They fall to the default -> `Customer_Opration_Handle 0x4057AE4C`, whose prologue compares only `0x902B, 0x9041, 0x9042, 0x9051, 0x9052, 0x9054, 0x9056` and returns 0 for anything else (`0x4057EE34`), producing the `0x2005` reply (A31, A32; T-206).
* No pool word for the op table, its lookups or `0x402E778C` lies in `[0x40580000,0x40583000)` or `[0x4057A000,0x4057F000)` (A33).
* **Blind spots:** computed/indirect calls into the pima module from Wi-Fi code; the Linux side (not opened); other Wi-Fi opcode paths (e.g. `0x4061898C` and the descriptor channel 0 route) were not re-examined; a MOVW-less opcode constant (e.g. built by `add`/`sub`) would not be found. **Verdict: PASS for "USB SIDC is the consumer"; Wi-Fi not a consumer (scoped).**

**What "AP" means (Q1):** the existence flag is the byte `[0x40E139D8]`, written at one site (`0x405C903C`) and read at one site (`0x405CA444`) (A4, A5, A15). The only string tied to it is `"\n\n  Enable PTP AP  !!!\n\n"` (A16). Nothing here references a Wi-Fi interface, an access-point list or the AbilityWiFi tunnel. **Grade: "AP = Wi-Fi access point" is NOT supported (FAIL as a reading of this feature); the positive meaning is INCONCLUSIVE.** The name does not need a Wi-Fi reading to make sense: it enables PTP vendor commands on the USB path.

## 4. Q2 Activation

**Chain (all DIRECT unless marked):**

1. **USB attach into the DPS/PTP UI group.** `0x405C9C18` ("USB IN Creat ..." log at `0x405C9BF0`) tail-branches at `0x405C9C44` to **`0x405C8F64`** (log `"EnterUIDpsGroup"`). `0x405C9C18` has 7 direct callers in the UI mode state machine (`0x404D61A8, 0x404D6888, 0x404D7520, 0x404D8728, 0x404D9C4C, 0x404DAA84, 0x40518578`) (A8, A11, A12). A second entry is a tail-B from the DPS print-message handler at `0x40684CB8`. **The function entry is `0x405C8F64`, not `0x405C8FF0` as T-212 states** (`0x405C8FF0` is a mid-function `ldr`).
2. **Mount gate.** The u16 at `0x40E65950+0xF8E` (= `0x40E668DE`, "struct+2" of `0x40E668DC`) must be **0** or the function returns without registering anything. The attach function re-mounts through `0x404E82A8/0x404E8A00/0x404E8A6C`, which sets `struct+2 = (mount-error code [0x40E65950+0x1010]) != 0`, so the gate means **"SD card mounted OK"** (A9, A10). Both reads of the gate (`0x405C8FE0` shortcut and `0x405C9014` after the mount) branch to `0x405C9030` only on 0.
3. **The file check.** At `0x405C9030` the function calls `0x405219CC` (the sole caller, A3), which does `0x4015C52C("D:\EnablePTPAP.txt")` and normalizes to 0/1 (`adds r0,r0,#0 ; movne r0,#1`, A1, A2). `0x4015C52C` = open(mode `0x10` read) -> size (`0x4013F500`) -> close -> **return size** (A6, A7). So the condition is **"opens for read AND size != 0"**: an empty (0-byte) file counts as absent. A size-query failure (`vfsFileSizeGet` error returns -1) would count as present (edge case, not expected). **This corrects T-212/T-213, which said "exists".** The result is stored to `[0x40E139D8]` (A4).
4. **`Ptp_Init` (0x405CA428)** is called right after, `BL 0x405C9040`. It logs `"Ptp_Init"`, reads the flag byte, and `beq 0x405CA4E4` skips the whole `0x1021..0x1027` block when the flag is 0 (A15, A19). If non-zero it logs `" Enable PTP AP  !!!"` and registers the seven ops. It then registers unconditional callbacks/config (`0x405E6BC4` codes 9/7/8/0xC; `0x405E6868` groups 0x101/0x203/0x209/0x20C/0x208) that are independent of the flag.
5. **Second caller (Card-IN arm).** `0x404D6A9C` calls `Ptp_Init` in the UI-mode arm for `gsUI.uwMode == 0x8000` ("Ignore Card IN, cause enter PictBridge with no-card" is the sibling arm, A14). It does **not** recompute the flag, so it reuses the stale value from the last attach (A15). Practical consequence: **the card with the file must be present and mounted at USB-attach time**; inserting it afterwards does not enable the ops.

**When:** at every USB attach that goes through `0x405C8F64`; the flag is recomputed **per attach**, so create/remove the file before attaching. Whether the owner's live PTP session (cable-at-power-on, Phase 0B) came up through this exact function, rather than another route that also registers the `External Memory` store (a pool word for that string also sits in the SIDC personality function near `0x405235C4`, T-163), is **UNKNOWN (U1)**. `Ptp_Init` has only the two callers above (direct BL/B scan, no pointer words, A13).

**Side effects of activation (Q2):** `Ptp_Init`'s own body contains only `printf`-style logs (`0x40004064`), the register/config dispatcher `0x405E6868`, and the callback registrar `0x405E6BC4`; no `vfs` write and no call to `0x40125E4C` or `0x4015B928` (A44, A45 for the handler range; `Ptp_Init` body inspected in full, 0x405CA428..0x405CA5B8). The attach function's other callees (`0x405CBC18` DPS DCF init, `0x4015C318` media-control flag, `0x4015BF04` idle-mode set, `0x4038DDB0` LUN map, `0x405C6954`, `0x405E6868 0x206`) were sampled, not exhaustively traced. T-213 enumerated all 71 COLDDATA save sites and found 0 in boot and none in this attach function. **Grade: no COLDDATA write by activation: PASS (scoped to direct callees listed); "no internal-storage write at all" is not claimed** (the mount and DPS init were not traced for RTC/NAND bookkeeping).

## 5. Q4 ColdData Read / Send

* **`0x1027`, hi16 = 0 ("Send..")** returns the **RAM record as it is** at `REC + (P1 & 0xFFFF)`, 16 bytes, no reload, no file access, no write, no state change other than the staging op field (A47, A48). Response: code `0x2001`, 5 params `{0, dw0, dw1, dw2, dw3}` where `dwN` are consecutive little-endian dwords of the 16 bytes (the first response param is always 0: `str r4,[sp,#0x14]` with `r4 = hi16 = 0`; `0x405CACC0`).
* **`0x1025`, P1 = 0 ("Read")** *reloads* the file into the RAM record (`0x40125D94 -> 0x4015BA48`, offset 0, len 0x400) and replies `0x2001`/0. The loader opens read-only (`mov r1,#0x10`), checks the file size (`'ui size exceed'`), seeks, reads and closes, and calls neither the save nor the file writer (A52). **On a failed or short load the buffer is not cleared** (no `memset` in `0x4015BA48..0x4015BB4C`, A53), exactly as T-211 states. A silent failed reload therefore leaves the earlier RAM contents in place and the `0x2001` reply does not tell the host. This path returns no data itself; follow it with `0x1027` reads.
* **Boot state of the RAM record.** A boot loader of the same file into the same buffer exists (`0x405219A0`, `BL 0x40125D94`, A54), so on a healthy boot the record equals the file. If that boot load failed, the record is stale/zero and `0x1027` would return that. Mitigation is the checksum test (section 7).
* **Bytes and layout.** The record offset 0 corresponds to file offset 0 (loader: `off=0, len=0x400`, A52). 64 requests at offsets `0x000, 0x010, ... 0x3F0` cover `[0, 0x400)`; the last chunk contains the checksum u16 at `+0x3FE`.

**Verdict Q4: PASS (DIRECT for the RAM copy; the reply serialization is DATA FLOW to staging).** `Read/Send` do not write, save or modify anything. `1025/P1=0` does a file *read* only.

## 6. Q5 ColdData Write / Write..

* **`0x1025` P1=1** takes **no** host data and no fields. It runs `0x40125E4C("A:\RO_RES\COLDDATA.BIN", 0, 0x400, REC)` immediately after logging, with no store into the record between the P1==1 test and the call (A41, A43, A56). It then does UI/state housekeeping (`0x40041C44`, `0x40127D00`, `0x405AEE70`, ...) and replies. The save is the one T-211 describes: because path/len/offset match, it recomputes the **8-bit byte sum of `[0, 0x3FE)`** (`0x4015BD58`), logs `Cold Data CheckSum re-conut`, stores it **unconditionally** as a u16 at `+0x3FE`, then writes the whole 0x400 file (A55).
* **`0x1027` P1 = `0x10000 | off`** copies P2..P5 (16 B) into `REC+off` in RAM. **`0x1024`** copies P1..P5 (20 B) into `REC+0xC..+0x1F`. **`0x1021`**/**`0x1022`** set `REC+0xC4` (u16) and `REC+0x3E..0x45`. None of these saves.
* **Anything else re-stamping fields?** In `0x405CA67C..0x405CAD84` there is no literal pool reference to `REC+4/+6/+8` (A56) and no second save (A44). T-211's three-halfword forcing (+4/+6/+8 = 2/0/6) is therefore **not** applied by the `0x1025` path; only the `+0x3FE` re-stamp (inside `0x40125E4C`) applies. (The +4/+6/+8 forcing belongs to the Clbt-side wrapper T-211 analysed; I did not re-open it here.)
* **Byte-exact restore?** Possible in principle with 64 `0x1027` writes (offsets 0..0x3F0) followed by `0x1025 P1=1`, and it is **exact iff the backup's u16 at +0x3FE already equals its byte sum of `[0,0x3FE)` & 0xFF (with the high byte 0)**; otherwise the save changes exactly those two bytes. There is no per-chunk bound check and no access control other than the file gate. **Not recommended and not part of the procedure**: a partial restore (any lost chunk) followed by the save would overwrite the file with a mixed record.

**Verdict Q5: PASS (DIRECT).** T-213's assumption "host data phase fills RAM" is **corrected**: there is no data phase.

## 7. Q6 Other ops: stores

* `0x1021` Language: RAM u16 `REC+0xC4`. `0x1022` User ID: RAM `REC+0x3E..0x45` (the firmware logs that User ID is no longer used). `0x1024` Serial/"barcode": RAM `REC+0xC..0x1F`. `0x1026`: none. **None of them calls any save**, so they reach NAND only if a later COLDDATA save in the same boot (e.g. `0x1025` P1=1, a Clbt save, or any of T-213's 71 sites) writes the whole record. Persistence of these fields is therefore *indirect* and goes through the same `0x40125E4C`.
* Because they all live in the same RAM record that `0x1027` reads, a read taken **after** any of these writes no longer equals the file. Take the read first.

## 8. Scoped negatives, blind spots, unknowns

| ID | Statement | Scope / blind spot |
|---|---|---|
| N1 | No Wi-Fi/ThreadX consumer of the table | direct BL and literal pool words only; computed calls and the Linux side not checked |
| N2 | `Ptp_Init` has exactly 2 callers | direct B/BL scan over the slice (A13, now counting conditional branches too) and 0 pointer words; a computed call is not excluded |
| N3 | The flag `[0x40E139D8]` is written/read only at 2 sites | pool-word references only |
| N4 | No COLDDATA save from the handler other than `0x405CAB48` | direct BL scan in `[0x405CA67C,0x405CAD84)` (A44); indirect calls via function pointers inside the handler not seen |
| U1 | **Whether the owner's live USB-PTP connection runs through `0x405C8F64`** | **UNKNOWN.** `External Memory` is also set from the SIDC personality function (T-163) which has no `Ptp_Init` call. The decisive check is the live probe itself (section 9): `0x2005` or no reply = not registered. |
| U2 | **Whether a PTP session must be open** for a registered op | the dispatcher skips the state check when a custom handler exists (`0x402E7878..0x402E7880`), but the SIDC pre-dispatch state switch (`0x402E5D94`) was not traced. Open a session (standard `0x1002`) first. |
| U3 | **The wire encoding of the response params and GetDeviceInfo's op list** | not traced; whether the new ops show up in `OperationsSupported` is unknown (they may not; do not use it as a gate). |
| U4 | `D:` is the SD card root | taken from T-212/T-207; the live log shows storage `0x10001` = SD. |
| U5 | Attach function's remaining callees for RTC/NAND bookkeeping | sampled, not exhaustive. |

## 9. Recommended live procedure: no-write read of COLDDATA.BIN

**Viable?** Yes, conditional on U1 (and U2). The read arm is `memcpy` + reply only; no `vfs`, no save.

1. **SD card.** Create an `EnablePTPAP.txt` at the card root (the `D:\` of T-212) containing **at least one byte** (for example one ASCII `1` + newline). Size 0 will not work. Nothing else is needed on the card. (This is a host write to the SD card, not to camera internal storage.)
2. **Boot / mode.** Insert the card, then power the camera on and attach USB **after** the card is mounted (or boot with the cable in; Phase 0B showed that comes up as USB PTP). The flag is evaluated at each USB attach, and a card inserted after attach does not re-evaluate it (A15). Keep the camera in its normal PTP personality.
3. **Transport.** USB PTP only (04cb:030a). Raw libusb/pyusb command containers (type 1). Not Wi-Fi.
4. **Session.** Send `OpenSession (0x1002)` with a session id. Do not rely on `GetDeviceInfo` to show `0x1021..0x1027`.
5. **Probe.** Send operation `0x1027` with **one parameter, `0x00000000`**, transaction id n, no data phase. Expected: response code **`0x2001`** with **5 params**: `{0, dw0, dw1, dw2, dw3}`. A `0x2005` response or no response means the ops are not registered (the file/mount gate failed or U1) -> stop and record it.
6. **Read the record.** For `off` in `0x000, 0x010, ..., 0x3F0` (64 commands), send `0x1027` with `param1 = off` (exactly the offset; high 16 bits 0). Append `struct.pack('<4I', P2, P3, P4, P5)` to a buffer. Do not exceed `0x3F0` (larger offsets read other RAM).
7. **Verify the 0x400-byte buffer.** `len == 0x400`; `u16le(buf[0x3FE:0x400]) == sum(buf[0:0x3FE]) & 0xFF` (high byte 0); two passes identical. If the checksum fails, suspect a stale/zero RAM record (boot load failure, U1/boot-state) rather than a transport error; do **not** "fix" it.
8. **Optional cross-check against the file (still no write):** send `0x1025` with `param1 = 0` (reload from NAND, read-only), then repeat steps 6-7 and diff. If the reload silently failed (no clear on failure) the second pass equals the first.
9. **Do not send** (each changes RAM or writes NAND): `0x1025` with `param1 = 1` (**rewrites COLDDATA.BIN**), `0x1027` with `param1 >= 0x10000` ("Write.."), `0x1024`, `0x1021`/`0x1022` with `param1 = 1`, any `0x1027` offset above `0x3F0`, any unrecognized op in `0x1021..0x1027` with other `param1` values, and anything in the `0x9xxx` space.
10. **Archive** the buffer with a hash and the exact request/response bytes, and keep the log lines (`Process ColdData Send..`, `ulParam1`) if a UART/log tap exists.

**If it does not work:** the smallest missing link is U1, "which USB attach function the live PTP session ran through." The one-command discriminator is step 5.

## 10. Corrections to earlier reports

| Report | Statement | Correction |
|---|---|---|
| T-213 | "host data phase assumed to fill RAM; not verified" (row for `0x405CAB48`, section "PTP ops") | There is **no data phase** on any of `0x1021..0x1027`; the record is filled only by `0x1027` (hi16=1), `0x1024`, `0x1021/1022` (A47-A49, A51). |
| T-213 | "registered only when `D:\EnablePTPAP.txt` exists" | Condition is **opens for read AND size != 0, evaluated at USB attach, with the card mounted** (A1-A10). |
| T-212 | "USB attach function `0x405C8FF0`" | The function entry is `0x405C8F64` ("EnterUIDpsGroup"); `0x405C8FF0` is mid-function. The flag is written at `0x405C903C` (A4). |
| T-212 | rows R7 / PTP: "NOT VIABLE ... existence/config flags only"; "no read route" | EnablePTPAP is **not** a mere config flag: it gates a USB PTP vendor command set that includes a RAM-record dump (`0x1027`). The route is viable subject to U1/U2. |
| T-213 | handler `0x405CAB48` is "SFR (writes whatever the RAM record holds)" | Confirmed (A41, A43, A55), with the added fact that nothing else re-stamps (A56). |

## 11. Raw evidence (selected words)

| Address | Word | Decode |
|---|---|---|
| `0x405219D0` | `E59F000C` | `ldr r0,[pc,#0xC]` -> pool `0x405219E4 = 0x40BC87EE` (`D:\EnablePTPAP.txt`) |
| `0x405219D4` | `EBF0EAD4` | `bl 0x4015C52C` |
| `0x405219D8,DC` | `E2900000, 13A00001` | `adds r0,r0,#0 ; movne r0,#1` |
| `0x405C9030` | `EB..` | `bl 0x405219CC`; then `0x405C903C E5C30000 strb r0,[r3]` (r3 = `0x40E139D8`) |
| `0x405CA444..4C` | `E5D33000 E3530000 0A000024` | `ldrb r3,[r3] ; cmp r3,#0 ; beq 0x405CA4E4` |
| `0x405CA458..68` | `E3011021 E3A02001 E59F315C E3A00C01 EBxxxxxx` | op `0x1021`, flag 1, handler `0x405CA67C`, group `0x100`, `bl 0x405E6868` (repeated to `0x1027`) |
| `0x402E7564..74` | `E084C20C E58C0034 E58C1038 E58C203C E58C3040` | slot = `0x4136B650 + 16*i`; store code `+0x34`, flag `+0x38`, handler `+0x3C`, extra `+0x40` |
| `0x402E7848` | `E12FFF3A` | `blx sl` (handler), preceded by `0x402E783C E247000C sub r0,r7,#0xC` |
| `0x402E5E90..98` | `E5941008 E284200C E12FFF3C` | `ldr r1,[r4,#8] ; add r2,r4,#0xC ; blx ip` (ip = `0x402E778C`) |
| `0x405CA7E8..F4` | `E2433A01 E2433021 E3530006 979FF103` | `sub r3,#0x1000 ; sub r3,#0x21 ; cmp r3,#6 ; ldrls pc,[pc,r3,lsl 2]` |
| `0x405CAC90..A4` | `E5945004 E1A04825 E1A04804 E3540000 E6FF5075 1A000022` | `ldr r5,[r4,#4] ; lsr r4,r5,#16 ; lsl r4,r4,#16 ; cmp r4,#0 ; uxth r5,r5 ; bne` |
| `0x405CACB0..C4` | `E59F10EC E3A02010 E0811005 E28D0018 E58D4014 EB..` | `ldr r1,=REC ; mov r2,#0x10 ; add r1,r1,r5 ; add r0,sp,#0x18 ; str r4,[sp,#0x14] ; bl memcpy` |
| `0x405CAB38..48` | `E3A02B01 E3A01000 E59F305C E59F00F8 EBxxxxxx` | `r2=0x400 ; r1=0 ; r3=REC ; r0=path ; bl 0x40125E4C` |
| `0x405CAC44` | `EB..` | `bl 0x40125D94` (Read) |
| `0x40125E98..EC8` | `E30053FE ... EB00D7AB ... E184A0B5` | `movw r5,#0x3FE ; bl 0x4015BD58 ; strh sl,[r4,r5]` (unconditional) |
| `0x4015BD64..6C` | `E7D02001 E0833002 E6EF3073` | `ldrb r2,[r0,r1] ; add r3,r3,r2 ; uxtb r3,r3` (8-bit sum) |

Pre-handoff check: (1) bytes/ranges re-decoded by the script; (2) CFG path of attach -> gate -> Ptp_Init -> flag branch followed through actual `beq`/`BL` words; (3) param/response data flow is verified to the staging buffer `0x4138DEC0` only, wire encoding and USB send left UNKNOWN; (4) alternative: the live PTP session might not have passed through `0x405C8F64` (U1); (5) the "viable" label is conditional on U1/U2, stated as such.
