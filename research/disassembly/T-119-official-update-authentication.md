# T-119 — Graded architectural model of the official manufacturer update path
### Update-time ordering vs boot-time integrity, 2.00 UPD + APP

Task-owned, **offline / read-only static analysis only**. No firmware execution, emulation,
extraction, device/SD/USB action, flashing, package construction, bypass or key recovery.
Unique outputs: this report and `scripts/disassembly/t119_lib.py`, `t119_flow.py`,
`t119_verify.py`. No Notion record, ledger, shared report or other agent's file was modified.

Notion task: <https://app.notion.com/p/4197cf2cb51381bbb9a7e4653f3aa42a>

---

## 0. Verdict (short)

The manufacturer update path in the approved slices is a **checksum-and-read-back updater with no
cryptographic authentication**:

| Question | Answer | Grade / scope |
|---|---|---|
| Additive checksum verified? | **PASS** — a 32-bit additive word sum over the declared content length must equal 0; nonzero returns code 9 before any write-shaped call | CONFIRMED, UPD `[0x1831C,0x18420)` |
| Cryptographic authenticity verified? | **FAIL (bounded)** — no key, certificate, signature descriptor, asymmetric primitive or MAC is consumed anywhere on the traced update path; every "verify" site resolves to an additive sum, a magic compare or a source↔read-back compare | CONFIRMED for these images; any verifier outside UPD/APP is unresolved |
| Authenticity enforced on update? | **FAIL (bounded) / INCONCLUSIVE (universal)** — nothing in UPD or APP can enforce what it does not contain; whether a stage *outside* these slices gates the update is UNKNOWN | scoped |
| Installed firmware authenticated at boot? | **INCONCLUSIVE** — the APP multiboot stage verifier calls runtime-installed hooks through a zero-initialised table (`0x40000BC0`); the implementation is not in the image and the only naming is `chksum` | bounded negative |
| Rejection precedes persistent modification? | **FAIL for the general form; PASS only for the container-level gate** — magic/checksum/storage-type/size rejections all precede the first write-shaped call, but the backup-file stage, Firmware1 and Firmware2 are written in sequence and a later failure leaves earlier writes in place | CONFIRMED structure; medium UNKNOWN |

Two distinctions the rest of the report keeps explicit:

* **Update time** (UPD `0x4001831C` engine, card/console wrappers) versus **boot time**
  (APP `0x4000F064` multiboot stage loop + hook table; separate code, separate image area).
* **Demonstrated gate** (a branch on a value computed from the input) versus **algorithm present**
  (a checksum routine that exists but does not control progress). Every ordering claim below cites
  the branch that implements it.

---

## 1. Inputs, provenance, tools

| label | path | size | SHA-256 | source range |
|---|---|---|---|---|
| UPD | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 = `0xA2A00` | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | `[0x000200,0x0A2C00)` |
| APP | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 = `0xE38400` | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | `[0x8FE3D20,0x9E1C120)` |
| INDEX | `research/tooling/firmware-2.00-app-index.json` | — | `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` | 38.5 % byte coverage, direct `BL`/`BLX(imm)` edges only |

`f` = slice offset. Working mapping **VA = 0x40000000 + f** (PROVISIONAL, inherited from
T-033/T-034/T-108 — not a physical address). UPD source offset `orig = f + 0x200`; APP
`orig = f + 0x8FE3D20`. All ranges are **end-exclusive** slice-local `[start,end)`.

**Mapping caveat found here.** Offset `0xBC0` is *code* in UPD (`b .` at `0x40000BC0`) and *zero
data* in APP (`0x40000BC0..0x40000BD0`). The two slices therefore cannot both be resident at
`0x40000000` unless they are never co-resident, or one uses a different base. Nothing in this
report depends on a physical address; APP-internal absolute addresses (`0x40000BC0`,
`0x40000B00`, `0x40E49190`) are used only as image-internal identifiers exactly as the code forms
them.

Tools: Python 3.14.6; Capstone 5.0.7 (`CS_ARCH_ARM`, `CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN`);
shared `scripts/analysis/xhalf.py` (hash-pinned loader, A32 field decoders, `FunctionIndex`).
REA/Ghidra was **not** opened: UPD has no function index, and the ordering questions are decided by
branch guards that Capstone plus an independent own-decoder resolve; importing 666 KiB of raw UPD
would not have added decision value. Prior work reused without re-derivation: T-034/T-035
(parser/engine dataflow, capacity semantics, conditional stage guards), T-117 (trailer),
T-118 (crypto capability census, bounded negatives).

| artifact | SHA-256 |
|---|---|
| `scripts/disassembly/t119_lib.py` | `f1121e523023919d1d84c0134cc90e73f9cd5dd78c9308177bbeb9eb21a1b611` |
| `scripts/disassembly/t119_flow.py` | `5267f99b11b6e3c7d08b033e3a0b54957a17306b014358cb86d35ad99c32f6a8` |
| `scripts/disassembly/t119_verify.py` | `3dca9ee368b83f5ed2acee9f7eb3eb731ad437ab3ba0f5a823748694e202176f` |

`t119_verify.py`: **66/66 checks passed, exit 0**. The count is not the evidence; §8 maps each
check to the claim it supports and §10 lists what the suite does not cover.

Reproduce:

```sh
python3 scripts/disassembly/t119_verify.py                  # 66/66
python3 scripts/disassembly/t119_flow.py stage-map           # engine stage anchors
python3 scripts/disassembly/t119_flow.py boot-map            # APP hook-table anchors
python3 scripts/disassembly/t119_flow.py eng 0x4001831c 0x40018440
python3 scripts/disassembly/t119_flow.py eng 0x40018ae0 0x40018b90
python3 scripts/disassembly/t119_flow.py eng 0x4001976c 0x40019910
python3 scripts/disassembly/t119_flow.py eng 0x40019b8c 0x40019db4
python3 scripts/disassembly/t119_flow.py callers app 0x405ae02c
```

Grades follow `AGENTS.md`: **CONFIRMED** = reproduced from primary bytes; **PROVISIONAL** = bytes
confirmed, functional label inferred; **DETECTED** = pattern matched, not proof; **UNKNOWN** =
insufficient evidence. "Write-shaped" marks a call whose argument pattern, length compare and
adjacent log string are consistent with a write, **not** a proven filesystem or flash ABI.

---

## 2. Two entry points, one engine (UPD)

```
console ".brn" command                       in-memory/IPC caller (caller not found)
  f=0x1048  BL 0x4000FC70                      BL/B 0x4000FCAC
        │  (path copy + 0x5A marker)                │ (same marker, args r0=buf r1=len r2=str)
        ▼                                           ▼
  0x400172AC  banner + drive parse           0x40016E20  banner + devId provisioning
        │  BL 0x40016F3C                            │ BL 0x40016CAC
        ▼                                           ▼
  0x40016F3C  open/read path file            0x40016CAC  descriptor{0,len,0,len,buf,len}
        │  BL 0x40016758 parser                     │ BL 0x40016758 parser
        │  BLX 0x4001831C engine  ◄─────────────────┘ BLX 0x4001831C engine (+ backup-drive probe)
        ▼
  0x4001831C CardUpdate engine (checksum → storage gate → stages)
```

* `0x4000FC70` is called from `f=0x1048` (after an `r`/`n` character guard) and tail-branches to
  `0x400172AC`; `0x4000FCAC` tail-branches to `0x40016E20` and has **no** direct/immediate caller
  in the UPD slice (bounded: computed/IPC dispatch is a blind spot).
* The file route reads `D:\firmware.brn`-style paths (`"filePath = %s"`, `"filePath:%s drive:%x"`);
  both routes end in the same engine, so the ordering model below applies to both.
* The memory route performs one extra pre-engine step: when `[container+0x264] != 0` it resolves a
  **backup drive letter** from the global at `0x4009DE18+8` (getter `0x4001A20C`, setter
  `0x4001A21C`) and probes it (`0x4004241C`). `[CardUpdate]devId err %u` is about this drive id,
  **not** a camera model id: the same byte is compared with `'C'`/`'D'` at `0x18630..0x18640`.
  Correction to a tempting reading: `cmp r0,#0x3F` at `0x16E88` is `'?'` (unset), not a model code.

---

## 3. Container recognition and the additive checksum

### 3.1 Recognition (`0x40016758`, `[0x16758,0x16BF0)`)

The parser receives the 24-byte descriptor, allocates `0x280`, copies the descriptor and the first
`0x200` file bytes, then compares ASCII magics:

| site | word | instruction | effect |
|---|---|---|---|
| `0x167C4` | `0xE59F1430` | `ldr r1,[pc,#0x430]` → `0x400944FC` | `"SUNP BURN FILE"` |
| `0x167CC` | `0xE12FFF35` | `blx r5` (`0x40088324`) | strcmp-shaped compare |
| `0x167D0/0x167D4` | `0xE3500000` / `0x1A000003` | `cmp r0,#0` / `bne 0x400167E8` | fall through to `"ICAT BURN FILE"` |
| `0x16838/0x1683C/0x16840` | `blx r3` / `cmp r0,#0` / `0x1A0000E0` | `bne 0x40016BC8` | `"SUNP BURN HDR 1"` mismatch → parser error block |
| `0x168B8..0x168C4` | `"SUNP BURN HDR 2"` / `"ICAT BURN HDR 2"` | same shape | HDR2 variant selection |
| `0x1695C..0x1696C` | `0xE5D03000` / `0xE223307A` / `0xE4C03001` | `ldrb r3,[r0]` / `eor r3,r3,#0x7a` / `strb r3,[r0],#1` | HDR2/3 record block is **XOR-0x7A obfuscated** and decoded in RAM |

The parser's own literal targets contain none of the write-shaped helpers
(`0x40040798`, `0x4004241C`, `0x400433BC`, `0x4004309C`, `0x4006B130`) — check
`P6.parser_no_write_shaped_literal`. Parser failure therefore cannot have written anything: it
only allocates, copies, compares and (on the truncation fallback) seeks/reads.

### 3.2 Additive checksum (`0x4001831C`, `[0x1831C,0x18420)`)

```
0x4001831C  push {r4-r8,sb,sl,fp,lr} ; sub sp,#0x94
0x40018328  str r0,[sp,#0x48]              ; r0 = file buffer
0x4001832C  mov r4,r1                     ; parser object
0x40018330  ldr r7,[r1,#0x10]  (0xE5917010) ; checksum length = container word 0x10
0x4001833C  ldr sl,[pc,#0xFCC] (0xE59FAFCC) ; sl = 0x4006B130 additive word sum
0x40018344..0x400183FC                      ; chunk loop; tail bytes via the byte path
0x40018400  cmp r8,#0         (0xE3580000)  ; r8 = accumulated sum
0x40018404  beq 0x4001A1AC    (0x0A000768)  ; sum == 0 -> continue
0x40018408  ldr r0,"BRN file chksum err:%08x"
0x40018418  mov r5,#9         (0xE3A05009)  ; error code 9
0x4001841C  b 0x4001A200      (0xEA000777)  ; epilogue
```

* The helper body is `0x4006B150 ldr r5,[ip],#4` / `0x4006B154 add r0,r0,r5` /
  `0x4006B158 cmp ip,r4`: additive, no carry chain, no polynomial, no key.
* **Scope of the sum:** the length is the container field at byte offset `0x10`, not the file size
  and not the parser capacity. Bytes beyond that declared length are not covered by this sum. The
  range is clamped against the buffer capacity and, if it exceeds the in-memory prefix, completed
  by the read fallback `0x40017654` (seek `0x40040820` + read `0x4004073C`).
* **Call audit of the prologue:** the only calls in `[0x1831C,0x18408)` are two `blx` to
  `0x4006B130` and one `bl 0x40017654` (read fallback). No medium method, no filesystem helper, no
  `[fd+0x60]` dispatch. Check `E5.no_write_before_checksum_guard`.
* `0x4001A1AC` is **not** a return: it reports a phase (`0x4001B1A4(2)`, `0x4001B1AC(2)`), reads
  container fields `+0x21C/+0x220/+0x224` and continues at `0x40018420`/`0x40018428` with a
  callback `0x400165F0(mode)`.

**Answer: a bad additive sum prevents every subsequent stage of this engine** (including the
filesystem-shaped backup stage, all firmware writes and the DRAM programming): control leaves at
`0x4001841C` with code 9 and the engine's only epilogue is `0x4001A200`. This is scoped to the
engine; §3.3/§7 cover what runs outside it.

---

## 4. Storage-type compatibility gate (before any firmware write)

After the checksum the engine resolves the storage object for key 1 (`0x4001A874(1)`, stored in
`0x400A39B4`), reads the device's storage-type string through `[obj+0x5C]`, and compares it against
literals selected by the container's mode field `+0x214`:

```
0x40018464  ldr r5,[r4,#0x214]          ; container mode, clamped by the switch guard
0x40018468  blx r3 (0x4001A874)         ; object = get(1)
0x40018474  str r0,[0x400A39B4]         ; global object slot
0x4001847C  ldr r6,[r0,#0x5C]           ; storage-type provider
0x40018488  blx r6                      ; r6 = pointer to the device type string
0x40018490  cmp r5,#6
0x40018494  ldrls pc,[pc,r5,lsl#2]      ; 0xE/0x979FF105, 7 entries
0x4001849C..0x400184B4 table: 0x184B8,0x184D4,0x184E0,0x1851C,0x1851C,0x184B8,0x184E0
```

| index | literal compared | length | source |
|---|---|---|---|
| 0, 5 | `"Nand"` (`0x40093EDA`) | 4 | `0x184B8` |
| 1 | `"eMMC"` (`0x400915E6`) | 4 | `0x184D4` |
| 2, 6 | `"eSD card"` (`0x40093EDF`) | 8 | `0x184E0` |
| 3, 4 | `"SPI"` (`0x400936F0`, 3 chars) or `"eSD card"` | 3 / 8 | `0x1851C` |

Mismatch falls into `0x18660..0x1867C`:

```
0x40018660  cmp r6,#0
0x40018674  ldr r0,"storageType %d mismatch %s"
0x4001867C  b 0x4001A180
0x4001A180  mov r5,#0x14          ; error 0x14
0x4001A184  b 0x4001A200          ; epilogue
```

A second switch on the same mode (`0x18584`, table `0x1858C`) selects the detection/init routine:
`0x4001BE6C` (FLASH_NAND), `0x4001D7F0` (FLASH_eMMC), `0x4001BAA8` (FLASH_eSD), `0x4001DBE8`
(FLASH_SPI) — strings at `0x40093E58/6B/7E/90`. Those routines run **after** the type string
matched; their internal side effects (erase/probe) were not inspected and are **UNKNOWN**.

This is a **compatibility gate**, and it is the only device-compatibility check that exists inside
the updater (see §5).

---

## 5. Stage order, guards and per-stage validation

All sites are UPD VAs. "Guard" means the branch that decides whether the stage runs.

| # | Stage | Guard (site, word, instruction) | Evidence of action | Validation before acting |
|---|---|---|---|---|
| 1 | Backup files (`X:/IBACKUP`) | `0x400186E0 ldr r8,[r4,#0x264]` / `0x400186F0 beq 0x4001883C` and `0x400186F4..0x400186FC` (skip if already done) | `0x40018700` `"?:/IBACKUP"`, `0x4001871C bl 0x4001740C` (create-dir-shaped), `0x40018728 blx 0x40040FE0`, per record `0x400187A0 blx 0x40041974` (save) | none beyond the container checksum; per-record `0x40041728` existence probe |
| 2 | Header "checksum1" repair | `0x4001883C ldr r3,[sb,#8]` / `0x40018840 tst r3,#2` / `0x40018844 beq 0x400188D8` | `0x400188C8 blx ip` = `[fd+0x60]` op 3; log `"damage FW1 checksum1 %04x -> %04x"` | descriptor flag only |
| 3 | Prepare / geometry | `0x40018AA0..0x40018AB0 blx ip` = `[fd+0x60]` **op 0**, args `-1,-1,-1`; `0x40018AB4 cmp r0,#1` | size-fit check; `"Card update FW size not fit"` → code 8 | container-declared sizes vs device geometry |
| 4 | **Firmware1** | `0x40018AE8 cmp r5,#0` (`[r4,#0x1C]`) / `0x40018AF4 beq 0x40018B2C` | `0x40018B10 bl 0x400176CC` | container field `+0x1C != 0` only |
| 5 | **Firmware2** | `0x40018B40 cmp r5,#1` (`[r4,#0x234]`) / `0x40018B44 bne 0x40018B7C` | `0x40018B60 bl 0x400176CC` | container field `+0x234 == 1` only |
| 6 | Resource files | loop `0x19740 ldr r3,[r4,#0x25C]` / `0x1974C blo 0x40018BA4` | `0x40019264 blx 0x40040798` (fs write) inside the resource write/read-back helper (body `[0x19020,0x192E0)`, entry not fixed); `"verify res file %s failed"` at `0x1965C` | read-back compare after each chunk |
| 7 | Disk image | drive-letter select `0x18C14 bl 0x40017BD4` → `cmp r0,#0x41`/`#0x42` (`0x18C18..0x18C24`) → `0x1A188`/`0x1A190` (op 4 queries) → sector check `0x18C2C..0x18C3C`; body `0x18DB8` | `0x40018DC0 blx 0x400433BC`; `0x40018DC8 lsl r1,ip,#9`; `0x40018DCC cmp r0,r1`; `0x40018DD4 "write image err"` | expected `sectors<<9`; verify read via `0x4004309C` at `0x40018E14` |
| 8 | rawC boot block | `0x4001976C ldr r3,[r4,#0x20]` / `0x40019774 beq 0x40019B8C` | `0x400198C4 mov r0,#1` / `0x400198C8 ldr r3,=0x4001C708` / `0x400198CC blx r3` (getter) / `0x400198E0 blx r3` (handler) | handler reads the existing 0x1000 block, `"RawCBoot"` 8-byte compare + additive sum → `"chksum NG"` / `"rawC NG"` |
| 9 | DRAM parameters | `0x40019B8C ldr r6,[r4,#0x28]` / `0x40019B94 beq 0x40019DB4` | `0x40019CF0 mov r0,#7` / `0x40019CF4 blx r3` = `[fd+0x60]` **op 7** | `strlen`+compare `"DRAMPAR3"` at `0x40019C44/0x40019C58`; fail → `"DRAMPARA sign err"`, code 0x0F |
| 10 | Backup reconciliation | `0x40019E20..0x40019E44` (`[r4,#0x264]`, `[sp,#0x4C]`) | `0x40019E78 "%s/%s"`, `0x40019E8C`, `0x40019EB0`, `0x40019EF0` (save/verify-shaped) | per-record existence/verify |
| 11 | Complete | `0x4001A04C cmp r7,#0` (`[r4,#0x230]`) / `0x4001A050 beq 0x4001A0D8` | `0x4001A054 "[CardUpdate]auto power off."` → `0x40087568(0)`, `0x40066418(0)`, then `b .` | — |

**Ordering that matters.** The stage sequence is *forward-only*: a stage's failure returns an error
code; it does not roll back an earlier stage. Concretely,
`0x40018B10` (Firmware1 worker) is executed **before** `0x40018B40` even reads the Firmware2 guard.
So a container with both firmware sections present that fails in Firmware2, in a resource file, in
the disk image, in rawC or in the DRAM parameters has already written Firmware1. This is a
**partial-update architecture**, not a transactional one.

**Retry.** The whole block from `0x186C8` (after the storage-type gate) runs up to three times:
`0x18690 mov ip,#3` / `0x186B4 str ip,[sp,#0x40]`; `0x1A0CC subs sl,sl,#1` /
`0x1A0D4 bne 0x400186C8`; `"***** Card ISP Retry! *****"` at `0x186D4`. A retry re-runs the
firmware writes (the backup stage is skipped because `[sp,#0x4C]` is set), i.e. **partial writes can
be rewritten up to three times**, and a failure on the last attempt prints `"Card ISP Error %d"`.

### 5.1 Firmware worker `0x400176CC` (`[0x176CC,0x17B50)`) — write, read-back, metadata

```
0x400176EC/0x40017704  r4 = [parser+0x1C] or [parser+0x2C]     ; image offset
0x400176F4/0x40017708  r7 = [parser+0x244] or [parser+0x248]   ; image length
0x4001773C  cmp sb,r7 ; movhs r7,sb                            ; clamp to declared length
0x40017778..0x400177A0  [obj+0x60] op 4 (twice)                ; device geometry query
0x400177B0..0x400177D0  [obj+0x60] op 2 (r1=len, r2=image)     ; prepare
chunk loop:
0x400178A0  blx 0x4006B108                                     ; 16-bit additive byte sum of the chunk
0x400178FC  blx ip            ; op 6, r1=source chunk, r2=len, r3=image, stack=offset  = WRITE
0x40017908  beq 0x40017920    ; op 6 returned nonzero -> "Update firmware failed." code 0x15
0x40017920  ldr r3,[sp,#0x30] ; cmp r3,#0
0x40017928  beq 0x40017A64    ; 4th argument == 0 -> SKIP read-back entirely
0x400179C4  mov r0,#5 ; 0x400179C8 blx ip   ; op 5 read back into a second buffer
0x400179D8  blx memcmp-shaped 0x40088178(source, read-back, r7)
0x400179E4  beq 0x40017A28    ; equal -> next chunk
0x400179F4  "[CardUpdate]verify fw failed :%d-%d." + dumps; code 0x17
end of image:
0x40017AB0  "damage FW1 checksum1 %04x -> %04x" when [global+8]&2 and image 0
0x40017AE0  mov r0,#3 ; 0x40017AE8 blx ip   ; op 3 stores checksum/metadata
```

The 4th argument is `[parser+0x22C]` (`0x18AE4 ldr sl,[r4,#0x22C]` / `0x18AEC str sl,[sp,#0x3C]`).
**Post-write read-back is container-controlled, not mandatory.** This qualifies T-118's row 14
("memcmp read-back of every chunk"): the compare exists and is instruction-accurate, but it is
skipped when the container clears `+0x22C`. The same field gates the rawC read-back
(`0x19900/0x19908`), the DRAM read-back (`0x19D10/0x19D18`) and the resource-file read-back
(`0x19294/0x192A0`), and the backup verify (`0x187C8/0x187D0`).

Observed `[fd+0x60]` op codes on this path (partial inventory from the inspected blocks; the
selected method is a runtime target, so the op semantics are PROVISIONAL):
op 0 (`0x18AB0`, `0x189BC` prepare/geometry), op 1 (`0x189EC`), op 2 (`0x177D0` prepare image),
op 3 (`0x17AE8`, `0x188C8`, `0x19FFC` metadata/checksum write), op 4 with selector r1
(`0x17784/0x177A0` geometry, `0x1894C`/`0x18968` selectors `0xC`/`0xD`, `0x197E8`, `0x19910`,
`0x1C7BC`/`0x1C7D0`), op 5 (`0x179C8` read-back), op 6 (`0x178FC` write), op 7 (`0x19CF4` DRAM),
op 9 (`0x18C0C`), op 0xA (`0x1887C`, `0x19D54`, `0x19FB8` read-back), op 0x10 (`0x19800`).

There is **no validation of the incoming firmware bytes** beyond the whole-container additive sum:
no per-image magic compare, no per-image digest of the source. The 16-bit sum computed from the
source is *stored* (op 3), not compared; the only comparison is source↔read-back.

### 5.2 rawC handler (contains `0x4001C7A0..0x4001C8B0`)

Correction to a naming detail inherited from T-118: `0x4001C840` is **not** a function entry (no
branch target, no literal pointer). It is an internal label of the handler that
`0x4001C708(index)` returns; the getter returns `[0x400A3A6C + 4*index]` and the engine calls index 1
(`0x400198C4 mov r0,#1`). The handler fetches a 0x1000-byte block through the object's own
table (`0x1C824 ldr r3,[r6]` → `0x1C83C blx r3`, direction PROVISIONAL: read), then:

```
0x4001C84C  ldr r1,"RawCBoot" (0x4009534B) ; 0x4001C850 mov r2,#8 ; 0x4001C854 blx memcmp
0x4001C85C  bne 0x4001C890                 ; magic mismatch -> r3=1
0x4001C868  bl 0x4006B130                  ; additive 32-bit sum over 0x1000
0x4001C870  moveq r3,r5 / beq 0x4001C898   ; sum==0 -> r3=0
0x4001C878  "chksum NG"
```

So the rawC stage *does* have a component magic plus an additive check — of the block already on
the medium, not of the container payload.

### 5.3 DRAM parameter stage (`[0x19B8C,0x19DB4)`)

Position: **after** Firmware1/2, resources, disk image and rawC — it is *not* a pre-write DRAM
bring-up for the update itself. It copies the parameter block from the end of the declared content
(`0x19BB0..0x19BBC rsb r5,r5,r3` with `r3=[parser+0x10]`), verifies the `"DRAMPAR3"` magic, and
programs the device through `[fd+0x60]` **op 7** (`0x19CE0..0x19CF4`). A read-back compare follows
only when `+0x22C != 0`. The engine logs `"[CardUpdate]update Dram Parameter."`, and earlier the
image contains `"UpdateDramPara, burn flash"` (`0x40094108`, DETECTED only — its consumer was not
traced). Whether op 7 reaches persistent flash is **UNKNOWN**; the only established fact is that it
is a device-mutating method invoked with a validated parameter block.

---

## 6. Model / version compatibility: demonstrated vs not found

**Demonstrated (APP, not UPD).** The APP's SD-firmware status routine
`0x405AE02C` (`[0x5AE02C,0x5AE30C)`) examines `H:\FW_TEMP.DAT` and `D:\FPUPDATE.DAT`
(copy-shaped: `0x5AE054..0x5AE060`, `"copy %s failed"` at `0x5AE0B8`), checks the same
`"SUNP BURN FILE"` magic (`0x5AE134` → `"not SUNP BRN file"`), seeks to an offset
(`0x5AE170`, `"cannot seek to signature offset"`), reads `0x1EFF` bytes, finds the `"FFSD_BRN:"`
prefix (`0x5AE1BC..0x5AE204`), and then compares a **7-byte project code** against a hardcoded
constant:

```
0x405AE230  ldr r2,[pc,#0x114] -> 0x40BE109D "KC36D10"
0x405AE234  ldr r0,"*** project: %s, SECRET_PATTERN: %s"
0x405AE240  ldr r1,[pc,#0x104] -> "KC36D10"
0x405AE244  bl 0x40021768            ; strcmp-shaped byte compare
0x405AE248  cmp r0,#0
0x405AE24C  beq 0x405AE260           ; match -> parse v%X.0x%X.0x%X and return 2
0x405AE294  "*** Project Name Different!" ; return 1
```

The UI path that consumes this requires a status of `2`: `0x4048A434 bl 0x405AE02C`,
a flag byte at `[0x40E65950+0x101F]` tested at `0x4048A438..0x4048A448`, then
`0x4048A44C cmp r0,#2` / `0x4048A450 bne ...`; only on `2` does it print
`"Update to FW Ver.%x.%02x%02x"` / `"Press [PLAY] to start"`. So a **project/model mismatch is
rejected with an explicit message before the user can start the update from that screen**.

**Version handling.** The same routine parses three version words (`0x405AE260..0x405AE28C`,
`"v%X.0x%X.0x%X"`, `"*** ulNewVer: %X, ulNewSubVer: %X, ulNewReVer: %X"`) and the UI prints
`"Update to FW Ver.%x.%02x%02x"`. **No instruction in the inspected windows compares the parsed
version with an installed-version value** — no downgrade/ordering check is demonstrated. This is a
bounded negative over `[0x5AE02C,0x5AE30C)` and `[0x4048A3E0,0x4048A520)`; a comparison elsewhere
(e.g. in the version-up menu handler) is not excluded.

**Not found (UPD).** The updater slice contains **no** project/model constant
(`b"KC36D10"` occurs 228× in APP, 0× in UPD, check `A6.project_absent_in_updater`). The updater's
own compatibility checks are the storage-type string (§4) and the size-fit checks
(`"Card update size not fit"` at `0x189C4`, `"Card update FW size not fit"` at `0x18ABC`).
Consequently, the **model gate lives in the application UI, not in the writer**; a route that
invokes the updater without that UI (console `.brn`, IPC, factory path — all unproven) would not
meet the project check inside UPD.

---

## 7. Boot-time integrity (APP) — structural check, unresolved implementation

The APP contains a multiboot stage loader attributed by its own strings
(`"multiboot/multiboot_api.c"` at `0x40ADC45E`, `"sigMbootLoad"`, `"thrMboot"`). Two data objects
matter:

* **stage table** `0x40000B00` (initialised at runtime; the code reads count/bitmask/records from
  it at `0x4000F06C..0x4000F0D0`, `0x4000F43C..0x4000F4EC`);
* **hook table** `0x40000BC0..0x40000BD0` — **all four words are zero in the image**
  (check `B1.hook_table_zero`).

`0x4000F064` (`[0xF064,0xF36C)`) walks the stage list, copies each stage's pieces to
`0x40000000 + offset` (`0x4000F1A0 add r0,r8,#0x40000000`), and calls the hooks:

| slot | reader site | null behaviour |
|---|---|---|
| `+0` | `0x4000F564 ldr r3,[pc]` → `0x4000F568 ldr r3,[r3]` | `cmp r3,#0` / `0x4000F570 popeq {r3,pc}` → **silently skipped** |
| `+4` | `0x4000F070 ldr r3,[r3,#4]` | `0x4000F078 cmp` / `0x4000F080 beq` → **silently skipped** |
| `+8` | `0x4000EFEC ldr r3,[r3,#8]` (trampoline `0x4000EFE4`) | `0x4000EFF4 popeq {r3,pc}` → **silently skipped** |
| `+0xC` | `0x4000F244` (per stage) and `0x4000F318` (final) | `0x4000F24C beq 0x4000F260` → `mvn r8,#0` → `"stg%d chksum err"`; final: `0x4000F320 beq 0x4000F334` → `"final chksum err"` then halt |

Failure policy: `0x4000F270 cmp r8,0x12345678` / `0x4000F274 bne 0x4000F290` (infinite `b .`);
on the sentinel, `"reboot"` is printed and `1` is stored to `0x1000003C`
(`0x4000F350..0x4000F358`), then the CPU halts. Success prints `"stg%d OK(%d)"`.

**Writer search (bounded).** Only four literal words in APP point into `0x40000BC0..0x40000BD0`
(`0x40000940`, `0x4000F000`, `0x4000F370`, `0x4000F580`); all four are used as **reads**
(`ldr r3,[r3]`, `+4`, `+8`, `+0xC`) — checks `B2`–`B7`. No `movw/movt` pair forms the table address
(`B3`), and no literal word addresses an individual slot (`B4`). UPD contains no reference at all
(`B12`). **The installer of the hook table is therefore not in the approved slices**; it is either
an earlier boot stage or a code path that computes the address indirectly (blind spots in §10).

Consequences, stated carefully:

* A **boot-time integrity mechanism exists structurally** (copy → per-piece hook → per-stage hook →
  final hook → halt/reboot on failure).
* Its **algorithm is not determined**: the naming is `chksum`, the failure strings are
  `"stg%d chksum err"` / `"final chksum err"`, and no key material or signature descriptor is
  referenced by any of the reader sites. Claiming "installed firmware is cryptographically
  authenticated at boot" is **unsupported**.
* `"sig*"` identifiers in this module (`sigSysIni`, `sigDmaRdy`, `sigDmaFree`, `sigMbootLoad`) are
  ThreadX-style **signal** objects (`thrMboot` is the matching thread), not signatures
  (check `B11.boot_strings`). Reading "sig" as "signature" would be a false positive.

### 7.1 Restart / control hand-off

| path | site | action |
|---|---|---|
| console `.brn` success | `0x104C..0x106C` | `"reboot"`, `0x400824A4(0xBB8)` (delay-shaped), `str 1,[0x1000003C]` |
| console `.brn` failure | `0x1070..0x10AC` | `"cardISP fail %x"`, `0x40075EA4`, `strb 0,[0x10005105]`, `str 8,[0x10000030]` |
| engine success + `+0x230 != 0` | `0x1A04C..0x1A074` | `"auto power off."`, `0x40087568(0)`, `0x40066418(0)`, halt |
| boot verifier failure | `0x4000F264..0x4000F290` | `"stg%d chksum err"`; sentinel → `"reboot"` + `0x1000003C=1`; else halt |

All four are MMIO/control actions with **UNKNOWN** register semantics. `0x1000003C=1` appears both
after a successful card update and in the boot verifier's reboot path; that co-occurrence is
consistent with a reboot/boot-select function but does not prove one, and nothing here shows which
image is executed after the restart.

---

## 8. Evidence matrix (claims → primary evidence)

| ID | Claim | Evidence (site / word / instruction) | Grade |
|---|---|---|---|
| T119-C1 | Slice + index identities match the assignment | recomputed size/SHA (§1), `I1`–`I3` | CONFIRMED |
| T119-C2 | Container is recognised by ASCII magic before anything else | `0x167C4/0x167CC/0x167D0/0x167D4`, HDR1/2/3 sites, `P1`–`P4` | CONFIRMED bytes; container role PROVISIONAL |
| T119-C3 | HDR2/3 record block is XOR-0x7A obfuscated and decoded in RAM | `0x1695C..0x1696C`, `P5` | CONFIRMED |
| T119-C4 | The engine's first action is an additive 32-bit word sum over container bytes `[0, word@0x10)` | `0x18330`, `0x1833C`, `0x6B150..0x6B158`, `E1/E2/E6` | CONFIRMED |
| T119-C5 | A nonzero sum returns code 9 with no medium/FS write | `0x18400/0x18404/0x18418/0x1841C`, call audit `E5` | CONFIRMED |
| T119-C6 | A storage-type string gate runs after the sum and before any firmware write | `0x18494` switch + table, `0x18660..0x1867C`, `0x1A180`, `E7`–`E9` | CONFIRMED bytes; strings/labels PROVISIONAL |
| T119-C7 | Stage order is backup → repair → prepare → FW1 → FW2 → res → disk → rawC → DRAM → reconcile → complete | guards table §5, `E10`–`E21`, `E31`, `E32` | CONFIRMED order |
| T119-C8 | Firmware1 is written before the Firmware2 guard is read | `0x18B10` < `0x18B40/0x18B44`, `E13/E14` | CONFIRMED |
| T119-C9 | Each firmware write is followed by an optional read-back compare | `0x179C4`/`0x179DC`/`0x179E4`, gate `0x17920/0x17928`, `E22`–`E24` | CONFIRMED; verify gating is new |
| T119-C10 | Read-back verification (FW, rawC, DRAM, res, backup) is gated by container field `+0x22C` | `0x18AE4/0x18AEC`, `0x17920`, `0x19900`, `0x19D14`, `0x19294`, `0x187C8` | CONFIRMED bytes; field meaning PROVISIONAL |
| T119-C11 | No per-firmware source validation beyond the container sum | worker has only op 4/2 queries, op 6 write, op 5 compare, op 3 store | CONFIRMED (absence in worker) |
| T119-C12 | rawC block is validated by `"RawCBoot"` + additive 0x1000 sum before/while being handled | `0x1C84C..0x1C878`, `E19` | CONFIRMED |
| T119-C13 | DRAM parameters are validated by `"DRAMPAR3"` then programmed with op 7, after the firmware writes | `0x19B8C..0x19C60`, `0x19CF0`, `E20/E21` | CONFIRMED order; persistence UNKNOWN |
| T119-C14 | The update retries the whole stage block up to 3 times | `0x18690/0x186B4`, `0x1A0CC/0x1A0D4`, `E28` | CONFIRMED |
| T119-C15 | No cryptographic authenticity is consumed on this path | no key/cert/descriptor at any traced site; T-118 §4 bounded negative | CONFIRMED (bounded) |
| T119-C16 | APP rejects a project-code mismatch before the update prompt | `0x5AE240..0x5AE24C`, `0x4048A44C`, `A1`–`A5` | CONFIRMED bytes; UI role PROVISIONAL |
| T119-C17 | UPD itself has no model/project check | `b"KC36D10"` absent from UPD, `A6` | CONFIRMED (bounded search) |
| T119-C18 | Boot-time verification hooks are runtime-installed; table zero; no writer in APP | `0x40000BC0` zero, four read-only literal sites, `B1`–`B7`, `B12` | CONFIRMED code/table; installer UNKNOWN |
| T119-C19 | Boot failure policy halts, or reboots via the `0x12345678` sentinel | `0x4000F264..0x4000F290`, `0x4000F334..0x4000F358`, `B8/B9` | CONFIRMED |
| T119-C20 | `"sig*"` names in the boot module are signals, not signatures | string/name context `B11` | CONFIRMED names; semantic inference PROVISIONAL |

---

## 9. Rejection versus partial modification; what can and cannot be guaranteed statically

**What is established.**

1. Container magic, container additive sum, storage-type mismatch and size-fit failures all occur
   **before** any write-shaped call. A rejection at those points leaves no demonstrated persistent
   change from this path.
2. The first write-shaped operation is the **backup-directory sequence** (`?:/IBACKUP`,
   `0x40018700..0x4001873C`), which precedes Firmware1. It is conditional on the container
   declaring backup records (`+0x264 != 0`, `+0x1C`-independent).
3. After that, writes are **sequential and non-transactional**: Firmware1 (op 6 chunks + op 3
   metadata), Firmware2, resource files, disk image, rawC, DRAM parameters. Any later failure
   returns an error code with earlier writes still in place; the three-attempt retry can rewrite
   a partially written image but cannot undo a completed one.
4. Read-back comparison is **optional per container** (`+0x22C`). A container that clears the field
   gets no read-back at all, so a "verified update" is not implied by successful completion.
5. On success the path either powers off (`+0x230 != 0`) or (console route) prints `"reboot"` and
   pokes `0x1000003C`; on engine failure it returns to the caller, and the console wrapper pokes two
   other MMIO registers. None of these is a demonstrated persistent firmware write.

**What cannot be guaranteed.**

* Which physical medium (NAND / eMMC / eSD / SPI) each write reaches: the method behind
  `[fd+0x60]` and `0x400433BC`'s internal method remain runtime targets (T-034/T-035 blockers,
  unchanged here). "Writes NAND" is **not** asserted.
* Whether a given container produces writes at all: the stage guards are container-controlled and
  the joint acceptance of a no-write container is unproven (T-035 A4 still applies).
* Whether the device *behaves* safely after a partial update: boot-time validation is a
  runtime-installed hook of unknown algorithm (§7). A partial image may be detected at the next
  boot (`"stg%d chksum err"` path exists) or may not — statically UNKNOWN.
* Whether an external stage authenticates the container before the updater runs. If it does, every
  statement above still holds *inside* the updater (it writes what it is given), but the overall
  device-level property would be stronger than "UPD has no authentication".
* Anything about keys. No key material was searched for, recovered or inferred. T-118's
  constant/symbol census stands as the bounded negative.

**Therefore:** do **not** summarise this as "the camera verifies the update before writing". The
correct summary is: *the updater checks magic, an additive sum, a storage-type string and sizes
before writing; it then writes stage by stage without rollback and with optional read-back; no
cryptographic authentication is present in the approved slices.*

---

## 10. Bounded negatives and blind spots

| Negative | Exact scope | Blind spots |
|---|---|---|
| No write-shaped call before the checksum guard | `[0x4001831C,0x40018408)` call/literal audit (`E5`) | indirect dispatch through a register set outside the window; callee-internal side effects of `0x4006B130`/`0x40017654` (both simple, read/add) |
| No write-shaped literal in the parser | parser literal-target set vs a fixed helper list (`P6`) | a helper reached through a pointer table, or a write performed by `0x40088324`/`0x400881B4` (strcmp/memcpy-shaped) |
| No project/model constant in UPD | byte search for `KC36D10` in the whole 666 KiB slice (`A6`) | a different constant, a hashed/encoded identifier, or a value compared outside the slice |
| No version-ordering comparison | inspected windows `[0x5AE02C,0x5AE30C)` and `[0x4048A3E0,0x4048A520)` | other menu/IPC code; a comparison in a task not covered here |
| Hook-table installer absent from APP | literal-pointer scan, `movw/movt` scan, per-slot literal scan (`B2`–`B4`, `B12`) | pointer arithmetic from a different base, DMA/relocation, a pre-APP stage, or a computed store; the 61.5 % of APP outside the function index is also not covered by call-graph reasoning |
| No cryptographic verifier | inherited T-118 §4 census (exact constants, symbols, mul-long bound, update binding) | runtime-installed hooks (`[fd+0x60]`, `0x40000BC*/slot +0xC`), the WiFi peer, boot ROM / pre-updater stage |
| Stage guards are container-controlled, not mandatory | local guards at `0x186F0`, `0x18AF4`, `0x18B44`, `0x1974C`, `0x19774`, `0x19B94` | whether some other call in the same path performs a write for a "no-write" container |
| No per-firmware source digest | worker body `[0x176CC,0x17B50)` instruction scan | a callee inside `[fd+0x60]` op 6 could verify; unknown |

Function boundaries: `0x4001831C` is a single entry with one epilogue at `0x4001A208`, but the
region `[0x19250,0x1A20C)` contains several branch-reached blocks (resource writer, rawC stage,
DRAM stage, reconciliation) whose independent entry points were **not** fixed. Ranges are given as
windows where the boundary is not proven, exactly as in T-035.

---

## 11. Single best next experiment

**Resolve the two runtime targets that decide whether any of these writes is a firmware-medium
write, and whether boot-time verification is a checksum or something stronger.**

Smallest bounded step (offline, read-only, no new extraction):

1. **Hook installer:** search the APP image, and (only if the lead extends read scope to them) the
   already-extracted `zimage_0x82C3D20-0x84C0D90.bin` / `squashfs_0x86C3D20-0x8FD2820.bin`, for
   stores into `0x40000BC0..0x40000BD0` using a data-flow tracker that follows pointer arithmetic
   (not just literal constants) — or, if that is not decisive, look for the pre-APP loader that
   relocates/initialises the `0x40000000` region. PASS: a writer is found and
   the stored pointer resolves to an in-image function whose body is a checksum (→ boot integrity is
   non-cryptographic across both paths, consistent with T-118's leaning) or a hash/signature routine
   (→ that function becomes the single artifact worth a full audit). FAIL/INCONCLUSIVE: no writer in
   the approved components → record "runtime-installed outside approved slices" and stop.
2. **Driver op 6 semantics:** from `0x4001A874(1)` → `[0x4009DE2C] + 0x64*index`, find the static
   initialiser of that object table and the `+0x60` entry selected for the detected storage type.
   PASS: op 6 resolves to a medium write and op 7 to a flash burn → the update path is confirmed
   persistent and the DRAM stage is confirmed persistent. FAIL: op 6/7 resolve to RAM or to a
   non-persistent channel → the update architecture is "staged in RAM, persistence elsewhere".

Either result changes a decision; both are static and bounded. Neither requires a device.

---

## 12. Claim ledger (task answers)

| ID | Question / claim | Verdict | Grade |
|---|---|---|---|
| T119-Q1 | Additive checksum is calculated and enforced (a guard controls progress) | **PASS** | CONFIRMED (UPD `[0x1831C,0x18420)`) |
| T119-Q2 | Cryptographic authenticity is verified by the update path | **FAIL (bounded)** | CONFIRMED absent in UPD/APP; universal absence INCONCLUSIVE |
| T119-Q3 | Cryptographic authenticity is **enforced on update** | **FAIL (bounded) / INCONCLUSIVE (external stage)** | scoped |
| T119-Q4 | Installed firmware is **authenticated at boot** | **INCONCLUSIVE** | verifier hooks runtime-installed; algorithm UNKNOWN |
| T119-Q5 | Rejection precedes persistent modification | **FAIL (general) / PASS (pre-write gate only)** | CONFIRMED structure; medium UNKNOWN |
| T119-Q6 | A bad additive sum prevents all subsequent writes in the engine | **PASS** | CONFIRMED |
| T119-Q7 | The first write-shaped stage precedes the Firmware1 write | **PASS** | CONFIRMED code path; FS direction PROVISIONAL |
| T119-Q8 | Post-write read-back is mandatory | **FAIL** | CONFIRMED gated by container `+0x22C` |
| T119-Q9 | Model/project compatibility is checked, and where | **PASS (APP UI) / FAIL (UPD)** | CONFIRMED bytes; enforcement boundary PROVISIONAL |
| T119-Q10 | A version downgrade is rejected | **INCONCLUSIVE** | no comparison found in the inspected windows |
| T119-Q11 | The boot hook table `0x40000BC0` is written by code in APP/UPD | **FAIL (bounded)** | CONFIRMED readers only; installer UNKNOWN |
| T119-Q12 | The boot verifier (`chksum`) is a placeholder rather than an implementation | **INCONCLUSIVE** | null slots are silently skipped / fail closed; no implementation in the image |

Proposed canonical-grade wording (for the lead; nothing promoted here):

> **Official update path (2.00 UPD):** container magic → XOR-0x7A record decode → additive 32-bit
> word sum over the declared content length (nonzero ⇒ return 9, no write) → storage-type string gate
> → backup-files → optional header-checksum repair → prepare op → Firmware1 → Firmware2 →
> resource files → disk image → rawC (magic + additive sum) → DRAM parameters (magic) → backup
> reconciliation → optional auto power-off. Writes are sequential without rollback; read-back
> comparison is gated by container field `+0x22C`; no cryptographic authentication is present.
> **APP:** a hardcoded project code (`KC36D10`) is compared before the update prompt; boot-time
> verification calls runtime-installed hooks through a zero table and its algorithm is unknown.

---

## 13. Handoff notes

**To T-122 (independent validation), the five checks that matter most:**

1. Recompute `0x18400/0x18404/0x1841C` and the call audit of `[0x1831C,0x18408)`; confirm that
   nothing write-shaped precedes the sum guard, and that `0x1A1AC` is a continuation (not a return).
2. Recompute the stage guards `0x186F0`, `0x18AF4`, `0x18B44`, `0x19774`, `0x19B94` and the
   Firmware1-before-Firmware2 ordering (`0x18B10` < `0x18B40`).
3. Recompute the read-back gate: `0x18AE4/0x18AEC` (`[parser+0x22C]` → `[sp+0x3C]`) and
   `0x17920/0x17928` (skip), plus the same field at `0x19900`, `0x19D14`, `0x19294`, `0x187C8`.
   This qualifies T-118 row 14 and must not be stated as "every chunk is verified".
4. Re-run the APP hook-table scan independently: four literal references, reads only, no
   `movw/movt`, no per-slot literal; and the null behaviour of slots `+0`, `+4`, `+8` (silent) versus
   `+0xC` (fail closed). State the blind spots before concluding "no installer".
5. Recompute the APP project comparison (`0x405AE240..0x405AE24C`, literal at `0x405AE34C`) and the
   UI status gate (`0x4048A44C`). Confirm `b"KC36D10"` is absent from UPD.

**Corrections to earlier reports that this task had to make (for the lead to propagate):**

* `0x4001C840` is an internal label of the rawC handler, not a function entry; the handler is
  obtained from `0x4001C708(index)`, and the engine uses index 1.
* `[CardUpdate]devId err` is an invalid **backup drive letter** (`'?'` = 0x3F), not a device/model id.
* The backup-file save is `0x40041974` (with `0x40041728` existence probe and `0x40041778` verify),
  not `0x40040798`; `0x40040798` is the filesystem write inside the resource-file write/read-back
  helper at `0x40019264`.
* T-118 row 14 "memcmp read-back of every chunk" is conditional on container `+0x22C`.

**Return summary:** strongest architecture evidence = the update-time chain and its guards (§3–§5),
all reproduced with two decoders; unresolved = the `[fd+0x60]`/`0x400433BC` driver targets, the
boot hook installer and the boot verifier algorithm; supported functions = the table in §5.1/§5.2
plus `0x4000EFE4`, `0x4000F064`, `0x405AE02C`; next smallest experiment = resolve the boot hook
installer and the driver op-6 target (§11).

---

## 14. Self-check before handoff

1. **Bytes/operands/ranges.** Every quoted word was read little-endian at an aligned VA and decoded
   twice (own field decoders + Capstone); `N4`/`N5` assert agreement on six decision-critical
   branches and one LDR. Branch targets are recomputed from the sign-extended `imm24`
   (`xhalf.branch_target` and the local decoder), and `N2` shows a shifted base changes the target.
   All ranges are end-exclusive; the engine's epilogue word is at `0x1A208` and the range ends at
   `0x1A20C`.
2. **Branch target / CFG.** Guards quoted in §5 are the actual branch instructions; the stage order
   was read from the CFG (`0x18AE0 → 0x18B38 → 0x18B84 → 0x18B90 → 0x1973C → 0x1976C → 0x19B8C →
   0x1A04C`), not from source-address order. Where a tail branch is taken
   (`0x1867C → 0x1A180 → 0x1A200`, `0x1A0D4 → 0x186C8`) the target was decoded, not assumed.
3. **Source → destination / length.** The checksum length is `[parser+0x10]`; the worker offset is
   `[parser+0x1C]`/`[parser+0x2C]`, length `[parser+0x244]`/`[parser+0x248]`; the DRAM block is
   `[parser+0x10] - [parser+0x28]`. Runtime gaps are named: `[fd+0x60]`, `0x400433BC`'s internal
   method, `[0x4009DE2C]` (base `0xFFFFFFFF` in the slice), `0x40000BC0` slots.
4. **Alternative interpretation.** Considered: (a) "the write strings are dead" — rejected, because
   the worker's op 6 call site is on the checksum-success path with the buffer as data; (b) "the
   backup stage is only a card-side copy and irrelevant" — it is still an owner-visible persistent
   modification that precedes firmware writes, so it matters for the ordering claim; (c) "the boot
   hooks are a signature system because of `sig*`" — rejected by the ThreadX signal context; (d)
   "read-back means the image was validated" — rejected: the compare is source↔read-back, gated,
   and says nothing about the source being authentic.
5. **Label fit.** PASS/FAIL/INCONCLUSIVE labels in §12 are scoped to the demonstrated ranges; no
   global absence is claimed where only a bounded search was performed (§10). Nothing here is a
   statement about physical safety, cold recovery, or the ability to flash anything.

---

## 15. Reproduction

```sh
shasum -a 256 firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin \
               firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
               research/tooling/firmware-2.00-app-index.json

python3 scripts/disassembly/t119_verify.py            # 66/66, exit 0

python3 scripts/disassembly/t119_flow.py stage-map
python3 scripts/disassembly/t119_flow.py boot-map
python3 scripts/disassembly/t119_flow.py eng 0x4001831c 0x40018560
python3 scripts/disassembly/t119_flow.py eng 0x400186e0 0x40018840
python3 scripts/disassembly/t119_flow.py eng 0x40018ae0 0x40018b90
python3 scripts/disassembly/t119_flow.py eng 0x400176cc 0x40017b50
python3 scripts/disassembly/t119_flow.py eng 0x4001976c 0x40019910
python3 scripts/disassembly/t119_flow.py eng 0x40019b8c 0x40019db4
python3 scripts/disassembly/t119_flow.py eng 0x4001c7a0 0x4001c8b0
python3 scripts/disassembly/t119_flow.py dis app 0x4000ef80 0x4000f380
python3 scripts/disassembly/t119_flow.py dis app 0x405ae02c 0x405ae310
python3 scripts/disassembly/t119_flow.py callers app 0x405ae02c
python3 scripts/disassembly/t119_flow.py callers upd 0x4001c840      # no direct caller (bounded)
```

Observed excerpt from `t119_verify.py`:

```
PASS E3.checksum_pass_guard          :: cmp r8,#0 / beq 0x4001A1AC (sum==0 continues)
PASS E5.no_write_before_checksum_guard :: calls in [0x1831C,0x18408): blx=['0x4006b130','0x4006b130'] bl=['0x40017654']
PASS E14.fw2_guard_after_fw1         :: FW2 guard (container+0x234 == 1) is evaluated only after the FW1 worker call
PASS E22.worker_verify_gate          :: 4th worker argument (container+0x22C) == 0 skips read-back entirely
PASS B7.slot0_trampoline             :: ldr [table] / cmp #0 / popeq (silent skip) / blx
66/66 checks passed; 0 failed
```

No Notion record, shared ledger, `research/task-board.md`, `findings/*.md`, `hardware/fcc-notes.md`
or other agent's report/script was created or modified. No firmware was extracted, executed or
written; the original and extracted files were opened read-only.
