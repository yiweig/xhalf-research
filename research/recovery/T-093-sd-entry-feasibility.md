# T-093 — Can the updater's `boot <file>` mechanism be reached without UART?

**Task:** T-093 (Investigator C, fresh; sibling T-092/USB not consulted).
**Date:** 2026-11-14. **Mode:** offline static only. No execution, no device I/O, no network,
no new extraction, no REA, no Ghidra. Python 3 + Capstone 5.0.7, read-only.
**Question:** can the validated UPD `boot <file>` mechanism be reached through an existing,
legitimate camera update or startup workflow **without physical UART access** and **without
persistent firmware replacement**?

All ranges are source-byte ranges `[start, end)`, end-exclusive.
`f` = slice-relative offset. `VA = 0x40000000 + f` (provisional link mapping, T-072).
`container = f + 0x200` (UPD slice begins at container offset `0x200`).

---

## 0. Provenance

| Slice | Path | Size | SHA-256 (re-verified on every script run) |
|---|---|---|---|
| UPD 2.00 | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 (`0xA2A00`) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| APP 2.00 | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |

Both hashes match the task's stated values and `findings/confirmed.md` items 12/16.

---

## 1. Classification (exactly one)

### **BLOCKED BY MISSING EARLIER-STAGE EVIDENCE**

The registered `boot` command is console-only (UART0). The *card-boot implementation behind
it* is, however, also called **automatically** from the updater's own reset-reachable startup
path — no console, no command input. That automatic path is real, instruction-level, and
console-free, but it has exactly two enablement inputs, both **earlier-stage**:

1. the updater must be the image executing at `0x40000000` (BootROM/first-stage selection —
   the standing C1 gap, not re-derived here), and
2. the MMIO word `0x10001300` must be non-zero; **no byte in either supplied image writes it**.

Its *default* strap configuration also selects the `.brn` → ISP-flash branch, i.e. a
persistent-write update, not execution. So no no-UART route to `boot`-style execution is
demonstrated, and the only missing links are earlier-stage ones.

Stated per the five required distinct claims:

| # | Claim | Verdict | Basis |
|---|---|---|---|
| 1 | **Normal SD update** (APP, `FPUPDATE.DAT`) reaches `boot <file>` | **NO** | APP has its own copies of the boot/ISP implementation and the `[CardUpdate]` engine; it never calls/loads UPD. §3/Q1 |
| 2 | **Automatic file execution** (a card file is executed with no input) | **CODE PATH EXISTS, UNPROVEN ENTRY** | `0x40001084 bl 0x4000F270` on the reset chain, gated only by `0x10001300` + straps. §2 |
| 3 | **UART monitor entry** (operator types `boot x`) | **UART-DEPENDENT** | Registration/transport established by T-072/T-088; unchanged here |
| 4 | **Internal boot command** (a fixed-filename caller of the *command handler*) | **NONE FOUND** | The handler `0x40009D84` is reached only from the dispatcher; the automatic caller targets the *implementation*, not the handler. §3/Q3 |
| 5 | **Broken-main recovery** (this mechanism restores a dead camera) | **NOT ESTABLISHED** | Requires the same earlier-stage selection; nothing here survives a corrupt main by itself |

---

## 2. The decisive fact: an automatic caller of the card-boot implementation

Finding #42's path starts at the `boot` command handler `0x40009D84`, which tail-calls
`0x4000F270` (`0x40009DDC`, word `0xEA001523`). A mask-based direct-branch census over the
whole UPD slice (`t093_xref.py`, every 4-byte-aligned word decoded as A32 B/BL/BLX, so it is
not confused by literal pools) finds **four** direct callers of `0x4000F270`:

| Site | Kind | Meaning |
|---|---|---|
| `0x40009DDC` | `b` | `boot` **command handler** → implementation (console path) |
| `0x40001084` | `bl` | **automatic** call from the boot decision (new) |
| `0x4000097C` | `bl` | loop over `:RAWCBOOT0..5` on six drives (new) |
| `0x400009A0` | `b` | tail call `0x4000F270(":DEF_FW2", 0x40000000)` (new) |

`0x4000FC70` (the ISP/`.brn` flash shim) likewise has two callers: the `isp` command handler
(`0x40009E64`) and the automatic `.brn` branch (`0x40001048`).

`0x4000F270` treats `r1 == 0` as "use the default entry", `0x40000000`
(`0x4000F274 cmp r1,#0`, `0x4000F278 moveq r1,#0x40000000`, words `0xE3510000` /
`0x03A01101`). The automatic call passes `r1 = 0`, so it boots at `0x40000000`.

### 2.1 Reset-reachable chain (all words verified; see `t093_tests.py`)

```
UPD reset vector 0x40000000 -> 0x40000340          (T-041 §4.1, not re-derived)
0x400003C0  MRC p15,0,r0,c0,c0,5   ; MPIDR
0x400003C4  tst r0,#3
0x400003C8  bne 0x400003D0         ; secondary core: mailbox 0x100002F0, bx target,
                                   ;   then publish 0x40000000 at 0x100002F4
0x400003CC  b   0x40000408         ; core 0 -> init
0x40000408  mcr p15,0,r0,c7,c5,0   ; I-cache invalidate
0x40000414  r0 = 0x10000000
0x40000420  strb #1,[r0,#0x3A0]
0x40000428  str  #-1,[r0,#0x60]
0x40000434  b    0x400013CC        ; <-- tail branch into the sysboot task creator
0x400013CC  push {r3,lr}
0x400013F0  r0 = 0x4000125C        ; task entry
0x400013F8  b    0x40082210        ; ThreadX task create
--- task entry 0x4000125C runs: ---
0x40001298  r3 = [0x10001300]      ; GATE  (literal 0x10001000 at 0x400013AC, +0x300)
0x400012A4  bne 0x40001388         ; gate != 0 -> skip DRAM-param restore
0x400012A8..0x4000137C             ; gate == 0: "DRAMPAR3" check at 0x3F000200 +
                                   ;   restore/copy, then fall through to 0x40001388
0x40001388  bl 0x40068D7C          ; DMA semaphores ("sigDmaRdy"/"sigDmaFree")
0x4000138C  bl 0x400401A4          ; VFS init ("VFS_LOCK")
0x40001390  bl 0x400009C4          ; BOOT DECISION
0x40001394  pop {r4,r5,r6,lr}
0x40001398  b  0x400007F4          ; create monitor, then peripheral bring-up
0x400007F4  ...
0x40000814  bl 0x40009CA0          ; monitor task create (unconditional here)
```

`0x400009C4` is entered through `0x40001390` only (single direct caller).

### 2.2 Inside `0x400009C4` — the automatic card-file attempt

```
0x400009C8  r3 = 0x10001000
0x400009D0  r3 = [r3,#0x300]       ; = [0x10001300]   word 0xE5933300
0x400009D8  beq 0x400010C0         ; gate == 0 -> skip everything, return
... strap/button menu + media selection (0x100040B4..B7, 0x10000058[7:5]) ...
0x40000C68  r0 = 0x40000888 ; bl 0x4000E558   ; register a boot-record callback
                                              ;   (slot [0x400A3A6C+0xC]; invoker UNKNOWN)
0x40000D0C  memcpy(sp+0x18, "D:\firmware.brn", 0x10)   ; template, 0x400881B4
0x40000F0C  copy 8 bytes [0x100040B9,0x100040C1) -> sp+0x1B   ; strap base name
0x40000F60  '.' at sp+0x23
0x40000F68  copy 3 bytes [0x100040C1,0x100040C4) -> sp+0x24   ; strap extension
0x40000F8C  if byte[0x100040C1] == 0: write 'b','r','n' at sp+0x24..0x26
0x40000FD8  NUL at sp+0x27
0x40000FE0  printf("card file %s")
0x40000FEC  bl 0x40041728          ; "does it exist?"
0x40001004  compare sp+0x23..0x26 with '.','b','r','n'
0x40001014/1020/102C/1038  bne 0x4000107C   ; not ".brn" -> boot branch
--- ".brn" branch (fall-through) ---
0x4000103C  bl 0x40009CA0          ; create monitor first
0x40001048  bl 0x4000FC70          ; ISP FLASH the file  (persistent write)
0x40001054  print "reboot"; delay 0xBB8 ms
0x40001068  r3 = 0x10000000 ; str #1,[r3,#0x3C]   ; MMIO 0x1000003C = 1
0x40001094  ... log "$unp_0.7.14_sysboot" ...
--- non-".brn" branch ---
0x4000107C  mov r1,#0
0x40001080  add r0,sp,#0x18
0x40001084  bl 0x4000F270          ; BOOT THE CARD FILE  (same impl as `boot`)
0x40001088  ... printf result, then 0x40001094
```

The filename is therefore `"D:\"` + 8 strap bytes + `"."` + 3 strap bytes, defaulting the
extension to `brn`. The literal `D:\firmware.brn` at `0x4008F105` (pool `0x4000110C`) is the
same 8+3 shape, i.e. the template encodes the intended strap values; the **actual** strap
bytes are read-only in both images and their board values are UNKNOWN.

Two consequences:

* **Without UART**, a matching card file is reached by `0x4000F270` on every updater boot in
  which `[0x10001300] != 0`.
* **By default** (extension byte `0x100040C1 == 0` → `"brn"`) that same automatic workflow
  takes the **ISP-flash** branch — persistent firmware replacement — not the boot branch.
  The boot branch needs a non-`brn` strap extension.

Implemented ranges: template copy `[0x40000D0C,0x40000D1C)`; name/extension build
`[0x40000F0C,0x40000FD8)`; existence test `[0x40000FDC,0x40000FF4)`; extension comparison
`[0x40001004,0x4000103C)`; `.brn` branch `[0x4000103C,0x40001070)`; boot call
`[0x4000107C,0x40001088)`; whole automatic fork `[0x40000D0C,0x40001090)`.

---

## 3. Answers per sub-question

### Q1. Does APP contain a statically evidenced path that invokes / loads / restarts into UPD?

**No, within the stated scope.**

| Test | Result |
|---|---|
| Reference to UPD's reset VA / entry `0x40000200` | APP's only 4-byte-aligned literal `0x40000200` is `f=0x1ED170`, inside APP's **own** copy of the shared loader stub (`0x401ED070`, item 33); the `ldr` that reaches it is at `0x401ED14C`. Not an APP→UPD edge. The other six occurrences are unaligned data. |
| Write to UPD's gate word `0x10001300` | **None.** Seven words in APP equal `0x10001300`, all at unaligned offsets in data regions (`0x4D294A`, `0x67F4E2`, `0xAB286B`, `0xAB6CEB`, `0xACF403`, `0xD713F9`, `0xDFC859`); no `ldr rX,[pc,#imm]` resolves to any of them. This reproduces item 31's "zero reads in APP" by an independent method. |
| UPD's strap-derived filename builder (`0x100040B9` / `0x100040C4`) | **Absent** from APP (no literal, and no `"D:\firmware.brn"` string). |
| Functional need to hand off to UPD | **None identified.** APP carries its own command monitor strings (`available sub command(s):` `0x40B18965`, `command >%.10s< not found` `0x40B1894A`, `boot Addr = %x` `0x40B176AD`, `iCatch sd loader II` `0x40B5163C`) and its own full `[CardUpdate]` engine string set plus `BRNpath:%s`. Updates can therefore run in whichever image is executing. |

APP's monitor strings are referenced from `0x401EFABC/0x401EFAC0` and `0x401E20C0` — inside
APP's **USB** vendor/PTP region. That is the sibling T-092 mechanism, deliberately not followed
here. It is *not* the UPD `boot` command and must not be cited as one.

### Q2. Does a firmware-update request cause a restart into UPD?

**Not demonstrated; it depends on the absent predecessor.** The APP update UI
(`0x4048A360`–`0x4048A690`) checks `H:\FW_TEMP.DAT` (`0x405AEDAC`), prints
`Update to FW Ver.%x.%02x%02x`, and on failure says `*** FAIL, turn OFF camera ***`. Nothing in
the traced flow transfers control to `0x40000000` with a *replacement* image, and APP has no
writer of the updater's gate word. Whatever restart occurs re-enters the boot chain, and which
peer image that chain selects is C1 — absent from the package.

### Q3. Is `boot` ever invoked automatically?

Split the two things that share a name:

* **The registered command handler `0x40009D84`: no.** Its only inbound edge is the dispatcher
  (`[node+4]` indirect call, T-072 §2.3). No fixed-filename caller exists.
* **The implementation `0x4000F270`: yes.** Four direct callers (§2), two of them automatic and
  on the reset chain.

*Boot-script / autoexec:* **none.** The command loop `0x40009B0C` → line reader `0x40009944`
→ getc `0x4007AAB0` → `"Uart0Rx"` queue (T-088) has no file-backed variant, and the slice
contains no `autoexec`/`script`/`ini`/`autorun`/`startup`-style mechanism (string sweep).

### Q4. Could an ordinary removable file reach the mechanism?

**Structurally yes, practically unproven.** The automatic path (§2.2) opens exactly one
path — `D:\<8 strap chars>.<3-byte strap extension>` — and, if the extension is not `brn`,
boots it. So an ordinary file whose name matches the read-only strap is a candidate. But:
the strap values are UNKNOWN, the default extension is `brn` (⇒ flash), and the whole path is
gated by `[0x10001300] != 0` plus the updater's presence. No documented user workflow
("menu → update", power-on-with-button, etc.) was found that reaches the *boot* branch.

### Q5. Which transitions on candidate entry paths modify flash / NAND / config / calibration?

| Path | Persistent effect | Grade |
|---|---|---|
| Console `boot <file>` (Finding #42) | none required; op `0xA` is a media read | **CONFIRMED scoped** (T-079/T-080; 4 limitations stand) |
| Console `isp <file.brn>` (`0x40009E64`) | flash write attempt via `0x4000FC70` | **PROVISIONAL** (write-engine path; persistence unresolved, item 28) |
| Auto card path, extension ≠ `brn` (`0x40001084`) | same as console `boot`; **plus** media/registry init `0x4001AAAC`, `0x4001B4E4`, `0x4001B744` executed first (`0x40000C70..0x40000C7C`), whose write semantics were **not audited here** | **UNKNOWN** for the init block; **CONFIRMED scoped** for the boot path itself |
| Auto card path, extension = `brn` (`0x40001048`) | **persistent-write attempt**: ISP → `0x400172AC` → `0x40016758` update engine → device method op 6 / `0x400433BC` (item 28) | **PROVISIONAL** (attempt certain, persistence unresolved) |
| After a successful ISP | `str #1,[0x1000003C]` (`0x4000106C`), `strb #0,[0x10005105]`, `str #8,[0x10000030/34]`, `strb #2,[0x10005100]`, log `"reboot"` | **DETECTED** (MMIO writes; reset/boot-select role UNKNOWN) |
| Boot into a loaded image | `strb #1,[0x10003000]` before the branch (`0x40012490`) and low-memory `blx 0xB34` (`0x400124A0`) | **DETECTED** (MMIO / outside-image service; not persistent storage) |
| Calibration entry (Finding #39) | unconditional `A:\RO_RES\COLDDATA.BIN` write attempt | **CONFIRMED as attempt** (T-062); not on any `boot` path |

### Q6. Does any viable route avoid physical UART entirely?

**Statically yes, but not proven viable.** The automatic caller at `0x40001084` needs no
console at all. Its enablement is entirely earlier-stage: updater selection + `0x10001300`
value + strap bytes. Its default configuration is the persistent `.brn` flash branch. No
in-package code decides any of those three.

---

## 4. Supporting negatives and scope

### 4.1 APP negative (bounded, reproducible)

* No 4-byte-aligned literal `0x10001300`; the seven occurrences are unaligned data.
* No `0x100040B9` / `0x100040C4` literal, no `"D:\firmware.brn"` string.
* APP's copies of the boot and ISP routines are *separate* code at APP-local addresses; the
  mask census finds no branch from APP into anything that could be UPD (the two images share
  a link base, so "reference to 0x40000000" is inherently ambiguous — the only aligned APP
  occurrence is its own stub).

**Blind spots (do not read these negatives as universal):** computed/indirect call targets,
`MOVW/MOVT` synthesis, MMIO writes via a parameter-passed base, DMA-driven writes, the Linux
core, and any artifact outside the two slices.

### 4.2 The gate word

`0x10001300` is read exactly twice (UPD `0x400009D0`, `0x4000129C`; words `0xE5933300`), with
opposite polarity, and written by neither image. Independent checks this task adds:

* It is not inside any block the updater clears: the region initialiser at `0x40001D04..0x40001D90`
  clears `0x10010000`, `0x10012000`, **`0x10013000`**, `0x10014000`, `0x10015000`, `0x10016000`.
  `0x10013000 != 0x10001300` — the similar-looking constant is a different region.
* No `str` reaches `0x10001300` via the `0x10001000` base: the only in-image `0x10001000`
  literals are the two gate reads (`0x400010EC`, `0x400013AC`), an MMIO **table** at
  `0x40001D94`, and data words at `0x40066C80` / `0x4007EF58`.

So the gate's value at UPD entry is set by hardware reset or a predecessor — not by either
supplied image. **Its polarity semantics are UNKNOWN**; both branches are internally coherent
(`!= 0` skips the `DRAMPAR3` restore and attempts the card path; `== 0` attempts the restore
and returns to the monitor).

---

## 5. Alternative interpretations (self-check item 4)

1. **The auto path is a factory/service-only path.** Consistent with everything seen (strap
   naming, button-timing menu, `"Button pressed"` strings). If retail straps hold `firmware` +
   `brn`, the automatic behaviour on a retail boot is *flash `D:\firmware.brn`*, which is an
   update workflow, not an execution workflow. This interpretation does **not** change the
   classification; it strengthens the "default = persistent write" caveat.
2. **The auto path is dead because the strap bytes are zero.** If `0x100040B9..C0` are zero the
   constructed name is `"D:\"` and the existence test fails → return to the monitor. Then only
   the console path remains, i.e. UART-dependent. Also does not change the classification.
3. **`0x10001300` has a hardware reset value of zero** (so the auto path never runs on a cold
   boot). Indistinguishable offline from interpretation 2. This is the single most valuable
   unknown to remove.
4. **The `0x40000888` boot-record callback** (`0x40000C68` → `[0x400A3A6C+0xC]`) is a third,
   independent automatic route into `0x4000F270` (`:RAWCBOOT0..5`, then `:DEF_FW2`). Its
   invoker was not resolved; graded **PROVISIONAL / UNKNOWN**, not used for any verdict.

---

## 6. What remains unresolved (exact missing evidence)

1. **Earlier-stage selection** (unchanged C1): which image the BootROM/first stage loads at
   `0x40000000`, and under what condition it chooses the updater (`container [0x200,0xA2C00)`).
   Not in `FPUPDATE.DAT`; awaits mtd0–mtd3 contents or a grounded boot observation.
2. **The value and polarity of `0x10001300`** at updater entry. A single runtime read of that
   word (or the earlier-stage writer) settles whether the automatic path executes at all.
3. **The board strap bytes** `0x100040B9..C3`. They fix the automatic filename and hence
   whether the default branch is flash or boot.
4. **Invoker of the `[0x400A3A6C+0xC]` callback** (`0x40000888`), the second automatic route.
5. **Persistence** of the ISP write (item 28 layer) — unchanged, and irrelevant to a no-write
   requirement because the default path must be assumed to write.

---

## 7. Single best next experiment

**Read `0x10001300` and the eight strap bytes `0x100040B9..C0` (plus `0x100040C1..C3`) once, at
updater entry, by any already-permitted read-only observation** — e.g. from an existing
boot-log/console capture or an earlier-stage artifact — **not** by a new hardware procedure.
That single observation decides between "automatic card execution is live on this board"
and "only the UART console path exists", and it costs no persistent write.

If no such observation is permitted, the next-best offline step is to resolve the invoker of
the `0x400008A8`–`0x4000088C` boot-record callback (3 functions), which is the only remaining
console-free ingress that does not depend on `0x10001300`.

---

## 8. Function index (this task)

| VA | Tentative role | Evidence | Confidence | Xrefs (direct) |
|---|---|---|---|---|
| `0x400009C4` | Boot decision / auto card-file attempt | §2.2; gate read + `.brn` fork | High (structure) | 1 in (`0x40001390`) |
| `0x4000125C` | sysboot task entry (gate → DRAM restore → selector → monitor) | §2.1 | High | created at `0x400013F0` |
| `0x400013CC` | sysboot task creator | `0x400013F0`–`0x400013F8` | High | 1 in (`0x40000434`) |
| `0x40001388` | startup selector (DMA init, VFS init, boot attempt) | §2.1 | High | 2 in |
| `0x4000F270` | card-boot implementation (`sp5k_boot_api.c`) | T-072 §3; callers §2 | High | 4 in |
| `0x4000FC70` | ISP/`.brn` flash shim | `0x4000FC70`→`0x400172AC` | Medium-high | 2 in |
| `0x40000888` | boot-record reader (`:RAWCBOOTn` / `:DEF_FW2`) | `0x400008AC`–`0x400009A0`; `rawC ready`, `:NO_BOOT` | Medium (reachability UNKNOWN) | 0 direct; registered at `0x40000C68` |
| `0x4001C76C` | callback-slot setter (`[0x400A3A6C+0xC]`) | 3 instructions | High | via `0x4000E558` |
| `0x4048A360`… (APP) | update UI (`H:\FW_TEMP.DAT`) | strings/flow | Medium | — (adjacent, not UPD) |

---

## 9. Artifacts

| File | Purpose |
|---|---|
| `scripts/disassembly/t093_tests.py` | 33 byte-exact assertions, exit 0 (`ALL PASS`) |
| `scripts/disassembly/t093_xref.py` | mask-based B/BL/BLX caller census (desync-proof) |
| `scripts/disassembly/t093_udis.py` | annotated A32 disassembly with literal/string resolution |
| `scripts/disassembly/t093_const.py` | constant-occurrence classifier (alignment + reaching `ldr`) |

Reproduce: `python3 scripts/disassembly/t093_tests.py`.

**No canonical claim is promoted here.** Proposed deltas for the lead (not applied):
Finding #42/T-072 §8 should gain the automatic caller at `0x40001084` and the `.brn` fork at
`0x4000103C`; the "console required" precondition in T-072 §7 should be narrowed to
"console required for the *typed* path only".
