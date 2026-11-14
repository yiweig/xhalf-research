# T-074 — Reproduction + independent trace of the dual-OS IPC claims (C1–C5)

**Task:** T-074 (fresh investigator). Reproduce the provenance of the two Linux IPC
binaries, then **re-derive** the C1–C5 claims from the ELF instruction words and the
ThreadX APP slice. The PR reports (`research/disassembly/linux-ipc-bridge.md`,
`research/firmware-format/linux-rootfs.md` §6) are treated as **claims only**.

**Status:** investigative; **pending independent validation (T-075)**. Nothing here is
promoted to a canonical finding. No device, USB, network, emulation or execution.

**Result in one paragraph.** Provenance reproduces exactly (container hash, both slice
hashes, byte-equality, both target hashes). C1 (6-word framing) **PASS**, with the
descriptor *sources* pinned and one refinement: `word[3]` is a physical/bus address of
the payload buffer, not an opaque tag. C2 (command path) **PASS** on direction and
end-to-end message layout, but the PR's function attribution is **wrong**: the function
that names itself `HceWiFi_LinuxCommand` is **`0x405E5EAC`**, not `0x405E6304` (that one
names itself `HceWiFi_LinuxBoot`), and it has **one** direct caller, not five. C3
(`popen` with a payload-derived string) **PASS**, with the exact call site and a
no-check length subtraction that can wrap. C4 (receive/dispatch) **PASS** for the
mechanism — the two fixed handlers, the id≤7 registration bound and the per-channel
5-argument callback are all resolved; the per-channel *command set* remains **UNKNOWN**.
C5 (unchecked channel index) **PASS as a mechanism**; the consequence is **stronger than
the PR's**: the peer-chosen index yields a value `V` that the data handler dereferences
and **writes three peer-controlled words into** (`V+0x64/0x68/0x6C`) before posting a
handle read from `V+0x70` — a constrained write primitive *conditional on controlling
`V`*, still **not** a demonstrated control-flow hijack. None of the four non-implications
(external shell reachability, arbitrary host→ThreadX execution, OOB→hijack, pre-main
recovery) is established; each missing link is named below.

---

## 0. Provenance, tools, inputs

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B (`0x9E1D66A`) |
| Container SHA-256 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (recomputed) |
| SquashFS slice | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin`, `[0x86C3D20,0x8FD2820)`, 9,497,344 B, SHA-256 `8c8602a0…b113` |
| zImage slice | `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin`, `[0x82C3D20,0x84C0D90)`, 2,084,976 B, SHA-256 `877dc1b0…5118` |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, `[0x8FE3D20,0x9E1C120)`, 14,910,464 B, SHA-256 `80350bd2…d923` |
| Tools | Python 3.14.6; Capstone 5.0.7 (`CS_ARCH_ARM`, `CS_MODE_ARM`, LE); `unsquashfs` 4.7.5 (Homebrew squashfs); Apple `objdump` (LLVM 21.0.0) used for spot checks only |
| Extraction | `unsquashfs -d <temp>/rootfs` **outside the repository** (`…/T/opencode/ipc-t074/rootfs`); no file from it was executed or committed |

Both extracted slices were re-hashed **and** compared byte-for-byte against
`FPUPDATE.DAT[a:b]` in place — they are exact copies of those ranges. REA was not used:
the inputs are ordinary ELF/ARM images and direct instruction decoding is stronger
evidence than a decompiler transcript here (no REA target was opened, so none needs
closing).

### 0.1 The two binaries (inside the temp rootfs)

| Field | `libdualosipc.so.1.0.0` | `systemipcd` |
|---|---|---|
| rootfs path | `/usr/lib/` (`libdualosipc.so`, `.so.1` → this file) | `/usr/bin/` |
| size | 34,620 B (`0x873C`) | 8,220 B (`0x201C`) |
| SHA-256 | `27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa` | `87881f377a349c0a7b2ab41b3566b0dc052d7ffdb067d1ad02c66f7a1d728a82` |
| `file` | ELF 32-bit LSB **shared object**, ARM, EABI5, stripped | ELF 32-bit LSB **executable**, ARM, EABI5, stripped |
| ELF header | `e_type=ET_DYN(3)`, `e_machine=40`, `e_flags=0x05000402`, 54 PLT imports | `e_type=ET_EXEC(2)`, `e_machine=40`, `e_flags=0x05000402`, 26 PLT imports, `PT_INTERP=/lib/ld-uClibc.so.0` |
| opkg metadata | — | `Version: 0.1.0-1`, `Architecture: spca6500`, `Source: package/customization/libabdualosipc`, "This is for iCatchTek V57 bsp4" |

**Both hashes match the PR exactly**, so the downstream claims are about the same bytes
the PR saw. `ERROR: readelf not found` on this host; ELF headers/sections/dynsym/relocs
are parsed in-script (`t074_common.py`), which is also what the assertions use.

**Address model.** Addresses are the ELF link-time virtual addresses (`sh_addr`). For
`systemipcd` (ET_EXEC) those are the addresses used at run time. For the `.so` they are
image-local and the loader-chosen base is **not claimed**. In `systemipcd`, `.text`
`sh_addr=0x108FC` / file offset `0x8FC`, i.e. the image is linked `+0x10000` from its
file offset — that is why Ghidra-style “base 0x10000” addresses appear in the PR. For
the APP slice, `VA = 0x40000000 + slice_offset` is the repository's **PROVISIONAL**
mapping; every offset below is exact relative to slice start regardless.

---

## 1. Method and how to read the verdicts

* Every claim was re-derived from **raw 32-bit little-endian words** at the stated
  address; Capstone is used to *render* the same word for the reader, and the scripts
  assert word values (e.g. `0xE30E3F11` = `movw r3,#0xEF11`) plus register/offset
  fields, not disassembler text.
* Branch targets are recomputed as `pc+8+sext(imm24<<2)`; PC-relative literal loads as
  `((pc+8)&~3)±imm12` and checked against the pool contents.
* End-exclusive ranges are used throughout: `[0x86C3D20,0x8FD2820)`, `[0x8FE3D20,0x9E1C120)`.
* Negative controls exist where the claim is consequential: the framing test
  (`t074_framing_test.py`) requires six mutants to be **rejected**; the “no bound check”
  claim is tested by scanning every `cmp` on the data path and printing them.
* Verdicts are `PASS` (claim supported as stated, with any refinement noted),
  `FAIL` (contradicted), `INCONCLUSIVE` (not decidable from these bytes).

Scripts (all deterministic, read-only w.r.t. the repository, exit non-zero on any FAIL):

| Script | Checks | Exit |
|---|---|---|
| `scripts/disassembly/t074_common.py` | ELF/dynsym/reloc/PLT infrastructure | import |
| `scripts/disassembly/t074_repro.py` | 23 PASS | 0 |
| `scripts/disassembly/t074_lib.py` | 55 PASS | 0 |
| `scripts/disassembly/t074_app.py` | 70 PASS | 0 |
| `scripts/disassembly/t074_framing_test.py` | 13 PASS (incl. 6 rejected mutants) | 0 |

---

## 2. C1 — Shared-memory framing — **PASS** (with one refinement)

Claim: `DualosIpc_ChannelSend` builds a 6-word descriptor
`{0xABCDEF11, channel_id, len, tag, 0, seq}`, memcpys the payload to `chan+0x58`, rings a
doorbell and waits on a semaphore.

Verified in `libdualosipc`, `DualosIpc_ChannelSend` = `[0x5510, 0x5BF0)` (exported
symbol, size 1760):

| Step | Address | Word | Decode |
|---|---|---|---|
| magic low | `0x5740` | `E30E3F11` | `movw r3,#0xEF11` |
| magic high | `0x5744` | `E34A3BCD` | `movt r3,#0xABCD` |
| store word0 | `0x5748` | `E50B303C` | `str r3,[fp,#-0x3C]` |
| zero init | `0x56F4..0x573C` | — | `sub r3,fp,#0x3C` then 6×`{mov r2,#0; str r2,[r3]; add r3,r3,#4}` (words 0–5) |
| word1 ← id | `0x5750/0x5754` | `E5D33024` / `E50B3038` | `ldrb r3,[r3,#0x24]` → `str [fp,#-0x38]` |
| word2 ← len | `0x5764/0x5768` | `E51B3048` / `E50B3034` | arg2 saved at `fp-0x48` (`0x5524`) → `str [fp,#-0x34]` |
| word3 ← tag | `0x5770/0x5774` | `E5933050` / `E50B3030` | `ldr r3,[r3,#0x50]` → `str [fp,#-0x30]` |
| word4 | — | — | no store; remains 0 |
| word5 ← seq | `0x575C/0x5760` | `E5933060` / `E50B3028` | `++chan[0x60]` (`0x56E4..0x56F0`) → `str [fp,#-0x28]` |
| payload copy | `0x56B8/0x56C0..0x56CC` | `E5933058` … | `memcpy(*(chan+0x58), buf, len)`, skipped iff `*(chan+0x58)==buf` |
| doorbell | `0x57EC..0x57F8` | `E24B303C`/`E51B0020`/`E1A01003` | `DualOsTunnelClient_Send(chan[0x20], &word0)` |
| reply wait | `0x5998..0x59B4` | `E5933074`/`movw r1,#0x9C40` | `iAMW_Os_Semaphore2GetEx(chan[0x74], 40000, …)` |
| reply words | `0x59DC`,`0x59EC`,`0x5A00`,`0x5A1C` | `E5D33027`,`E5932028`,`E593202C`,`E5932030` | flag `chan[0x27]` selects `[0x28]`/`[0x2C]` for arg4; `[0x30]` → arg5 |

Corroboration that the wire unit really is 24 bytes: the immediate callee
`DualOsTunnelClient_Send` (`0x2F8C`) does `memcpy(obj+0xB0, desc, 0x18)` at
`0x309C..0x30A4` — exactly six words.

**Same frame on the ThreadX side.** `FUN_4061A064` (the ThreadX analogue, reached from
`FUN_40617BB8`) builds the identical descriptor on its stack:

| Word | Address | Word value | Source |
|---|---|---|---|
| 0 | `0x4061A0F0` | `E58D2008` | `r2` = `0xABCDEF11` (`movw 0xE30E2F11` @`0x4061A0C4`, `movt 0xE34A2BCD` @`0x4061A0DC`) |
| 1 | `0x4061A0F4` | `E58D000C` | `r0` ← `ldrb [r5,#0x24]` (channel id) |
| 2 | `0x4061A0FC` | `E58D8010` | `r8` = third argument (length) |
| 3 | `0x4061A100` | `E58D1014` | `r1` ← `ldr [r5,#0x50]` |
| 4 | `0x4061A0EC` | `E58DC018` | `ip` = literal 0 (`mov ip,#0` @`0x4061A0E4`) |
| 5 | `0x4061A0F8` | `E58D301C` | `r3` = `++[r5,#0x60]` |

and sends it to `0x406441E4`, which likewise copies `0x18` bytes into `tunnel+0xB0`
(`0x40644258..0x40644268`). So the request framing is **identical in both binaries by
construction** — this part of C1 is symmetric, not one-sided.

**Refinements (not contradictions).**

1. `chan+0x58` is a **pointer** to the request buffer, not an inline array; `memcpy`'s
   destination is `*(chan+0x58)`. The PR's phrasing “payload memcpy destination” is
   correct but easy to misread.
2. `word[3]` is not an opaque “tag”: the receiver takes it as an address.
   `DualosIpc_ProcessBlockModeMsg`/the dispatch block calls
   `DualosTunnel_Phy2VirtMmap(*(msg+0xC))` and passes the result as the payload pointer
   (`0x202C..0x2088`), and the server-thread reply descriptor puts `chan[0x40]` in the
   same slot (`0x4148..0x4160`). That makes `chan+0x50` the **bus/physical address** of
   the shared buffer, paired with the virtual mapping at `chan+0x58`. *PROVISIONAL*: the
   exact phys/virt layout written by the imported `ipcAlloc(&chan+0x50, size)` is not
   resolvable from this slice alone (see §9).
3. The 40000 in `iAMW_Os_Semaphore2GetEx` is the literal timeout value; its unit
   (ticks vs ms) is **not** established here. The PR's “40 s” is an interpretation.
4. The send is attempted once and retried only on status 3 (`0x57EC..0x58D0`), not a
   general retry loop.

Verdict: **PASS** — magic, word order, buffer flow, doorbell and reply mechanism all
present as claimed; `word[3]` semantics sharpened.

---

## 3. C2 — Command path ThreadX → Linux — **PASS** (direction + message layout), **PR
address attribution FAIL**

### 3.1 Correction: which function is `HceWiFi_LinuxCommand`

The string `HceWiFi_LinuxCommand` is at `0x40C05217`. The only literal word holding it is
at `0x405E5EF0`, loaded by `0x405E5EC0` — i.e. inside the function that starts at
**`0x405E5EAC`** (`push {r0,r1,r4,lr}` = `E92D4013`). That function:

```
405E5EAC  push {r0,r1,r4,lr}
405E5EB0  subs r4,r0,#0
405E5EB4  beq  <return>                     ; null command -> nothing
405E5EC0  ldr  r1,=0x40C05217               ; __func__ = "HceWiFi_LinuxCommand"
405E5EC8  ldr  r3,=0x40C05274               ; "[Linux command:%s]\n"
405E5ECC  bl   0x405F1BF4                   ; log macro
405E5ED0  ldr  r1,=0x22220002               ; msgId
405E5ED4  mov  r0,r4                        ; command string
405E5ED8  mov  r2,#0
405E5EE4  b    0x40617BB8                   ; tail call: Cmd-channel send
```

The PR's `FUN_405E6304` is a **different** function: at `0x405E631C` it loads
`0x40C05262` = `"HceWiFi_LinuxBoot"` (its own `__func__`), logs
`"=====WiFi_LinuxIPC_Connected is falsed======"` and tail-calls `0x405E613C`
(`WiFiMain_WiFiSysEnablePreWork`). The PR's “non-contiguous body
`0x405e613c–0x405e62bb` + `0x405e6304–0x405e633b`” is exactly the **union of two
separate functions** (`WiFiMain_WiFiSysEnablePreWork` + `HceWiFi_LinuxBoot`), which is
how the mis-attribution most likely happened. The real `HceWiFi_LinuxCommand`
(`0x405E5EAC…0x405E5EE4` + pool at `0x405E5EF0`) is contiguous. Every downstream
statement about “5 callers of HceWiFi_LinuxCommand” actually describes `0x405E6304`.

Direct-caller scan (all `B`/`BL` words in the slice, target recomputed):

| Target | Direct callers |
|---|---|
| `0x405E5EAC` (HceWiFi_LinuxCommand) | **1**: `0x406181C4` |
| `0x405E6304` (HceWiFi_LinuxBoot) | 7: `0x404D500C`, `0x40522664`, `0x40582DA8`, `0x405FA7F0`, `0x40615BE8`, `0x406180F4`, `0x40618354` |

The PR's five addresses (`0x4052241C`, `0x40582D68`, `0x405FA7C0`, `0x40615B9C`,
`0x4061802C`) match **neither** list. I cannot reproduce that caller set with a direct
branch scan; it may come from a different Ghidra notion of “caller” or from an earlier
build. Treat it as unreproduced.

### 3.2 The sender primitive and its message

`FUN_40617BB8` (self-named `LinuxSystemipcd_LinuxCmdExec`, literal `0x40C0DBD8` loaded
at `0x40617CD0`):

```
40617C10  str r8,[r7]            ; word0 = msgId
40617C14  bl  0x40008CAC         ; strlen(cmd)
40617C1C  add r8,r0,#5           ; total = 4 + strlen + 1
40617C20  cmp r8,#0x200          ; total must be <= 0x200
40617C24  bhi <error path>
40617C38  add r0,r7,#4           ; dst = msg+4
40617C3C  bl  0x40008B8C         ; memcpy(msg+4, cmd, strlen+1)
40617C58  bl  0x4061A064         ; tunnel send (stamps 0xABCDEF11)
```

So a Cmd-channel message is **`{u32 msgId, char cmd[] NUL-terminated}`** with
`strlen(cmd) ≤ 0x1FB`. There is **no explicit length word** in the payload — the length
travels in the tunnel descriptor. (This differs from the control-channel sender
`FUN_40643998`, which the PR described with an 8-byte `{msgId,len}` header; that is the
mount channel, not this one.)

### 3.3 The Linux consumer

`systemipcd`: `LinuxSystemipcd_CmdChannelServerCB` = **`0x10BFC`**, registered as
`desc+0x0C` of the structure passed to `DualosIpc_ChannelInit` at `0x110C0`
(`movw/movt` → `0x10BFC`) together with `{0, 0, 0x400, cb, 0x20, 0x55}` — tunnel 0,
channel 0, a 0x400 argument to the server-side `ipcAlloc`, and type byte 0x55. (The
request buffer at `chan+0x58` is allocated separately by `DualosIpc_ClientInit` with a
`0x20` argument whose unit is not established; see §9 gap 1.)

Dispatch is a **jump table** on `msgId − 0x22220001` (18 entries, `ldrls pc,[pc,r3,lsl#2]`
at `0x10C88`):

| msgId − 0x22220001 | entry |
|---|---|
| `0x00`, `0x01`, `0x10`, `0x11` (= 0x22220001/2/11/12) | `0x10CD8` (handler body) |
| all other 14 values (0x22220003…0x22220010) | `0x10FD4` (“Unknow SYSTEM Ch MsgId”) |

Handler body (`0x10CD8..0x10FF8`): `payload = msg+4`, `n = len−4`, `buf = malloc(n+0x20)`,
`memcpy(buf, msg+4, n)`, `buf[n]=0`; then the fixed suffix appends and `popen`.

### 3.4 Direction and per-hop evidence

Direction: **ThreadX → Linux** (the camera core sends; the Linux side services).

| Hop | ThreadX evidence | Linux evidence | Evidenced in |
|---|---|---|---|
| `{msgId, NUL-terminated cmd}` layout | `str r8,[r7]` + `memcpy(msg+4,…)` @`0x40617C10/0x40617C3C` | `ldr [msg]` + `memcpy(buf,msg+4,len−4)` @`0x10D28/0x10D0C` | **both** |
| msgId `0x22220002` | `0x405E5ED0`, `0x405E6200` | jump-table entry `0x22220002→0x10CD8` | **both** |
| 6-word descriptor + magic | built @`0x4061A0C4..0x4061A100`, sent @`0x406441E4` | built @`0x5740..0x5774`, sent @`0x2F8C`; received/dispatched @`0x1A80`/`0x2028` | **both** |
| send-side buffer acquisition + `0x200` cap | `0x40617C00..0x40617C38` only | — | ThreadX only |
| queue → per-channel callback (5 args) | `0x40619594`: `ip=chan[0x38]; blx ip(chan, msg, len, reply, &len)` (`0x40619650..0x40619658`) | `0x3F98`: same five arguments (`0x40B0..0x40DC`) | **both** (the callbacks themselves differ per channel) |
| `popen` execution | — | `0x10E14` | Linux only |

Linux-side plumbing detail (helps T-075): `DualosIpc_ServerInit` registers
`DualOsIpc_ProcessBlockModeMsg` and `DualOsIpc_ProcessBlockModeReturnMsg` as the tunnel
callbacks (GOT `0x182A0`/`0x1829C`, read via offsets `0x104`/`0x100` at
`0x46A4..0x46C8`). `ProcessBlockModeMsg` (`0x42AC`) parks `(chan, msg, len, reply)` in
`chan+0x64/0x68/0x6C` and posts `chan+0x70`; the per-channel thread `0x3F98` wakes on
that semaphore and calls `chan[0x38]` — the callback registered by
`DualosIpc_ChannelInit` — with five arguments. This is the exact signature
`systemipcd`'s CB reads.

Verdict: **PASS** for direction and the two-binary-evidenced hops; **FAIL** for the PR's
function identification and caller list.

---

## 4. C3 — `popen` on an IPC-derived string — **PASS**

Exact call site and argument provenance in `systemipcd`:

```
10C28  ldr  r3,[fp,#-0x38]      ; incoming length
10C2C  sub  r3,r3,#4            ; payload length  (no cmp against 4)
10C30  str  r3,[fp,#-0x14]
10C3C  ldr  r3,[fp,#-0x14]
10C40  add  r3,r3,#0x20         ; + 32 bytes headroom
10C48  bl   malloc
10CF0  ldr  r3,[fp,#-0x0C]      ; msg pointer
10CF4  add  r2,r3,#4            ; src = msg+4
10CF8  ldr  r3,[fp,#-0x38]
10CFC  sub  r3,r3,#4            ; n = len-4
10D00  ldr  r0,[fp,#-0x18]      ; dst = malloc'd
10D0C  bl   memcpy
10D10..10D24                    ; buf[len-4] = 0
10E08  ldr  r0,[fp,#-0x18]      ; buf
10E0C  movw r1,#0x175C ; movt #1 ; "r"
10E14  bl   popen
```

* **The command string is the IPC payload verbatim** (msg+4 … len), NUL-terminated by the
  handler, with two fixed suffixes appended from literals — never formatted:
  * `0x22220011`/`0x22220012` → `strlen(buf)` then 15 bytes from `0x11748`
    (`" >> /dev/ttyS1\0"`, copied by `ldm`+`ldrh`+`ldrb` at `0x10D58..0x10D94`);
  * `0x22220001`/`0x22220011` → 3 bytes from `0x11758` (`" &\0"`, `0x10DDC..0x10DF0`).
* **No format-string build is even possible**: the import set contains no
  `snprintf`/`sprintf`/`vsnprintf`/`system`/`exec*`/`fork`. (`printf`/`puts` are used for
  logging only.)
* **No validation, allow-list, quoting or length bound on the payload** is applied before
  `popen`. The handler imposes no maximum of its own: `len` arrives from the tunnel
  descriptor `word[2]` via `chan[0x68]`. The only cap in the shipped sender is the
  ThreadX `strlen+5 ≤ 0x200` rule; a different sender is not bound by it. The true
  capacity of the shared payload buffer (allocated by the imported `ipcAlloc`) was not
  established (§9 gap 1), so no buffer-size bound is asserted either.
* **Length wrap (PROVISIONAL):** `payload_len = len − 4` is computed with no check that
  `len ≥ 4`. For a peer-supplied `len < 4` the subtraction wraps (`0xFFFFFFFC…`), and
  `malloc(payload_len + 0x20)` in turn wraps to a small allocation while
  `memcpy(…, n = len−4)` copies the enormous value — a heap overwrite *if* the length is
  attacker-controlled and not clamped upstream. I did not establish that it is (the
  tunnel receiver copies a fixed 0x70 bytes and does not validate the descriptor length;
  see C4/C5), so this is a lead, not a demonstrated bug.
* **Execution identity:** `popen` uses the C library's `/bin/sh -c` under
  `systemipcd`'s uid. The rootfs starts it from `/etc/preinit` (PID-1 boot script) as
  `/usr/bin/systemipcd > /dev/ttyS0 2>&1 &` with **no user switch** (mode 0755, no
  setuid bit), i.e. **root**. This is static rootfs + ELF evidence; no runtime check was
  made.
* **Reply contract:** `*out_len = 4` (`0x10DF4..0x10DFC`); the status word is
  `0x44440001` on popen/pclose failure, else `0x33330002` (with output) for
  `0x22220002`, `0x33330001` otherwise. For `0x22220002` the reply payload is
  `memset(reply+4,0,0x3FC)` and an `fgets` loop bounded to `0x3FC` bytes
  (`0x10E64..0x10F00`). The buffer is `free`d once, after `pclose` (`0x10FF4`).

Verdict: **PASS** (verbatim shell execution by root); the wrap is recorded as
PROVISIONAL with its precondition stated.

---

## 5. C4 — Linux → ThreadX receive/dispatch — **PASS (mechanism)**, command set **UNKNOWN**

### 5.1 The ThreadX server

* Constructor `0x40643D48`: allocates **`0x1F0`** bytes (`mov r1,#0x1F0` = `E3A01E1F` at
  `0x40643DB8`), stores the connection-state callback at `+0x3C`, then starts thread
  **`0x4064460C`** (`ldr r1,=0x4064460C` at `0x40643E2C`, `iAMW_Os_ThreadCreateEx` at
  `0x40643E34`). Called from `0x406181F4` (the `"linux 0x10"` sub-command) and
  `0x40644B78` (`DualOsTunnelSet_Init` region).
* Receive: `0x40644688` → thunk `0x402F38F4` → **`0x40022E60`**, which looks up the
  mailbox slot and does `memcpy(obj+0x120, mailbox+0xF20, 0x70)` with a status word
  (`0x40022F60..0x40022F74`, second path `0x4002300C..0x4002301C`). So the peer controls
  **112 bytes** at `obj+0x120..0x18F`, of which the first 0x20 are the descriptor.
* Opcode constants are built with `movw`/`movt` at `0x40644640..0x4064466C`
  (`0xABCDEF12`, `0xABCDEFFF`, `0xABCDEF21`, `0xABCDEF11`, `0xABCDEF01`).
* Dispatch tree on `word[0]` (`0x406446FC..0x406448C8`): `>EF12` → `EF21` (ready query,
  no dispatch) / `EFFF` (disconnect) / else no-op; `≤EF12` and `<EF11` → `EF01`
  (connect) / else no-op. **Closed set of five**; any other first word is ignored.

### 5.2 Data dispatch

```
406449B8  ldr r3,[r4,#0x120]    ; word0
406449BC  ldr r1,[r4,#0x12C]    ; word3  -> arg1
406449C0  cmp r3,r8             ; == 0xABCDEF11 ?
406449C4  ldr r3,[r4,#0x124]    ; word1 = channel id
406449C8  ldreq ip,[r4,#0x1D0]  ; callee for 0xABCDEF11
406449CC  add r3,r3,#0x6C
406449D0  ldr r0,[r4,r3,lsl#2]  ; arg0 = *(obj + (id+0x6C)*4)
406449D4  ldrne ip,[r4,#0x1D4]  ; callee for 0xABCDEF12
406449D8  ldr r3,[r4,#0x134]    ; word5 -> arg3
406449DC  ldr r2,[r4,#0x128]    ; word2 -> arg2
406449E0  blx ip                ; ip(arg0, word3, word2, word5)
```

### 5.3 The ThreadX channel API (resolved)

The tunnel module contains a complete channel API, partly interleaved with literal
pools (a linear sweep misses it; it was found with a raw `streq rX,[r0,#0x1d0]` mask):

* **Registration** `[0x40643C9C, 0x40643D20)`: entered with `cmp r1,#7`
  (`E3510007`) and `bls` (`9A000005`) — ids **0..7 only**; the over-range path logs
  `"Over max channel(%d) define"` with `mov r2,#8` (`E3A02008`). On success:
  `ip = id+0x6C; table[id] = channel` (`E283C06C`, `E781210C` at `0x40643CC8/0x40643D00`).
  This confirms the table is **8 slots** (`0x1B0..0x1D0`) and that `0x1D0/0x1D4` are
  separate fields. Called from `0x40619B44` inside `DualosIpc_ServerInit`.
* **Handler installation**: `0x40643C74` and `0x40643C88` are set-once helpers —
  `if (*[obj+0x1D0]==0) *[obj+0x1D0]=r1` (`E59031D0`,`E3530000`,`058011D0`) and the
  same for `+0x1D4`. The installer is `0x406198E0` (called from `0x4061A4B4`), which
  passes `0x40619818` for `+0x1D0` and `0x40619704` for `+0x1D4`
  (`ldr r1,=…` at `0x4061990C`/`0x40619918`, then `bl 0x40643C74`/`0x40643C88`).
* The two handlers **self-name**: `0x40619818` = `DualOsIpc_ProcessBlockModeMsg`
  (`0x40C0E6B4`), `0x40619704` = `DualOsIpc_ProcessBlockModeReturnMsg` (`0x40C0E690`).
* `0x40619594` is the per-channel worker thread (`T%d_C%d_Thread`): it waits on the
  channel semaphore and calls `chan[0x38]` with the **same five arguments** as the Linux
  thread (`0x40619650/0x40619654/0x40619658`: `ip=chan[0x38]; r0=chan; blx ip`), then
  sends the `0xABCDEF12` reply (`0x4061965C..0x4061968C`).

### 5.4 Symmetry

`libdualosipc` contains the mirror image: receive loop `0x1A80` calls
`ipcResRecv(obj+0x10, &token, obj+0x120)` (`0x1B28..0x1B44`), indexes the same table
(`0x1F38..0x1F44`: `id+0x6C`, `ldr [obj, r2, lsl#2]`) and dispatches through
`obj[0x1D0]`/`obj[0x1D4]` (`0x2058`, `0x2098`, `blx ip` at `0x208C`/`0x20CC`). Both cores
therefore run a tunnel *server* and a tunnel *client* with the same frame layout
(§2).

**What Linux → ThreadX accepts.** The transport accepts exactly the five opcodes (§5.1);
a data message is routed to `DualOsIpc_ProcessBlockModeMsg`, which stores `(word3, word2,
word5)` into the channel object and posts its semaphore; a per-channel worker
(`0x40619594`) then calls the channel's callback at `chan+0x38` with
`(chan, msg, len, reply, &len)`. Channels are only registrable for ids `0..7`
(§5.3). The *per-channel command language* is therefore whatever those callbacks
implement — and **which callbacks are installed for ids 0..7 is still UNKNOWN**
(the writer of `chan+0x38` per channel was not located; the WiFiMonitor/PTPIP/BT
subsystems are the likely registrants).

Verdict: **PASS** for the receive/doorbell/dispatch mechanism, the handler identities,
the registration bound and the symmetry; **UNKNOWN** for the per-channel command set.

---

## 6. C5 — Unchecked channel index — **PASS as mechanism, consequence corrected**

* `chan_id` is a **full 32-bit word** read from `obj+0x124` (`E5943124` at `0x40644710`
  and `0x406449C4`), i.e. descriptor `word[1]` copied verbatim from the 0x70-byte peer
  message (C4). Note both legitimate senders store the id with `ldrb` (`0..255`); only a
  raw mailbox sender can present an arbitrary 32-bit value.
* Index arithmetic: `obj + (id + 0x6C)*4 = obj + 0x1B0 + 4·id`
  (`E283306C` `E7943103` at `0x40644718/0x4064471C`; again at `0x406449CC/0x406449D0`).
* **No bounds check anywhere on the data path.** The scan of every `cmp` in
  `[0x406446FC,0x406449E4)` finds only `#0`, `#1`, `#2`, `#3` against state/flag
  registers; the sole gate is `slot != 0`, stored as a “ready” flag at `obj+0x130`
  (`0x40644724..0x4064472C`). The receive primitive never inspects `+0x124`
  (checked over `[0x40022E60,0x40023100)`).
* **Real consequence class: a peer-influenced pointer used as a channel object — three
  fixed-offset writes plus a handle read — not merely an OOB read.**
  The dispatch callee is fixed (`obj[0x1D0]`/`obj[0x1D4]` = `DualOsIpc_ProcessBlockModeMsg`
  / `…ReturnMsg`, §5.3), and `arg0` is the indexed table **value V**. The data handler
  then executes (`0x4061985C..0x40619880`):

  ```
  r0 = arg1 (peer word[3]); r1 = arg2 (peer word[2]) -> bl 0x4002A890 (helper, role unresolved)
  r0 = *(V+0x70)            ; loaded as the channel semaphore handle
  *(V+0x64) = arg1          ; E5846064
  *(V+0x68) = arg2          ; E5845068
  *(V+0x6C) = arg3          ; E584706C  (peer word[5])
  b  0x400970C4             ; post that handle
  ```

  So the OOB word becomes a **pointer to which three attacker-supplied words are
  written** at fixed offsets, and a word at `V+0x70` is used as an OS handle. This is a
  constrained write primitive if the out-of-range word `V` can be influenced, and a
  crash/DoS otherwise. Reaching a *chosen* `V` requires controlling the heap bytes at
  `obj+0x1B0+4·id` (for `id ≥ 16`, past the `0x1F0` allocation) — heap grooming that is
  **not** demonstrated here.
  * `id = 8` → `V = obj[0x1D0]` = the handler pointer itself, so `arg0 == callee` and the
    handler writes to `handler+0x64/+0x68/+0x6C`, i.e. into the code image (corruption,
    or a fault if that region is mapped read-only).
  * `id = 9` → `V = obj[0x1D4]` likewise.
  * `id = 10..15` → `V` is the object's own counter/flag/thread/mutex/semaphore/pointer
    fields (`+0x1D8`, `+0x1DC`, `+0x1E0`, `+0x1E4`, `+0x1E8`, `+0x1EC`); the writes land
    inside/near those OS objects — corruption or fault, not control.
  * `id ≥ 16` → `V` is read past the allocation (or far outside for large/negative ids):
    fault, or the groomed-write case above.
* The `0xABCDEF12` handler (`0x40619704`) is similar but first requires
  `*(V+0x60) == word[5]` (sequence match, `E5943060` at `0x40619748`) and then writes
  `word[3]`/`word[2]` to `V+0x2C`/`V+0x30` (`0584802C`/`05847030`), or allocates and
  copies into `V+0x28`. An OOB `V` there is gated by an unpredictable value at `V+0x60`.
* What is **not** shown: a path from `V` to **control flow**. The callee stays fixed; no
  handler indirect-branches on `V`, and no vtable/fptr dereference of `V` was found.
  Turning this into a hijack would need one more step (e.g. corrupting a callback
  pointer at `chan+0x38` and then having the worker call it — plausible in principle,
  not demonstrated).

Verdict: **PASS** for “peer-supplied unchecked index”, with the consequence upgraded from
the PR's “OOB read → arg0” to “**OOB value → pointer → three fixed-offset writes + handle
post**”. The PR's §9 “function-pointer dispatch keyed by peer input” is still correctly
downgraded (the callee is fixed); my reading agrees with §9.1 and adds that the *argument*
is dereferenced for writes.

---

## 7. Corrections to the PR reports (for the lead; not applied to their files)

1. **`HceWiFi_LinuxCommand` is `0x405E5EAC`, not `0x405E6304`** (§3.1). `0x405E6304` is
   `HceWiFi_LinuxBoot` and calls the Linux start sequence `0x405E613C`.
2. **Caller count/list is wrong.** `0x405E5EAC` has exactly one direct caller
   (`0x406181C4`); `0x405E6304` has seven; the PR's five addresses match neither set.
3. **The concrete `kill \`pidof ablinuxmain\`` command is not sent by
   `HceWiFi_LinuxCommand`.** It is emitted at `0x405E620C` inside
   `WiFiMain_WiFiSysEnablePreWork` (`0x405E613C`), together with a second command
   `ablinuxmain` (msgId `0x22220011`) at `0x405E621C`. The PR's end-to-end conclusion
   (ThreadX→Linux root shell on the Cmd channel) survives, but the named routine is not
   on that specific path.
4. **The magic is produced *inside* `FUN_4061A064`, not below it.** The PR §8 says the
   magic is “produced below `FUN_4061a064` … or in the ThreadX RTOS layer”; in fact
   `movw/movt` at `0x4061A0C4/0x4061A0DC` inside that function stamp it, exactly as the
   Linux `DualosIpc_ChannelSend` does. The “not a pooled literal” observation is correct.
5. **The Cmd channel has no explicit length word** (contrast the control-channel
   `{msgId,len}` header the PR described). Its cap is the ThreadX sender's
   `strlen+5 ≤ 0x200`, not the 0x41 of `FUN_40643998`.
6. **`word[3]` is a buffer address**, not an opaque “tag” (§2).
7. **§9's “function-pointer dispatch keyed by peer input”** was already retracted in
   §9.1; my reading confirms the retraction and adds the `id=8/9 ⇒ arg0 == callee`
   detail.
8. **PR §9.1's open item “the slot-8/9 dispatcher handler install site not located” is
   now resolved** (§5.3): handlers are installed set-once at `0x40643C74/0x40643C88` by
   `0x406198E0`, and they are `DualOsIpc_ProcessBlockModeMsg` (`0x40619818`) and
   `DualOsIpc_ProcessBlockModeReturnMsg` (`0x40619704`). The consequence is stronger than
   the PR's: the peer index becomes a pointer that the handler *writes to* (§6).

---

## 8. The four non-implications

| # | Non-implication | Verdict | Exact missing link |
|---|---|---|---|
| 1 | **External shell reachability** (host → ThreadX → Linux shell) | **NOT established** | There *is* a ThreadX-side named command table at `0x40C0DE48`: `{"linux"→0x4061802C, "ipctest"→0x406452E8, "btgp"→0x40618554, NULL→0x406184B0}`, consumed by `0x406185F0` (`sscanf "%15s "`, `strcmp`, `blx handler`), fed by `0x406187B8` (“WiFiMonitor_SwitchCommandFormat”, builds `"%s "`-joined argv into a 0x80-byte global). `"linux"` parses a hex sub-opcode (`sscanf "%x "` at `0x40618034`) and case 4 issues `ls > /dev/ttyS0` via `HceWiFi_LinuxCommand` (`0x40618188/0x406181C4`). **But the invoker of `0x406187B8` is unresolved**: no `B`/`BL`, no literal word, no `ADR`/`add pc` and no `movw/movt` reference to it exists in the slice. Missing: (a) the console/transport that supplies its argv, (b) any host→that-transport path. Even with (a)+(b), the command string is a *fixed literal*; arbitrary command control would be a separate gap. |
| 2 | **Arbitrary host→ThreadX execution** | **NOT established** | The receiver accepts five opcodes and calls fixed handlers with *value* arguments (`slot, word3, word2, word5`); no peer-supplied branch target and no peer-supplied *destination address* for a copy. The only peer-address use is the indexed channel value `V`, written at three fixed offsets (C5). Missing: any handler that copies peer bytes to an address that is later executed, or indirect-branches on peer data. |
| 3 | **Control-flow hijack from the OOB index** | **NOT established** | The callee is fixed (`obj[0x1D0/0x1D4]`); the peer-supplied index only yields a *value* `V` that is dereferenced for three writes (`V+0x64/68/6C`) and a handle load (`V+0x70`). Missing: (a) a way to control `V` (heap bytes at `obj+0x1B0+4·id`, `id ≥ 16`) and (b) one more step from the constrained write to a branch or function pointer (e.g. corrupting `chan+0x38` before the worker calls it). |
| 4 | **Pre-main recovery** | **NOT established** | The bridge is brought up by application code after both OSes run (`0x4061802C` “linux 0x10” → tunnel ctor, and `0x40644B68`); `systemipcd` itself is started by `/etc/preinit` only after the Linux kernel is up. Nothing here selects a stage before the installed main application, and no restore path is touched. |

---

## 9. Remaining gaps and what T-075 must independently re-derive

**Gaps (all scoped):**

1. `ipcAlloc(&chan+0x50, size)` (imported `libipc_core.so`) writes the phys/virt pair; its
   exact layout would confirm that `chan+0x50`/`chan+0x58` are physical/virtual of the
   same buffer. `libipc_core.so` (9,204 B) is present in the temp rootfs and could be
   resolved in a follow-up.
2. The per-channel **callbacks** (`chan+0x38` for ids 0..7) are not resolved; the
   registration API itself is (§5.3), and it accepts only ids 0..7. Therefore the
   Linux→ThreadX per-channel command set is unknown.
3. The invoker of the ThreadX CLI entry `0x406187B8` is not located (no direct, literal,
   ADR or movw/movt reference). This is the single missing link for non-implication #1.
4. The C3 length flow **is** established (tunnel `word[2]` → `ProcessBlockModeMsg`
   stores it at `chan+0x68` (`0x4374/0x4378`) → the worker passes `chan[0x68]` as the
   callback's length). What is *not* established is whether a peer can present
   `len < 4`: the shipped senders always derive the length from `strlen+5`, and the
   receiver copies a fixed `0x70` bytes without validating the descriptor length. The
   wrap therefore needs a **non-shipped / modified sender**; treat it as a latent
   hazard, not a reachable bug.

**T-075 must re-derive (do not trust this report):**

* container/slice hashes and in-place byte equality; target hashes;
* the `0xABCDEF11` build at `0x5740/0x5744` and at `0x4061A0C4/0x4061A0DC`, and the
  six-word order (run `t074_framing_test.py`, including that all six mutants fail);
* the `HceWiFi_LinuxCommand` address question — **`0x405E5EAC` vs `0x405E6304`** — with
  the `__func__` literal for each;
* the msgId jump table at `0x10C90` and the `{0x01,0x02,0x11,0x12}` accepted set;
* `popen` at `0x10E14` with `r0 =` the payload copy and `r1 = "r"`;
* the index arithmetic `0x1B0+4·id` and the absence of any bound compare;
* the registration bound `cmp r1,#7` at `0x40643C9C`, the set-once handler install at
  `0x406198E0` (→ `0x40619818` / `0x40619704`), and the fact that
  `DualOsIpc_ProcessBlockModeMsg` writes its three peer arguments to `V+0x64/68/6C`;
* the CLI table at `0x40C0DE48` and the unresolved invoker of `0x406187B8`.

---

## 10. Other observations (not part of C1–C5; for the lead's triage only)

* `systemipcd` installs a signal handler (`signal(1,2,3,9,14,15,18,19)` at `0x10AE0`,
  handler `0x10A18`) that forwards signals to a pid (`kill` at `0x1165C` via wrapper
  `0x11640`, log `"[ERROR] kill pid %d, fail"`). The pid source was not traced.
* The `"linux"` CLI also offers sub-opcodes `0x11`, `0x13`–`0x16`, `0x100`–`0x102` with
  other handlers; only `4` (the `ls` path) was traced to the shell channel.
* `systemipcd`'s Ctrl channel (id 1, 0x100 buffer, cb `0x1164`) handles only
  `0x22220001/0x22220002` (mount/unmount) and rejects the rest.

---

## 11. Reproduction

```sh
# provenance + extraction (out-of-repo) + ELF identity, exit 0 on success
python3 scripts/disassembly/t074_repro.py

# C1 (framing) + C3 (popen) + Linux-side callback invocation
python3 scripts/disassembly/t074_lib.py

# C2 + C4 + C5 on the APP slice
python3 scripts/disassembly/t074_app.py

# layout extraction from both binaries + control frame + six rejected mutants
python3 scripts/disassembly/t074_framing_test.py
```

Temp dir: `/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/ipc-t074/`
(contains `rootfs/` from `unsquashfs` and `unsquashfs.log`). Nothing from it is committed
or executed. Scripts never write to `firmware/`, `research/` or the shared ledgers.

---

## 12. Failures and limitations encountered

* First `t074_common.py` run failed on the ARM PLT decode (`off-by-two` in the
  `add ip,ip,#imm` rotation) and on a missing leading dot in section names; both fixed
  and re-verified against `rel.plt` slots.
* Capstone linear sweep desynchronises when started mid-function (e.g. `0x40610000`) and
  stops at literal pools: `0x40643C68..0x40643C74` is a pool, and the channel API that
  follows it (`0x40643C74`, `0x40643C88`, `0x40643C9C`) is only reachable by resuming
  decoding after the pool. My first pass therefore missed those three functions and the
  handler installation; a raw word-mask scan for `streq rX,[r0,#0x1d0]` found them and
  the report/scripts were corrected (this is why the C4/C5 consequence is stronger than
  my first draft). Function starts (`0x4061802C`, `0x40643C74…`) were confirmed with a
  raw `push {…,lr}`/`bx lr` word mask. Every cited operand was re-read as a raw word.
* `readelf` is not installed on this host; section/dynsym/reloc parsing is in-script.
* No REA target was opened (not needed); no REA evidence ID from the PR is relied on.
* The `word[3]` phys/virt interpretation and the C3 length wrap are explicitly
  PROVISIONAL; the CLI invoker and the per-channel callbacks are UNKNOWN.
