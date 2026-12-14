# T-410 — the Linux `AbilityWiFi` `/media/diskh/<name>` write lane, end to end

**Task:** T-410 (Linear `XHF-650`). **Role:** `disassembly-analyst` (continuing session).
**Date:** 2026-12-13. **Mode:** offline, read-only. No camera, no live work, no build,
no new extraction; the `.brn` route untouched. Read-only use of the already-approved
T-405 rootfs tree; nothing was extracted or materialized this task.

**Question.** T-409 located the cross-image writer: the Linux `AbilityWiFi` daemon
`0x71A74` does `fopen("/media/diskh/<name>","a")` + chunk writes, driven by host ops
`0x9041`/`0x9042`, with `<name>` taken from the ThreadX-echoed registered name. This task
decodes that lane for one host-driven sequence and grades six links: the driving order,
the write semantics against an existing staged file, the path identity (`/media/diskh` vs
`H:\FW_TEMP.DAT` and the OTA verifier), the bounds, the lane's independence from the menu
flow, and the end verdict.

**Verdict in one line.** The lane is **real and decoded** (links 1–4 PASS, 6 PASS; link 5
PASS on the two direct questions, with one named runtime gap): a host `0x9040` registers a
name, `0x9041`/`0x9042` chunks make Linux build `/media/diskh/<name>` and `fopen(...,"a")`
it, one object is written at completion, and the same `H:` path is what the OTA verifier
reads. But it is **create-if-absent / append-only**: it cannot replace an existing 165 MB
staged `FW_TEMP.DAT`, and the verify is **not** triggered by `0x9040` (it is the UI event
`0xFC000115`, whose upstream transfer link is unresolved). Option (B) as a *replacement*
lane therefore does not survive; as a *fresh-file* lane it exists with the exact
preconditions in §2/§6. The RSA-2048 pre-check (T-405, CONFIRMED) still gates any modified
container. Descriptive only; option mapping is the lead's.

---

## 1. Provenance and tooling

| Item | Value |
|---|---|
| Source container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (unchanged; not re-opened) |
| SquashFS slice | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin`, `[0x86C3D20,0x8FD2820)`, 9,497,344 B, SHA-256 `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` (re-hashed) |
| Linux binary | `firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi` (T-405 extraction), 1,718,936 B, SHA-256 `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` (re-hashed) |
| ELF identity | ELF32 LSB ARM, `ET_EXEC`, entry `0x163EC`; first **PT_LOAD** (not first phdr) file offset 0 / vaddr `0x10000` ⇒ **file offset = VA − 0x10000**; `.text [0x163C8,0x14B344)` |
| `etc/preinit` | `…/etc/preinit`, SHA-256 `84282d864a4605335105eccbee404f7bc32f02f1ab4f00264ad6d4473de00924` |
| `etc/config/ampmount` | SHA-256 `635f9f6300aae5428433a2dbf68df02398bf59b2572c57a866b55f1e5392db9e` |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`; `VA = 0x40000000 + slice_offset` (PROVISIONAL, inherited) |
| Tooling | `scripts/analysis/xhalf.py` (hash-pinned APP slice), `scripts/disassembly/t136_lib.py` (ELF/PLT name table only); all assertions decode raw little-endian words in `scripts/disassembly/t410_linux_write_lane.py` — **no Capstone** |
| Script | `scripts/disassembly/t410_linux_write_lane.py`, SHA-256 `2dcaa8428739d40cf3fbf50ecd5447fce1f8c88160690892359fddfce649a14e`; **37/37 checks PASS**, **21/21 byte mutants caught**; two runs byte-identical |

Reproduce:

```sh
.venv/bin/python3 scripts/disassembly/t410_linux_write_lane.py            # 37 checks, exit 0
.venv/bin/python3 scripts/disassembly/t410_linux_write_lane.py --self-test # 21 mutants, exit 0
```

Every range below is end-exclusive. For the Linux binary the **source-file offset is
`VA − 0x10000`**; for the APP slice the **source-file offset is `VA − 0x40000000 + 0x8FE3D20`**.

---

## 2. The six links

### Link 1 — the driving sequence

**Answered: PASS (static), with cross-OS ordering UNKNOWN.**

`0x71A74` (`[0x71A74,0x7213C)`, file `[0x61A74,0x6213C)`) is entered for every
`0x9041`/`0x9042` packet (Linux receive callback `0x72218`). Its order is fixed:

| Step | VA | Evidence |
|---|---|---|
| 1. Name-needed guard | `0x71B04`–`0x71B10` | `ldr r3,=0x1CD4F8` → `ldrb r3,[r3]` → `cmp r3,#0` → `bne 0x71BF0`; only an empty path triggers a new request |
| 2. **`0x5152` name request** | `0x71B50`–`0x71BA0` | `movw r3,#0x5152` (16-bit, **no `movt`** at `0x71B54`), payload word 0, reply descriptor 0x84; `bl 0x710D0` (channel 0, DualosIpc) |
| 3. status gate | `0x71BA4`–`0x71BAC` | `ldrd`/`orrs`/`bne 0x71BF0`: both reply status words must be zero |
| 4. `snprintf("/media/diskh/%s")` | `0x71BB8`–`0x71BC8` | dst `0x1CD4F8`, size `0x100`, fmt `0x165154` = `"/media/diskh/%s"`, `%s` = `reply+0x1C` (T-139 §3) |
| 5. `fopen(path,"a")` | `0x71C20`–`0x71C2C` | path `0x1CD4F8`, mode `0x165180` = `"a"`, `bl fopen`; result cached at `0x1CD4F4` (`0x71C3C`) |
| 6. first payload copy | `0x71C40`–`0x71C68` | `memcpy(buffer + [0x1CD4F0], packet, recv_len)`; buffer pointer `0x1CD5F8` |

So the `0x5152` request is issued **before** the first `fopen` and **before** the first
payload byte is copied; there is no call before `0x71B04`. **PASS (DIRECT).**

**Op semantics.** Linux dispatch reads the LE halfword at `pkt+6` (`0x725E0`) and sends
**both** `0x9041` and `0x9042` (`0x725F0`/`0x725F8`, `bge 0x727B0`) to the same block, which
calls `0x71A74(pkt,len)` (`0x727DC`). There is **no open/append/close distinction between
the two opcodes**. The ThreadX cases are different: `0x9041` → `0x4057ED90`, `0x9042` →
`0x4057EDCC`, both pure reply builders with **no `BL`/`BLX` at all** in
`[0x4057ED90,0x4057EE40)`.

**Chunk framing.** `0x84AFC` is a raw `recv` (no length-prefix reassembly); `0x72218`
passes `(buf,len)` to `0x71A74`. `0x71A74` appends the recv bytes to `0x1CD5F8`; once the
accumulated length exceeds `0x20` it copies the first `0x14` bytes to `0x1CD5FC` and the
next `0xC` to `0x1CD610`, reads the 16-bit opcode at `header+6` and the 32-bit fields at
`+8/+0xC/+0x10/+0x14`, and (if `header+0x10` ≠ 0) strips the `0x20`-byte header
(`memmove` at `0x71EE0`). The log format `0x165184` names those fields:
`OperationCode:%04x TransactionID:%u Offset:%u TotalSize:%u ContainerLength:%u`.
**End-of-transfer is not an opcode**: when the post-header accumulated length reaches
`ContainerLength − 0xC` (`0x71F2C`–`0x71F38`), the object is written, `fclose`d, and a
`0x5153` message carrying that length is sent to ThreadX (`0x720C0`–`0x72124`).

**Cross-OS ordering (the one runtime gap).** The `0x9040` raw packet is forwarded to
ThreadX on the raw-packet path (T-139 §6.3), while the `0x5152` name request is a
**different IPC channel** (channel 0 vs the raw-packet channel 1). The per-OS order is
direct (`0x9040` then `0x9041` on one TCP stream); the cross-channel order (ThreadX
registers the name before Linux asks for it) is a **runtime ordering fact**, not statically
pinned. It is the same ordering the stock WiFi FW-send flow would rely on. Grade: **static
DIRECT; cross-OS ordering PROVISIONAL/UNKNOWN.**

---

### Link 2 — write semantics against an existing staged file

**Answered: PASS (DIRECT). Fresh create: yes. Wholesale replacement: no — append only.**

| Fact | Evidence |
|---|---|
| Mode is `"a"` | `0x165180` = `61 00 00 00`; `0x71C2C` is the `fopen` PLT stub. `"a"` is `O_WRONLY|O_CREAT|O_APPEND` (POSIX/uClibc): **creates if absent, appends if present** |
| No truncate/write-mode anywhere in the lane | Census over `[0x71A74,0x7213C)`: no `BL`/`BLX(imm)` to `unlink` (`0x15BDC`), `truncate` (`0x15A44`) or `remove` (`0x160EC`) |
| One `fwrite` per object, at completion | `0x71FF4`–`0x72030`: `fwrite(buffer, len, 1, FILE*)`, then `fclose` (`0x72044`), `FILE*=0` (`0x72054`), `len=0` (`0x720A0`) |
| `fopen` once per object | `0x71C0C`–`0x71C1C`: `ldr [0x1CD4F4]`; `cmp #0`; `bne` skip; only when `FILE*==0` |
| `fwrite` return not checked | Between `0x72030` and `0x72044` there is no compare on the return value; a short write/ENOSPC is not handled |

**Consequence for an existing 165 MB `FW_TEMP.DAT`.** The lane opens it with `"a"` and
appends the new object's payload; it never seeks or truncates. The file grows; the new
container does **not** start at file offset 0. (The verifier's signed range is
file-relative `[0,T) ‖ [T+0x100,T+0x500)`; T-405 §2.2.) A fresh file **is** created if the
path is absent — the `fopen` happens on the first chunk even before the object completes,
so an aborted transfer can leave a short/empty file.

The header's `Offset` field (`+0xC`) is logged but **not used to seek**; the writer builds
the file by sequential append. A fresh file larger than 4 MiB is therefore possible in
principle as many objects, each no larger than the `0x400040` accumulator, appended in
order. A **single** object larger than the accumulator has no bounds check before the
append `memcpy`; that is a buffer bound, not a size gate.

**Not part of the writer, but on the same file:** after a **successful** OTA verify, the
verifier thread calls `0x75D8C` → `0x759BC`, which reads the header and calls
`truncate(path, T)` (`0x75A24`, `hdr+0x34` = data length). That is a shrink **after** the
RSA pre-check, not a replacement mechanism.

Grade: **DIRECT.**

---

### Link 3 — the path identity (`/media/diskh/<name>` vs `H:\FW_TEMP.DAT` and the verifier)

**Answered: PASS (DIRECT for the path-string/namespace identity); the ThreadX→Linux verify
IPC bridge is PROVISIONAL (T-405); the H:→physical-medium identity is server-side (T-125).**

| Side | Path construction | Evidence |
|---|---|---|
| Writer (Linux) | `snprintf(0x1CD4F8, 0x100, "/media/diskh/%s", reply+4)` | `0x71BC0`/`0x71BC4` → `0x165154`; T-139 §3 |
| Name source | Linux `0x5152` → ThreadX `0xF80E` → `0x405B73BC` → `0x40579D00` copies `state+0x23` (`state = 0x413DA514`), 0x25 bytes, to the reply | `0x405FBDB4` `movw #0x5152`; `0x405FE1F0` `movw #0xF80E`; `0x405B7338` (`0xF802+0xC`) → `0x405B73BC`; `0x40579D18 add r1,r4,#0x23` |
| Registered name | ThreadX `0x9040` case formats `"H:\%s"` (`0x40BDA6DF`) into `state+0x20`; the echo starts at `state+0x23` (skips `H:\`) | `0x4057ECE4`/`0x4057ED00` (memset/memcpy `state+0x20`); `0x40579D18` |
| Menu-staged file | `H:\FW_TEMP.DAT` literal (`0x40BAC252`), staged by `vfsFileCopy(D:\FPUPDATE.DAT → H:\FW_TEMP.DAT)` | T-404 §1 / T-401 §7 (reused, not re-derived) |
| Verify mapper | `0x7637C`: `"D:"` → `/media/diskd/%s`; `"H:"` → `/media/diskh/%s` (arg+3) | `0x166270` = `"D:"`, `0x16628C` = `"/media/diskd/%s"`, `0x16629C` = `"H:"`, `0x1662B8` = `"/media/diskh/%s"`; `0x76404`/`0x76464 add r3,#3` |
| Mount | `etc/preinit:63` `ampmount -o direct_rw -o disk=H /media/diskh` | `preinit` line 63 (pinned hash) |
| Verify name | `0x404DE194` getter `0x40579E08` → `0x404869CC` → `0x40583FC0(name)` → `0x404CA1DC` | `0x404DE194`/`0x404DE198`; `0x40486B24`; `0x40583FF4`/`0x40583FF8` |

**Same file?** For an `H:` name, yes: the writer's hardcoded `/media/diskh/` plus the echo
of `state+0x23` equals the verifier's `H:` → `/media/diskh/` mapping of the same registered
name. The writer always targets **diskh**, not a drive chosen by the name; because the
`0x9040` case also hardcodes `"H:\%s"`, the two agree for every name that case accepts.

**Does the verify read that same path?** The WiFi UI verify path (`0x404DE194`) passes the
**registered name** to `0x40583FC0`; the Linux OTA service maps `H:` to `/media/diskh`. The
**menu** verify path (`0x405AE068`, `0x40498EA8`) passes the fixed `H:\FW_TEMP.DAT`. Both
land on `/media/diskh/...`. The ThreadX→Linux verify IPC bridge is PROVISIONAL (T-405 §2.1,
`0xF901`/`0xFC000200` ↔ `0x0B001000`); the letter→medium identity is server-side and
UNKNOWN from Linux bytes (T-125), but both halves of the update flow use `H:` consistently.

Grade: **DIRECT** for the path-string identity and the ThreadX name→verify data flow;
**PROVISIONAL** for the IPC bridge; **UNKNOWN** for the server-side letter→medium map
(inherited; does not change the `H:`-to-`H:` identity).

---

### Link 4 — the bounds (size, extension, storage)

**Answered: PASS (DIRECT for the listed checks); the exact semantics of the media-size
probe and the `−0xC` adjustment are PROVISIONAL.**

| Gate | Evidence | Effect |
|---|---|---|
| Name length | `0x4057EB64 cmp r3,#0x28` (UTF-16LE → ASCII conversion loop) | ≤ `0x28` chars |
| Path length | `0x4057EC60 mov r1,#0x28` (snprintf size); `0x4057EC6C cmp r0,#0x28` + truncation log | `"H:\<name>"` must fit a 0x28-byte buffer |
| Extension/blacklist | bounded scan of `[0x4057E9E0,0x4057ED88)` for `cmp` immediates `.`/`D` | **no extension or path filter found in that scan** |
| Storage | host size = LE `u32` at `sb+0x2c..0x2f` (`0x4057EB70`–`0x4057EB98`); probe `0x405E915C(6,2,&out)` (`0x4057EC14`); require `out > size` (`0x4057EC38`/`0x4057EC3C`) | the host-declared size must be below the probed media size, else error reply |
| Writer byte bound | per-object accumulator = `AllocCleanMemCore(0x400040)` (`0x7408C`–`0x740A8`); the append `memcpy` has **no bounds check** | one object must stay ≤ 4 MiB; larger files need multiple objects (each appended) |
| Write result | no check of `fwrite`'s return before `fclose` | short write/ENOSPC not detected |
| Verify | RSA-2048 PKCS#1 v1.5 SHA-256 over `[0,T) ‖ [T+0x100,T+0x500)` (T-405, CONFIRMED); on success truncate to `T` | a modified container fails without Fujifilm's private key |

The `0x9040` probe is `open(H:\FW_DUMMY.TMP, 4)` + PIMA query `0x202` + `unlink`
(`0x4057ECB0`/`0x4057ECB8`/`0x4057ECD8`/`0x4057ED80`); the T-407 validation established
that this is a **space probe**, not an open of the target. The media-size probe at
`0x405E915C` is a PIMA property/space query; the code's own log at `0x4057EC20` is
`"== media size=[%d] ulRet=[%d] =="`. The `−0xC` in `ContainerLength − 0xC` is the code's
own arithmetic; its semantic reason is not established. Grade: **DIRECT** for the checks;
**PROVISIONAL** for those two field semantics.

---

### Link 5 — the lane's independence from the menu flow

**Answered: PASS on both direct questions; the transfer→verify trigger is UNKNOWN.**

**(a) Does a `0x9040` registration automatically trigger the OTA verify? No.**
The `0x9040` case `[0x4057E9E0,0x4057ED88)` contains **no `BL`/`BLX(imm)` targeting** and no
aligned literal equal to `0x404DB500`, `0x404869CC` or `0x40583FC0` (census). It registers
the name, probes `H:\FW_DUMMY.TMP`, and builds a reply. The verify sites are in the UI
dispatcher `0x404DB500` and are the **`0xFC000115`** case:

| Fact | Evidence |
|---|---|
| Verify case is `0xFC000115` | `0x404DB694` `ldr r2,=0x404DC4EC` (`0xFC000115`); `cmp`; `0x404DB69C beq 0x404DE174` |
| `0x404DE174` logs the name and calls the getter | `bl 0x40579E08`; `0x404DE194` getter → `0x404869CC` |
| `0x9040` case has no verify path | `app.calls(0x4057E9E0,0x4057ED88)` ∩ {verify/UI} = ∅ |

**Correction to T-409 §3.2.** T-409 attributed the verify sites to the `0x9056`-class
block's FW-progress messages `0xFC000131`/`0xFC000132`. That is **not supported**: in the
same dispatcher, `0xFC000131` (`0x404DB700` → literal `0x404DC4F8`) branches to
`0x404DE330`, and `0xFC000132` (`0x404DB70C`/`0x404DB714`) to `0x404DE3E8` — neither target
is `0x404DE174`. The verify is `0xFC000115`, which is posted
**internally**: `0x404DDD64` loads `0xFC000115` and branches to `0x404DDF28` → `0x404DE5B8`
→ `0x4006F330` (the UI event post). The UI task `0x404024C4` dispatches every `0xFCxxxxxx`
message (`0x404024B4 cmp r6,#0xFC000000`) to `0x404DB500`.

**(b) Can `0x9041`/`0x9042` run without disturbing the menu flow's state? Yes for control
state; no for the file.**
The ThreadX `0x9041`/`0x9042` cases are pure reply builders (`[0x4057ED90,0x4057EE40)`:
no calls, no literal `0x413DA514`). The Linux lane touches only its own daemon globals
(`0x1CD4F0`/`0x1CD4F4`/`0x1CD4F8`/`0x1CD5F8`/`0x1CD5FC`/`0x1CD610`/`0x1CD620`). It does
**not** write ThreadX menu control state. But if the target name is `FW_TEMP.DAT`, it writes
the same AMPFS file the menu flow stages and verifies.

**Caveat — the lane's own state is not fully reset by `0x9040`.** The Linux `0x9040` block
(`0x7275C`) memsets only `[0x1CD4F8,0x1CD5F8)` (path). `FILE*` (`0x1CD4F4`), the accumulated
length (`0x1CD4F0`) and the header-parsed flag (`0x1CD620`) survive (no literal/word for
them in `[0x7275C,0x727B0)`). A `0x9040` **mid-transfer** therefore clears the path but
leaves the old `FILE*` open; the next chunk requests a new name but appends into the old
file. After a completed object all three are reset (`0x72054`/`0x720A0`/`0x72090`).

**The transfer→verify bridge remains UNKNOWN.** `0x404E0678` (a registered callback; it has
**no direct `BL`/`BLX(imm)` caller** — it is passed as the `r2` callback argument to
`0x404AA1C0` at `0x404E7F44`/`0x404E7F58` and `0x404E8084`/`0x404E8098`) calls
`0x40583D10` and, when that returns ≠ 1, posts `0xFC000104` to `0x4006F330`. The
`0xFC000104` UI case (`0x404DDB88`) can reach the `0xFC000115` post at `0x404DDD64` when the
state byte read through the pointer at `0x40E0F540` is `0x13` and a flag byte at
`0x413DA560` is `1`. That is a UI state-machine path; its invocation from the WiFi transfer
is not statically pinned.
Grade: **DIRECT** for “0x9040 does not trigger verify” and for “0x9041/0x9042 do not touch
menu control state”; **UNKNOWN** for the runtime transfer→verify trigger.

---

### Link 6 — the end verdict

**The system write lane EXISTS structurally, with exact preconditions; it is
create-if-absent / append-only and cannot replace an existing staged file.**

| Layer | Finding | Grade |
|---|---|---|
| Host sequence | `0x9040` registers `H:\<name>`; `0x9041`/`0x9042` type-1 packets reach the Linux writer; first chunk triggers `0x5152`, gets the echoed name, builds `/media/diskh/<name>`, `fopen("a")`; completion writes one object, `fclose`s, sends `0x5153(len)` | **PASS** (static) |
| Write semantics | fresh create if absent: **yes**; wholesale replacement of an existing 165 MB file: **no** (append only, no truncate/unlink; `fwrite` return unchecked) | **PASS** |
| Path identity | writer `/media/diskh/<name>` = verifier `H:` → `/media/diskh/<name>` for the same registered `H:` name (both hardcode `diskh`; `0x9040` hardcodes `H:`) | **PASS** (string/namespace); **PROVISIONAL** bridge; **UNKNOWN** server-side medium |
| Bounds | name ≤0x28, path ≤0x28 with truncation check, no extension filter, host size vs media-size probe, 4 MiB per-object buffer with no bounds check, RSA pre-check + post-success truncate | **PASS**; two field semantics PROVISIONAL |
| Independence | `0x9040` does not trigger verify; verify is UI `0xFC000115`; `0x9041/0x9042` do not touch menu control state; mid-transfer `0x9040` leaves lane state stale | **PASS** on the direct questions; **UNKNOWN** runtime bridge |
| Runtime liveness | PTP-IP service up / WiFi AP / pairing / host association | **UNKNOWN** (unchanged from T-136/T-139) |

**What this means for option (B).** As a host-reachable **create/append** lane to
`/media/diskh/<name>`, the lane exists and is the camera's own WiFi staging plumbing. As a
**replacement** of the menu-staged 165 MB `FW_TEMP.DAT`, it does not survive: `fopen("a")`
appends, the new container does not start at offset 0, and the menu flow's own
`vfsFileCopy(D:\FPUPDATE.DAT → H:\FW_TEMP.DAT)` copies the source over that path (byte copy
from offset 0 with a length compare; whether it truncates a longer existing file is not
asserted here — either it overwrites or the copy fails, and in neither case are the
WiFi-written bytes the file the menu flow verifies). A
fresh file is possible only if the target is absent; the WiFi UI verify (`0xFC000115`)
reads the registered name, but it is not triggered by `0x9040` and its upstream transfer
link is unresolved. Independently, any modified container still faces the T-405 RSA-2048
pre-check. The lead/owner maps this to strategy; no exploit is designed or implied here.

**Mechanical risk notes (descriptive).** A power loss after the first chunk leaves a
created but incomplete `/media/diskh/<name>` (the `fopen` precedes the write); a
mid-transfer `0x9040` leaves the old `FILE*`/length/flag and can append to the old path
while a new name is queued. These are properties of the decoded code, not test results.

**Exact preconditions for the lane (static).**

1. The PTP-IP service is up and the host is associated (runtime; T-136/T-139 **UNKNOWN**).
2. The host sends the ThreadX `0x9040` vendor op with a name: `[sb+0xC]==0`,
   `[sb+0x10]==0`; name length at `sb+0x58`, UTF-16LE bytes at `sb+0x59`, ≤ `0x28` chars;
   host-declared size at `sb+0x2c..0x2f` strictly below the `0x405E915C(6,2,&out)` media
   probe. ThreadX registers `H:\<name>` at `state+0x20` and echoes `state+0x23` on `0x5152`.
3. The host sends `0x9041`/`0x9042` type-1 packets. The first chunk triggers Linux's
   `0x5152` request (channel 0), gets the echoed name, builds `/media/diskh/<name>`, and
   `fopen(...,"a")`s it; each object is written when its post-header length reaches
   `ContainerLength − 0xC`, then `fclose`d; `0x5153(len)` goes back to ThreadX.
4. For a fresh create the target path must be absent; if present, the lane **appends**.
5. Any verify is the camera's own OTA service: it reads `/media/diskh/<name>`, applies the
   T-405 RSA-2048 pre-check, and on success truncates the file to `T`. It is triggered by
   the UI event `0xFC000115`, not by `0x9040`; the transfer→UI link is the named UNKNOWN.

---

## 3. Claims

| ID | Claim | Verdict |
|---|---|---|
| T410-C1 | Provenance: slice/AbilityWiFi/preinit/APP hashes; ELF identity and VA models | **PASS** |
| T410-C2 | `0x71A74`: `0x5152` name request (`0x71B04`–`0x71BC8`) precedes `fopen` (`0x71C2C`) and the first payload `memcpy` (`0x71C68`); no call before `0x71B04` | **PASS** |
| T410-C3 | Linux `0x9041` and `0x9042` share one handler → `0x71A74`; ThreadX `0x9041`/`0x9042` are reply-only | **PASS** |
| T410-C4 | Object is written once at `post-header len ≥ ContainerLength−0xC`; `fwrite`+`fclose`+state reset+`0x5153(len)` | **PASS** |
| T410-C5 | `fopen(...,"a")` = `O_CREAT|O_APPEND`; no unlink/truncate in the lane; fresh create yes, replacement no | **PASS** |
| T410-C6 | Writer `/media/diskh/%s` and verifier `H:`→`/media/diskh/%s` are the same path for an `H:` name; the registered name feeds the verify via `0x404869CC`/`0x40583FC0` | **PASS** (string/wiring); IPC bridge **PROVISIONAL** |
| T410-C7 | Bounds: name/path cap, no extension filter, host-size vs media-size probe, 4 MiB object buffer, unchecked `fwrite`, RSA pre-check + post-success truncate | **PASS** (two field semantics PROVISIONAL) |
| T410-C8 | `0x9040` does not trigger verify; verify is UI `0xFC000115`; T-409's `0xFC000131/2` attribution is corrected | **PASS** |
| T410-C9 | `0x9041/0x9042` do not touch menu control state; mid-transfer `0x9040` leaves lane state stale | **PASS** |
| T410-C10 | End verdict: lane exists, append-only; option (B) as replacement does not survive | **PASS** (negative) |

---

## 4. Mutants (byte-level; Failure X116)

All operate on a byte copy fed back through the same check; each makes its **named** check
fail; none is an arithmetic tautology; ranges are push/pop- or branch-verified.

| # | Target | Mutation | Check that fails |
|---|---|---|---|
| M1 | `0x71B50` | `movw #0x5152` → `#0x5153` | L2 name request |
| M2 | `0x165180` | mode `"a"` → `"w"` | L5 mode |
| M3 | `0x71C2C` | retarget `fopen` BL | L5 fopen target |
| M4 | `0x72138` | path buffer `0x1CD4F8` → `0x1CD4F5` | L1 guard |
| M5 | `0x727A0` | memset size `0x100` → `0x200` | N6 |
| M6 | `0x725F0` | opcode `0x9041` → `0x9040` | L9 |
| M7 | `0x71F34` | `cmp len,cl−0xC` → `cmp len,len` | L8 |
| M8 | `0x72030` | retarget `fwrite` BL | L8 |
| M9 | `0x74090` | buffer `0x00400040` → `0x00800040` | B4 |
| M10 | `0x1662B8` | `/media/diskh/%s` → `/media/diskC/%s` | I4 |
| M11 | `0x40579D18` | `add r1,r4,#0x23` → `#0x20` | I2 |
| M12 | `0x404DC4EC` | verify case `0xFC000115` → `0xFC000131` | N2 |
| M13 | `0x4057EC60` | path size `0x28` → `0x24` | B1 |
| M14 | `0x4057EB64` | name cap `0x28` → `0x24` | B1 |
| M15 | `0x4057EC14` | retarget media-size probe BL | B3 |
| M16 | `0x404E06C8` | `0xFC000104` → `0xFC000105` | N4 |
| M17 | `0x40486B24` | retarget verify BL | I3 |
| M18 | `0x4057ED08` | plant literal `0x404DB500` in the `0x9040` case | N1 |
| M19 | `0x405AE068` | retarget menu verify BL | I6 |
| M20 | `0x404024C4` | retarget UI dispatch BL | N7 |
| M21 | `etc/preinit` | `disk=H /media/diskh` → `disk=C /media/diskc` | I5 |

Result: **21/21 caught**; default **37/37 checks PASS**.

---

## 5. Scoped negatives and blind spots

1. **Negatives are scoped.** “No unlink/truncate in the writer” = direct `BL`/`BLX(imm)`
   census over `[0x71A74,0x7213C)`; computed/indirect calls are not covered. “No extension
   filter” = bounded immediate scan of the `0x9040` case; a hand-rolled byte loop with no
   compare against `.`/`D` would not be caught by the chosen scan. “No verify call in the
   `0x9040` case” = direct `BL`/`BLX(imm)` + aligned literal scan **within the case range**;
   an indirect queue post, or a function pointer held in a pool outside the case, would not
   be seen.
2. **Cross-OS ordering.** The `0x5152` request (channel 0) and the raw-packet forward
   (channel 1) are different IPC channels; the static sequence is `0x9040` then `0x9041` on
   one TCP stream, but the inter-OS order is a runtime fact.
3. **Runtime liveness.** Nothing here shows the PTP-IP service, WiFi AP, pairing or host
   association are up on a retail device; unchanged from T-136/T-139.
4. **Server-side identity.** `ampmount` forwards `H` as a server ordinal; the letter→medium
   map is server-side and UNKNOWN (T-125). The update flow's two halves use `H:`
   consistently, which is the operational identity used here.
5. **Field semantics.** `ContainerLength − 0xC`, the media-size probe result, and the
   `TotalSize`/`Offset` fields are named by the code's own log format; their exact
   semantics are not separately proven.
6. **The transfer→verify bridge.** `0x404E0678` is invoked only via a callback slot
   (`0x404AA1C0`); its runtime invocation and the `0xFC000104` state transition were not
   traced. That is the single named missing fact.
7. **Other write edges.** The daemon has `unlink` sites at `0xAB7E4`/`0xAB9A8` (PTP object
   delete code) and a `remove` at `0x83B98`; they were not mapped to `H:\FW_TEMP.DAT` in
   this task and are **not** part of the `0x9041`/`0x9042` lane.

---

## 6. Single best next experiment

**Trace the invocation of the registered callback `0x404E0678` and its `0xFC000104` post**
— i.e. find the slot registration/consumer of `0x404AA1C0` and decide whether the WiFi
`0x9040`/`0x9041`/`0x9042` transfer completion reaches the `0xFC000104` → `0xFC000115` UI
path. That is the one remaining link between "host writes `/media/diskh/FW_TEMP.DAT`" and
"the camera's own OTA verify reads it", and it is bounded: one callback table
(`0x413BD410`), two registration sites (`0x404E7F44`/`0x404E7F58`, `0x404E8084`/`0x404E8098`),
and the `0xFC000104`/`0xFC000115` UI cases. It stays offline and in-slice. If the lead only
needs the write lane, it is answered here: **create-if-absent/append, not replacement**.

---

## 7. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-410-linux-write-lane.md` |
| Assertions (37 checks, 21 mutants) | `scripts/disassembly/t410_linux_write_lane.py` (SHA-256 `2dcaa842…`) |

No firmware bytes were committed; the rootfs tree was read only; nothing was executed;
no Linear/Notion writes. The lead owns canonical grades and the Linear record.
