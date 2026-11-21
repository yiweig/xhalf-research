# T-139 — What fills the `%s` in `/media/diskh/%s` (AbilityWiFi PTP-IP write edge)

**Task:** T-139 (disassembly analyst; T-138 runs concurrently on a disjoint question).
**Question:** on the validated PTP-IP write edge (F60 / XHF-260), what fills the `%s` in
`snprintf(dst, 0x100, "/media/diskh/%s", buf+4)` — a host-supplied PTP object name, or an
RTOS-chosen value?

**Status:** **PASS-rtos-selected** (the task's *PASS-rtos-fixed* branch, with one clause
explicitly **not** claimed). The Linux side neither derives the name from, nor forwards any
part of, the received packet into the request that produces it. The request is
`{cmd 0x5152, len 4, payload 0x00000000}` on dual-OS channel 0; the name arrives in the
reply at `reply+0x1C`. The peer is ThreadX (Linux-side evidence: `libdualosipc.so.1`,
`…ConnectToThreadxTunnelServer`). **Host-influence is therefore not "impossible" — it is
confined to the far side of the T-056 boundary**, because the same daemon forwards the raw
received packet to that peer on a *different* channel (cmd 1). That residual question is a
ThreadX question and stays STOP-gated.

Scope: `AbilityWiFi` from the approved 2.00 SquashFS slice only. No APP/UPD bytes, no device,
no network, no emulation. The extracted rootfs and `libdualosipc.so.1` stayed in the approved
temp directory and are **not** committed.

---

## 0. Reproduction

```sh
python3 scripts/disassembly/t139_ptpip_name_origin.py     # 163 assertions, exit 0
```

The script fails closed on the SquashFS slice SHA-256/size **and** the extracted
`AbilityWiFi` SHA-256/size (and, in section L, on `libdualosipc.so.1`) before decoding a
single instruction. Two consecutive runs produce byte-identical output.

Unpack (approved input only, outside the repo):

```sh
unsquashfs -no-xattrs -no-progress \
  -d /private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/abilitywifi-t139/rootfs \
  firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin
```

Tools: Python 3.14.6 (Clang 21.0.0), `unsquashfs 4.7.5`, Capstone 5.0.7 (used only for the
exploratory listing; **no assertion depends on Capstone**). Every asserted fact is decoded
from the raw little-endian instruction word with the explicit masks in the script. The ELF
section/PLT reader (`scripts/disassembly/t136_lib.py::Image`) is reused from T-136/T-137 with
its hard-coded path/hash gate bypassed in favour of the T-139 gate.

---

## 1. Provenance — PASS

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT` (SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`) |
| SquashFS slice | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin`, `[0x86C3D20, 0x8FD2820)` of the container, **9,497,344 B** |
| Slice SHA-256 | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` (**recomputed**) |
| `AbilityWiFi` | `…/abilitywifi-t139/rootfs/usr/sbin/AbilityWiFi`, **1,718,936 B**, SHA-256 `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` (**recomputed**) |
| `libdualosipc.so.1` | `…/abilitywifi-t139/rootfs/usr/lib/libdualosipc.so.1`, **34,620 B**, SHA-256 `27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa` (**recomputed**) |
| ELF identity | ELF32 LSB, `EM_ARM`, `ET_EXEC`, entry `0x163EC`, EABI5, stripped |
| Address model | first `PT_LOAD` = file offset `0`, vaddr `0x10000` ⇒ **file offset = VA − 0x10000** (asserted, not assumed) |
| Sections | `.plt [0x1597C, 0x163C8)`; `.text [0x163C8, 0x14B344)` (1,265,532 B); `.rodata [0x14B358, +0x51367)`; `.bss [0x1C3548, 0x1D2FBC)` |

All globals discussed below (`0x1CD4F0`, `0x1CD4F8`, `0x1CD5F8`, `0x1CD5FC`, `0x1CD610`,
`0x1CD620`, `0x1CD638`, `0x1CD640`, `0x1D0E5C`, `0x1D0E80`, `0x1D0E88`, `0x1D0EAC`,
`0x1D2EAC`, `0x1D2EB4`) are in `.bss` — zero at load (asserted), which matters for the
"filename not yet chosen" guard in §3.

Key file offsets for a different tool: `0x710D0→0x610D0`, `0x713D0→0x613D0`,
`0x7197C→0x6197C`, `0x71A74→0x61A74`, `0x72218→0x62218`, `0x72640→0x62640`,
`0x729C8→0x629C8`, `0x5E47C→0x4E47C`.

---

## 2. The IPC wrapper `0x710D0` — the framing (question b, first half)

`0x710D0` (`[0x710D0, 0x713D0)`) is tagged `"NetworkLinux_IPC_PTPTunnelToThreadX"`
(`0x165A0C`, DETECTED). Signature as used: `f(req*, rep*, int ch_index)`.

It builds one message in the **shared-memory request buffer** and performs one synchronous
transaction. The message is assembled by three copies:

| Site | Instruction | Effect |
|---|---|---|
| `0x711CC`–`0x711DC` | `ldr r3,[fp,#-8]; mov r0,r3; ldr r1,[fp,#-0x28]=req; mov r2,#0xC; bl memcpy` | `sendbuf[0x00..0x0C) = *req` (12-byte request descriptor) |
| `0x711E0`–`0x711F4` | `ldr r3,[fp,#-8]; add r3,#0x10; … ldr r1,[fp,#-0x2c]=rep; mov r2,#0x18; bl memcpy` | `sendbuf[0x10..0x28) = *rep` (24-byte reply descriptor) |
| `0x71208`–`0x7123C` | gate `req[1]!=0 && req[2]!=0`, then `memcpy(sendbuf+0x28, req[2], req[1])` | inline payload |
| `0x71240`–`0x7124C` | `len = req[1] + 0x28` | message length |

Then `DualosIpc_ChannelSend(channel_handle, sendbuf, len, &out_ptr, &out_len, 0)`
(`0x71278` → wrapper `0x5E47C` → the only call site of the import at `0x5E5E4`), and the
reply is spliced back:

| Site | Instruction | Effect |
|---|---|---|
| `0x71344`–`0x7134C` | `ldr r3,[fp,#-0x24]` (the channel's `out_ptr`) | reply block pointer |
| `0x71350`–`0x71358` | `ldrd r2,r3,[reply]; strd r2,r3,[rep]` | `rep[0],rep[1] = reply[0],reply[4]` (status words) |
| `0x7135C`–`0x71368` | `ldr r2,[reply,#0xc]; str r2,[rep,#0xc]` | `rep[0xC] = reply[0xC]` |
| `0x7136C`–`0x71378` | `ldr r3,[rep,#8]; cmp r3,#0; beq` | copy is gated on `rep[8] != 0` |
| `0x7137C`–`0x713A0` | `ldr r1,[rep,#0x10]; ldr r3,[fp,#-0x24]=reply; add r2,r3,#0x18; ldr r3,[rep,#8]; bl memcpy` | **`memcpy(rep[0x10], reply_ptr + 0x18, rep[8])`** |

So the wire message layout is (offset : meaning):

```
+0x00 req[0]        command id (caller-chosen)
+0x04 req[1]        payload length
+0x08 req[2]        payload pointer (caller-local; copied verbatim)
+0x0C –             untouched (zero, because the SHM request buffer is memset first)
+0x10 rep[0]  }    +0x14 rep[1]  }  reply descriptor, copied verbatim (24 B)
+0x18 rep[2]  }     +0x1C rep[3]  }  reply capacity (bytes)
+0x20 rep[4]  }     +0x24 rep[5]  }  reply destination pointer (caller-local)
+0x28 …             inline payload (req[1] bytes)
length = req[1] + 0x28
```

Two mechanical notes:

- the pointer fields are copied as raw virtual addresses; the reply side does **not** use
  them — the reply pointer/length come back through `DualosIpc_ChannelSend`'s `out_ptr` /
  `out_len` parameters (`0x71260`–`0x71278`, `0x5E678`–`0x5E68C`);
- the copy length is the **caller's capacity** `rep[8]`, not the peer's actual reply length
  (`out_len`, checked non-zero at `0x712DC`–`0x712E8` but otherwise unused). A shorter reply
  is therefore zero-padded by the caller's pre-call `memset`; a reply that fills the whole
  capacity without a NUL would not be terminated. The latter is an observation, not a claim.

**Link grade:** DIRECT (instructions, operands and the single call site are asserted).

---

## 3. The name request in `0x71A74` and the `%s` splice

`0x71A74` (`[0x71A74, 0x7213C)`) writes the received PTP-IP chunks to `/media/diskh/<name>`.
The path is built **once**, only when `0x1CD4F8` is still empty (`0x71B04`–`0x71B10`):

| Site | Instruction | Effect |
|---|---|---|
| `0x71B14` | `WirelessUtility_LinuxSingleSysCallCore("mountdisk start diskh", 0, 0, "")` | mount is requested first (`0x16513C`, DETECTED) |
| `0x71B30`–`0x71B34` | `mov r3,#0; str r3,[fp,#-0x38]` | local payload word = **0** |
| `0x71B38`–`0x71B4C` | `memset(fp-0xC4, 0, 0x84)` | reply buffer, zeroed, 132 B |
| `0x71B50`–`0x71B64` | `movw r3,#0x5152; str r3,[fp,#-0x18]` / `mov r3,#4 …` / `sub r3,fp,#0x38; str` | **`req = {0x5152, 4, &zero_word}`** |
| `0x71B68`–`0x71B88` | `strd {1,0}` / `0x84`→`fp-0x2c` / `0x84`→`fp-0x28` / `&fp-0xC4`→`fp-0x24` | `rep = {1, 0, 0x84, 0x84, &reply_buf, 0}` |
| `0x71B8C`–`0x71BA0` | `r0=&req; r1=&rep; r2=0; bl 0x710D0` | send on **channel 0** |
| `0x71BA4`–`0x71BAC` | `ldrd r2,r3,[fp,#-0x34]; orrs; bne` | proceed only if the two status words are both 0 |
| `0x71BB0`–`0x71BC8` | `sub r3,fp,#0xC4; add r3,r3,#4; snprintf(0x1CD4F8, 0x100, "/media/diskh/%s", r3)` | the `%s` is **reply_buffer + 4** |
| `0x71C2C` | `fopen(0x1CD4F8, "a")` | the composed path |

**Instruction-accurate correction of a near-miss.** `0x71B50` is `movw r3,#0x5152` with **no
`movt`** — the command id is the 16-bit constant `0x5152`, *not* `0x165152`. Reading the
`movw` as half of a `movw/movt` pair (as the pool-assisted listing makes tempting) would have
turned a numeric command into a false `.rodata` pointer. The script asserts both the raw
`movw` decode and the absence of a `movt` at `0x71B54`.

The exact message sent for the name (44 bytes), as constructed:

```
+0x00  00 52 51 00   cmd 0x5152
+0x04  04 00 00 00   arg length 4
+0x08  <stack ptr>   arg pointer (local; meaningless to the peer)
+0x0C  00 00 00 00   (zeroed SHM slack)
+0x10  01 00 00 00   reply descriptor: 1
+0x14  00 00 00 00
+0x18  84 00 00 00   reply capacity 0x84
+0x1C  84 00 00 00   reply capacity 0x84
+0x20  <stack ptr>   local reply destination
+0x24  00 00 00 00
+0x28  00 00 00 00   payload = the single 32-bit argument, value 0
```

**Which reply field becomes `%s`:** `memcpy` at `0x713A0` copies `reply_ptr + 0x18` (0x84 B)
into `fp-0xC4`; `%s` reads `fp-0xC0` = `reply[0x1C]`. So the filename string is the reply's
byte offset `0x1C` onward; the four bytes at `reply[0x18]` are skipped (consistent with a
type/length prefix, unproven).

**Name lifecycle:** `0x1CD4F8` is `.bss` (empty at load), the guard at `0x71B04` skips the
request once a name exists, and opcode `0x9040` (`0x72798`–`0x727A4`) `memset`s it back to
zero — i.e. the protocol has an explicit "start a new file" action that forces a fresh name.
One name request per written object, not per chunk.

The two `0x5153` messages in the same function are different: `0x71D8C` sends a 4-byte 0 and
`0x720D4` sends `[0x1CD610] - 0xC` (a **host-derived length** parsed from the packet header,
§4), both with `rep[4] = 0` (no reply copy). So the command space *does* carry host data —
just not for the name.

**Link grade:** DIRECT.

---

## 4. Question (a) — what is actually in `0x72640`–`0x729C8`

This range is **not** an object-info/name handler. It is the tail of the receive callback
`0x72218` (`[0x72218, 0x729DC)`), specifically the opcode dispatch and its per-opcode blocks.
The complete BL census of `[0x72640, 0x729C8)` is:

| Target | Sites | Meaning |
|---|---|---|
| `WirelessUtility_PrintCore` | 10 | logging only |
| `memcpy` | 6 | see below |
| `memset` | 1 | filename reset (opcode `0x9040`) |
| `gettimeofday` | 1 | opcode `0x101B` timing log |
| `WirelessUtility_ThreadSleepMS` | 1 | opcode class `0xFFFF` |
| `0x71A74` / `0x71748` / `0x7438C` | 1 each | local calls |

**No string function is called anywhere in the range** (asserted negatively against
`strlen/strcpy/strncpy/strcat/strncat/strcmp/strncmp/sscanf/sprintf/memmove`). There is no
field-by-field parsing of a name: the only data movement is bulk copy.

Decoded opcode map (dispatch at `0x725A0`–`0x72648`, `ldrh r3,[pkt+6]` at `0x725E0`):

| Selector | Block | Action |
|---|---|---|
| `0x1016`, `0x9051`, `0x9060`, `0x9804` | `0x7264C`, `0x72690`, `0x726D4`, `0x72718` | `memcpy(0x1D0E88, pkt, len)`; then `*(u16*)(0x1D0E88+4) = 2` |
| `0x9040` | `0x7275C` | same, **plus** `memset(0x1CD4F8, 0, 0x100)` (reset the filename) |
| `0x9041`, `0x9042` | `0x727B0` | `0x71A74(pkt, len)` — the write path |
| `0x101B` | `0x72830` | `gettimeofday` + log |
| classifier == 2 | `0x728A8` | `len = *(u32*)pkt - 0xC`; `memcpy(0x1D0EAC, pkt+0xC, len)`; `[0x1D0E80] = len + 0x24`; `[0x1D2EB4] = 0x1D0E88` (whole-packet staging with the payload at `+0x24`) |
| classifier == `0xFFFF` | `0x7293C` | `0x71748(0xE301)` + 2000 ms sleep |
| state == 3 | `0x724EC`–`0x72508` | `0x71A74(pkt, len)` |

The classifier `0x7438C` returns `(byte[5] << 8) | byte[4]` (`0x743A0`–`0x743BC`), and
`0x743D8` returns the little-endian `u32` at `pkt+4`.

**The staged payload at `0x1D0EAC` is written and then discarded**: it has exactly two
references in the whole image — the staging `memcpy` (`0x728F8`) and a `memset`
(`0x72E40`). A reference census over `movw/movt` pairs **and** literal-pool words was used;
the blind spot is a base-register-derived address, and the only `add #0x24` in the whole
`[0x72640, 0x73C64)` region is the *length* computation at `0x72914`, not a pointer.

**Verdict for (a):** PASS — the range contains whole-packet and payload copies, a filename
*reset*, and the dispatch to the writer, but **no name parsing and no name construction**.

---

## 5. Question (b) — what the request contains, and which reply field is spliced

Answered in §2/§3 and asserted:

- the name request to the ThreadX peer is `{cmd 0x5152, len 4, payload 0x00000000}` plus a
  reply descriptor `{1, 0, 0x84, 0x84, &local_buffer, 0}` on **channel index 0**;
- the spliced field is `reply_ptr + 0x18`, length `0x84`, destination `&fp-0xC4`
  (`0x7137C`–`0x713A0`);
- `%s` = `fp-0xC0` = `reply[0x1C]` (`0x71BB0`/`0x71BB4`).

There is no path by which any byte of `pkt`/`len` reaches this request: between the start of
the name block (`0x71B04`) and the call (`0x71BA0`) **no instruction accesses `[fp-0xC8]` (the
packet pointer) or `[fp-0xCC]` (the length)** — asserted by decoding every instruction in the
range. The payload word at `fp-0x38` is set to 0 at `0x71B30` and never written again.

**Link grade:** DIRECT for the framing; the payload content is a constant, not data flow.

---

## 6. Question (c) — Linux-side provenance of the reply field

Three independent Linux-side facts:

1. **The peer is ThreadX.** `AbilityWiFi` `DT_NEEDED` includes `libdualosipc.so.1`, which
   exports `DualosIpc_ChannelSend`, `DualosIpc_GetRequestShmBuffer`,
   `DualosIpc_ChannelInit/Connect`, `DualosTunnel_Phy2VirtMmap` and
   `DualOsTunnel_Linux_ConnectToThreadxTunnelServer`, and imports `ipcMsgSend`, `ipcResRecv`,
   `ipcResSend`, `ipcSharememMap` from `libipc_core.so`. Its own log strings say
   `"Waitting for ConnectToThreadx Done, 10ms..."` and `"Msg(%d,%d) return timeout, drop"`.
   The channel names built by `0x713D0` are `"RTOS PTPIP IPC channel_%d"` (`0x165090` +
   `"%s_%d"`), two channels. This is a **block-mode request/response** to the other OS.
2. **The reply is supplied by that peer.** The reply pointer/length are returned by
   `DualosIpc_ChannelSend` (`0x5E47C`, out-params at `0x5E678`–`0x5E68C`); the Linux side
   only copies out of it. Nothing on the Linux side writes `reply+0x18`.
3. **The host's bytes do reach the peer — on a different channel.** `0x7197C`
   (`PTPIP_Data_OSIPC_SendMessage`, tag `0x165A88`) sends `{cmd 1, len, ptr}` on **channel 1**
   and takes a 0x29-byte reply; its three call sites (`0x72E14`, `0x733C0`, `0x73688`) pass
   `ptr = [0x1D2EB4]` and `len = [0x1D0E80]`, which `0x72218` fills with the **received packet
   pointer and length** (`0x725BC`–`0x725D4`). So the RTOS parses the raw PTP-IP stream
   itself.

Therefore, on Linux-side evidence:

- the destination **name** is *chosen by the peer* in reply to a fixed command with a
  constant (zero) argument;
- the Linux side contributes **no** host-derived bytes to that request;
- the peer **does** receive the session's raw packets, so a peer-side cache of a
  host-supplied object name is *possible*. That derivation is entirely inside ThreadX and
  cannot be settled from this side (T-056 STOP).

**Verdict for (c):** PASS (RTOS-selected), with the residual host-influence question
explicitly relocated to the ThreadX boundary rather than resolved.

---

## 7. Destination-name chain with link grades

| # | Link | Grade | Evidence |
|---|---|---|---|
| L1 | host TCP bytes → receive callback `0x72218` | **DIRECT** (reused from F60/T-137; not re-derived) | `conn+0x34` → `blx` (T-136 §3.1) |
| L2 | `0x72218` → `0x71A74` (state 3 @ `0x72508`, opcodes `0x9041/0x9042` @ `0x727DC`) | **DIRECT** | asserted branch targets |
| L3 | `0x71A74` → `snprintf(…, "/media/diskh/%s", buf+4)` | **DIRECT** | `0x71BB0`–`0x71BC8`, fmt bytes at `0x165154` |
| L4 | `buf+4` ← `reply+0x18+4` | **DIRECT** | `0x7137C`–`0x713A0`, operands asserted |
| L5 | `reply` ← peer reply block | **INDIRECT-RESOLVED** at the Linux boundary (channel handle from `0x1CD638[0]`, cmd `0x5152`, out-param pointer) | §2, §6 |
| L6 | contents of `reply[0x1C…]` | **UNKNOWN** — ThreadX, T-056 STOP | — |
| L7 | any host byte → the `0x5152` request | **ABSENT** (proved negative over the name block) | §5 |

The chain therefore terminates at a **named boundary** with a **known request content**,
which is the strongest statement available from this side.

**Effect on F60's named UNKNOWN.** F60 recorded "`%s` host influence: UNKNOWN". That splits
into two now-separated statements: the Linux-side link is a **demonstrated negative** (no host
byte enters the name request; the name is not Linux-derived), and the ThreadX-side link
remains **UNKNOWN** but is now bounded to a single command (`0x5152`) with a known constant
argument. Nothing about the *end-to-end* host-influence question is promoted.

---

## 8. Claims

| Claim | Verdict |
|---|---|
| **T139-C1** Provenance: slice + `AbilityWiFi` + `libdualosipc.so.1` hashes/sizes, ELF identity, VA−0x10000 model, `.bss` globals | **PASS** |
| **T139-C2** `0x710D0` framing: 12-byte request descriptor + 24-byte reply descriptor + inline payload at `+0x28`, length `req[1]+0x28` | **PASS** |
| **T139-C3** Reply splice is `memcpy(rep[0x10], reply_ptr+0x18, rep[8])`; copy length is the caller capacity, not the peer's length | **PASS** |
| **T139-C4** The name request is channel 0, **cmd `0x5152`** (16-bit, no `movt`), len 4, payload `0x00000000` | **PASS** |
| **T139-C5** `%s` = `reply[0x1C]`; the composed path lands in a separate 0x100-byte BSS buffer `0x1CD4F8` | **PASS** |
| **T139-C6** Question (a): `[0x72640,0x729C8)` contains no name parsing — only bulk copies, a filename reset, and the dispatch to `0x71A74` | **PASS** (the "object-info handler" framing is corrected) |
| **T139-C7** Question (b): the payload of the `0x5152` request is a zeroed stack constant; no read of `pkt`/`len` occurs in `[0x71B04,0x71BA0)` | **PASS** |
| **T139-C8** Question (c): the peer is ThreadX (Linux-side evidence) and supplies the reply block | **PASS** |
| **T139-C9** The raw received packet **is** forwarded to that peer, on channel 1, cmd 1, with the receive pointer/length | **PASS** |
| **T139-C10** *Hypothesis H-host:* the destination name is derived from a received packet field on the Linux side | **FAIL** (positively contradicted: §3, §5) |
| **T139-C11** Overall: `%s` origin = RTOS-selected; Linux-side host data does not reach it | **PASS-rtos-selected** |
| **T139-C12** Correction: the daemon compares **little-endian** halfwords/words (`ldrh [pkt+6]`, `(b5<<8)|b4`, LE `u32` at `pkt+4`), so T-136 §3.2's "big-endian" characterization is not supported by these loads | **PASS** (mechanical, bounded; does not alter F60's code-level wiring) |

---

## 9. Scoped negatives, corrections, blind spots

**Negatives (scoped to what was searched):**

1. *No host byte reaches the `0x5152` request* — proved over `[0x71B04, 0x71BA0)` by decoding
   every instruction (no access to `fp-0xC8`/`fp-0xCC`), plus the constant payload word.
   Blind spots: a host-derived value stored into a **global** and read back inside the block
   (none exists — the block touches only locals and no global except `0x1CD4F8`).
2. *No name parsing in `[0x72640,0x729C8)`* — proved by a BL census with an allow-list and an
   explicit "no string import" check. Blind spot: a hand-rolled byte loop would not call a
   string import; the per-opcode blocks here contain none (each is a log + one `memcpy`).
3. *`0x1D0EAC` (the staged PTP payload) is never forwarded* — reference census over
   `movw/movt` pairs **and** literal pools found exactly two references (write + `memset`).
   Blind spot: base-register-derived addresses; the only `add #0x24` in the region is the
   length computation at `0x72914`.

**Correction (mechanical, for the lead/validator — not a re-derivation of F60):**
T-136 §3.2 states the packet `type` at `+4..5` and `opcode` at `+6..7` are big-endian and
cites `ldrh r3,[r3,#6]`. `ldrh` is a **native little-endian** load, the classifier computes
`(byte[5] << 8) | byte[4]`, and `0x743D8` returns a LE `u32`. The dispatch therefore compares
`0x9041` against `41 90` in memory. F60's *code-level* wiring is unaffected (the comparison is
against the loaded value either way), but a wire-format note or a lab capture must not assume
big-endian fields on this path.

**Blind spots of this task:**

- the reply contents, the semantics of command `0x5152`/`0x5153`, and whether the peer caches
  a host-supplied object name are all ThreadX-side (T-056 STOP);
- `DualosIpc_ChannelSend` and the `libipc_core.so` transport were not disassembled; only the
  library's exported/imported symbol names and log strings were used (as evidence, not as
  proof of behaviour);
- the `LDRD/STRD` direction is taken from Capstone 5.0.7 and from the data flow, which is the
  only coherent reading (load from the reply, store into the descriptor); the nibble
  convention is documented in the script rather than asserted from an external opcode table;
- function boundaries are heuristic for the *unnamed* helpers, but every function used in a
  claim is bounded by a `push {fp,lr}` prologue and an exact BL target;
- `0x71A74` is described by address; nearby strings (`Network_TCPServer_PartialData_Process`
  etc.) are DETECTED context and are **not** used as evidence of purpose.

---

## 10. Explicit non-implications

- Does **not** show the PTP-IP service is enabled at runtime, that the peer completes the
  write, or that anything persists (unchanged from T-136/F60).
- Does **not** show the name is *fixed* or counter-based. "RTOS-selected" ≠ "template": the
  peer may well echo a name it received earlier; disproving that requires ThreadX bytes.
- Does **not** claim the name is safe, bounded, or non-traversable. The Linux side copies it
  verbatim into `/media/diskh/` with no sanitisation visible here.
- Does **not** analyse the `0x5153` argument's use on the peer side, nor the `0xE100`/`0xE301`
  commands beyond noting they carry no name.
- Does **not** re-derive or extend F60; L1 is reused from the validated report.

---

## 11. Single best next experiment

**Given the T-056 STOP, the highest-value Linux-side follow-up is to bound the `%s` buffer
semantics rather than the peer**: instrument nothing, but statically prove whether a
peer-returned name of exactly 132 bytes without a NUL makes `snprintf` read past `fp-0xC4`
into adjacent frame slots — i.e. determine the real maximum length the peer can return
(`rep[0xC]`) versus the capacity used for the copy (`rep[8] = 0x84`) and whether any other
frame slot lies between `fp-0xC4` and `fp` that the subsequent `fopen` path uses. That would
convert "an RTOS-chosen string is written to disk" into "an RTOS-chosen string of known
maximum length is written to disk", which is the quantity a later lab capture or an owner
risk decision actually needs.

Only if ThreadX analysis is ever unblocked: resolve command `0x5152` in the RTOS PTP-IP
handler and check whether its reply name comes from a stored `SendObjectInfo` filename.
Until then, do not spend further effort on the Linux side of this link — it is closed.

---

## 12. Artifacts

- `scripts/disassembly/t139_ptpip_name_origin.py` — 163 assertions (provenance, IPC framing,
  name request, `%s` splice, opcode-dispatch negatives, data-channel forwarding, library
  peer evidence). Deterministic; fails closed on four hashes; no writes.
- No other files written. The extracted rootfs, `libdualosipc.so.1` and firmware bytes remain
  in the approved temp directory and are not committed. No Linear/Notion writes.
