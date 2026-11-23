# T-198 — the `0x401` producer trace: who can deliver message ID `0x401` to `0x4038DDB0`?

**Task:** T-198 (Linear `XHF-353`). **Agent:** `disassembly-analyst`. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear `XHF-13`); offline,
read-only static analysis. No device, hardware, network, emulation, firmware execution, or writes
under `firmware/`. **The UPD slice was not opened.** No T-196 / T-199 file was read or written.
Nothing here is promoted — the lead owns canonical grades.

**Question (one, falsifiable).** T-197 (sealed @ `fa852f9`) proved that message ID `0x401` installs
the caller's `r1` into `[S2+0x20]` (`0x4038E18C`), and that the slot is `blx`-called at
`0x4038DD6C`. **No direct caller of the 53 delivers `0x401`.** Resolve the producer class:
(a) every indirect/computed way to reach the dispatcher; (b) every IPC/peer/other-image interface
that could carry a `0x401` message; (c) classify each candidate producer; (d) apply the fork.

---

## 0. Outcome

**(a)–(c) PASS. (d) Verdict: `PASS-all-static` — empty-producer variant.**

| Result | Value |
|---|---|
| In-image producers of message `0x401` | **0** |
| Direct `B`/`BL`/`BLX(imm)` sites to `0x4038DDB0` | **53** (T-195 reproduced) |
| Branches from *outside* into any **interior** address of the dispatcher | **0** (new; closes T-195's non-leader-entry blind spot for this extent) |
| Entries to the `0x401` case block `0x4038E184` | **1** — the internal `0x4038DEE4` (the `0x401` compare) |
| Target-construction forms that materialise an in-extent address | **0 of 9 forms tested** (each with a positive control) |
| Indirect-transfer sites whose resolved target lands in the extent | **0** of 42,192 indirect sites (3,322 resolved to in-image constants as a control) |
| IPC/peer interfaces that can transfer control to the dispatcher | **0** (tunnel callee is a fixed object slot; named channels are data-only; the doorbell is write-only) |
| Held peer components that reference the dispatcher address | **0** (Linux zImage decompressed; SquashFS raw) |
| Fork verdict | **PASS-all-static** — the composed indirect call is **not host-composable**; stronger, the `0x401` case is statically unreachable from every held-image path |

**The disposition.** The `S2+0x20` composed indirect call is real at code level (T-197), but no held
artifact can install it: the case is reachable only by a call to `0x4038DDB0` with `r0 == 0x401`,
the dispatcher's address is never materialised anywhere in the APP slice, and every peer-facing lane
carries *data* (never a callee) into fixed handlers. The primitive is therefore **internal-only and
currently producer-less**; it is **not** a new host-composable primitive class. The named residual is
an unheld image invoking this exact code address (INCONCLUSIVE for that class; interface named in §8).

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT` |
| Size / VA range | 14,910,464 B (`0xE38400`); `[0x40000000,0x40E38400)` under the **PROVISIONAL** mapping |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-hashed by the script; hard exit on mismatch |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (re-hashed; 27,683 records; 38.5 % coverage — orientation only) |
| Peer component 1 | `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin`, SHA-256 `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118`, 2,084,976 B; gzip stream `[0x3193,0x1FD037)` decompressed **in memory** to 3,486,368 B (sha256 `d3e1cfb1fb3810fa…`) |
| Peer component 2 | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin`, SHA-256 `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113`, 9,497,344 B (raw scan only) |
| Tools | Python 3.14.6; Capstone 5.0.7 (cross-check of the 8 cited mnemonics only); `scripts/analysis/xhalf.py` (hash-pinned slice/index); task script `scripts/disassembly/t198_id401_producer_trace.py` (own A32 masks: B/BL/BLX-imm, LDR-literal, MOVW/MOVT, MOV/MVN imm, ADD/SUB imm, ADR, BLX/BX-reg, ADD-pc switch) |
| Command | `python3 scripts/disassembly/t198_id401_producer_trace.py` → **36 PASS, 0 FAIL, exit 0**; two runs byte-identical |
| REA / Ghidra | Not used: the Ghidra provider is unconfigured (T-157/160/164/180/185/186/190). Bounded A32 decoding with independent raw-word masks, cross-checked against Capstone, is sufficient and is the documented limitation. |
| Cited (validated) context | T-197 @ `fa852f9` (the `0x401` case; S2+0x20 chain; consumer path); T-195 @ `fda11ff` (53-site census, ID histogram, resolver); T-174 @ `97b6429` (peer doorbell/mailboxes); T-194 @ `699ed20` (31-name IPC registry); F63 (EUC lane reaches the shell, validated T-167 @ `f1558b7`); F72 (`rtcreg` shell row is host-composable, validated T-193 @ `6a024d0`); Failure F57 (set-B10 corrections). Every word a claim relies on is re-derived by the script; the ID histogram is cited, not re-derived. |

**Address convention.** The APP slice is `[0x8FE3D20,0x9E1C120)` of `FPUPDATE.DAT`. Within it,
`VA = 0x40000000 + slice_offset` (`xhalf.VA_BASE`, **PROVISIONAL**; the physical load address is
UNKNOWN), and the **container offset** is `0x8FE3D20 + slice_offset`. Every range is
**end-exclusive** `[start,end)`. `S2 = 0x4138E5C4` lies beyond the slice end `0x40E38400`, so it is
a RAM structure.

| Region | VA range | Slice offset | Container range |
|---|---|---|---|
| Dispatcher | `[0x4038DDB0,0x4038E204)` | `[0x38DDB0,0x38E204)` | `[0x9371AD0,0x9371F24)` |
| `S2+0x20` consumer | `[0x4038DC10,0x4038DDAC)` | `[0x38DC10,0x38DDAC)` | `[0x9371930,0x9371ACC)` |
| Dual-OS tunnel server | `[0x4064460C,0x40644A98)` | `[0x64460C,0x644A98)` | `[0x962832C,0x96287B8)` |
| Shell command engine | `[0x401EED00,0x401F0000)` | `[0x1EED00,0x1F0000)` | `[0x91D2A20,0x91D3D20)` |
| Test-command table | `[0x40DFC0D0,0x40DFC250)` | `[0xDFC0D0,0xDFC250)` | `[0x9DDFDF0,0x9DDFF70)` |
| `usb` row handler | `[0x4031D700,0x4031DCA8)` | `[0x31D700,0x31DCA8)` | `[0x9301420,0x93019C8)` |
| Registration stub | `0x4031D35C` | `0x31D35C` | `0x930107C` |
| Command-list append | `0x401EFC18` | `0x1EFC18` | `0x91D3938` |
| Named-channel receive | `[0x40022E60,0x40023054)` | `[0x22E60,0x23054)` | `[0x9006B80,0x9006D74)` |

Instruction anchors (container offsets): `0x4038DED8`→`0x9371BF8`; `0x4038DEE4`→`0x9371C04`;
`0x4038E184`→`0x9371EA4`; `0x4038E18C`→`0x9371EAC`; `0x4038E208`→`0x9371F28`;
`0x406449C8`→`0x96286E8`; `0x406449E0`→`0x9628700`; `0x40022EC8`→`0x9006BE8`;
`0x40022F04`→`0x9006C24`; `0x40DFC1A0`→`0x9DDFEC0`; `0x40D732E8`→`0x9D57008`;
`0x40003EC8`→`0x8FE7BE8`; `0x40003ED0`→`0x8FE7BF0`.

---

## 2. Method

### 2.1 The dispatcher contract (re-derived, then cited)

The prologue saves the caller's `r0..r3`; `0x4038DDB8 ldr r2,[sp,#0x20]` is the message ID and
`0x4038DDC0 add r3,sp,#0x24` is the address of the caller's `r1` slot (T-197/T-195 mechanics,
re-read here). The `0x401` case is:

```
0x4038DED8  E3001401  movw r1,#0x401
0x4038DEDC  E1520001  cmp  r2,r1
0x4038DEE0  1A0000C3  bne  0x4038E1F4
0x4038DEE4  EA0000A6  b    0x4038E184
0x4038E184  E5932000  ldr  r2,[r3]          ; caller r1
0x4038E188  E59F3078  ldr  r3,[pc,#0x78]    ; pool 0x4038E208 = 0x4138E5C4 (S2)
0x4038E18C  E5832020  str  r2,[r3,#0x20]    ; S2+0x20 = caller r1
```

The consumer `[0x4038DC10,0x4038DDAC)` loads `[S2+0x20]` at `0x4038DD58`, null-checks it, and
`blx r3` at `0x4038DD6C` with `r0,r1` from the stack and `r2 = &mode` (T-197 §4.1). **Consequence
used throughout:** installing `S2+0x20` requires entry to `0x4038DDB0` with `r0 == 0x401`; nothing
else writes the slot (T-197 N2, re-cited).

### 2.2 (a) The target-construction census — nine forms, each with a control

An indirect/computed caller must materialise the dispatcher's address (or an in-extent address) in a
register, a data word, a pool, a table, or a computed expression. Nine independent forms were
censused over **every aligned word** of the slice:

| Form | What is searched | Control that proves the scan is not vacuous |
|---|---|---|
| F1 raw word | any 32-bit data word in `[0x4038DDB0,0x4038E204)` | the known function-address word `0x405E6688` is found (1×) |
| F2 literal pool | `LDR`-literal (`P=1,W=0,I=0,L=1,Rn=PC`, both `U`) whose pool word is in the extent | the same census finds `0x405E6688`'s pool word |
| F3 MOVW/MOVT | adjacent pairs, both orders, same `Rd`, `imm16 = imm4:imm12` | 50,166 MOVW/MOVT words were decoded |
| F4 ADR | `ADD/SUB Rd,PC,#rotimm` with the rotated immediate decoded | landing computations are performed for every ADR |
| F5 offset table | data word `== VA − 0x40000000`; halfword `0xDDB0` anywhere | all 21 halfword hits are located and containment-checked |
| F6 base+offset | every `ADD/SUB Rd,Rn,#imm` with `Rn` resolved by a bounded backward constant walk | 17,251 resolvable sites; **5,711 land inside the image** |
| F7 indirect targets | every `BLX rN` / `BX rN` (`rN≠lr`) with `rN` resolved by the same walk | **3,322 resolve to in-image constants** (real call targets) |
| F8 PC switch | `ADD pc,pc,Rm{,lsl#2}` and indexed `LDR pc` tables | 1 raw match, containment-checked; indexed tables are data words (F1) |
| F9 table+base | every resolved register-`ADD` base × the scaled delta `(0x4038DDB0 − base)` in the data space | 1,185 resolved bases; the 4 plausible bases (0 and three low-VA utilities) are checked at scales 1–16 |

Resolution is deliberately conservative: a register is "known" only if the *nearest prior writer*
is a resolvable constant form; memory loads, returns and unrecognised writers are TOP. It cannot
invent a constant along an unfollowed path; unresolved sites are reported as UNKNOWN.

### 2.3 (b) The interface checks

Each lane was inspected at its instruction words, not by name:

1. **Dual-OS tunnel server** `[0x4064460C,0x40644A98)` — the opcode gate (`0xABCDEF01/11/12/21/FF`),
   the peer-supplied channel index, and the **callee source** (`[r4,#0x1d0]`/`[r4,#0x1d4]`).
2. **Named-channel receive** `ampIpcResRecv` `0x40022E60` — the `strcmp` lookup loop, the `−6`
   not-found return, and its 9 indexed callers.
3. **The 31-name channel registry** — both static tables (62 pointers, 30 distinct texts, `nand`
   duplicated), the 14 in-image `LDR`-literal name sites, and whether their functions host any
   dispatcher call site.
4. **Peer doorbell/mailbox** — `0x40003EBC`'s `(target<<16)|event → [0x10401F00]` write.
5. **Every `0x401` constant in the image** — 31 immediate materialisations and 451 data words,
   with their neighbours.
6. **The host-reachable command surface** — the test-command table, its registration link into the
   shell engine's command list, and the `usb` row handler's dispatcher calls.
7. **The two held peer components** — decompressed zImage (in memory) and raw SquashFS.

### 2.4 Limits (named up front)

The census cannot see: an address computed through an unrecognised arithmetic chain (§2.2's forms
are a superset, not a proof of every possible computation); a target taken from **RAM** written by
another core; code copied to RAM and executed; self-modifying or runtime-patched code; the UPD or
any unheld image; Thumb/other instruction modes (the slice is A32 by validated convention). These
are carried into §8 rather than hidden.

---

## 3. Claim index

| ID | Claim | Verdict |
|---|---|---|
| T198-C0 | Provenance: slice + index hashes, 18 cited words, Capstone cross-check, determinism, exit status | **PASS** |
| T198-C1 | The `0x401` case and the `S2+0x20` chain re-derived (compare, branch, install, consumer `blx`) | **PASS** |
| T198-C2 | The dispatcher has 53 direct entries, **zero** external interior entries, and the `0x401` block is entered only by the `0x401` compare; no site materialises `0x401` into `r0` | **PASS** |
| T198-C3 | Nine target-construction forms, each with a positive control, find **no** in-image materialisation of the dispatcher address or any in-extent address | **PASS** |
| T198-C4 | Interface checks: tunnel callee fixed; named channels data-only; doorbell write-only; the only `0x401` code-pointer neighbour is a USB request-table field; the host-reachable `usb` row calls the consumer but sends only other IDs | **PASS** |
| T198-C5 | Neither held peer component references the dispatcher address (zImage decompressed; SquashFS raw; positive control `0xF1002000` ×5) | **PASS (scoped)** |
| T198-C6 | Per-producer classification table complete; verdict **PASS-all-static (empty-producer variant)**; residual = unheld-image invocation, interface named | **PASS (verdict applied)** |

---

## 4. (a) The target-construction census

### 4.1 Branch entries — the 53, and no others

* **53** `B`/`BL`/`BLX(imm)` sites target `0x4038DDB0` (T-195 reproduced exactly).
* **0** branches from outside the extent target any interior address `(0x4038DDB0,0x4038E204)`.
  This is new and closes T-195's "branch into a window at a non-leader address" blind spot **for
  this extent**: every external entry goes through the prologue and therefore through the ID
  compare. (The dispatch chain itself has 86 internal branches; the `0x401` block is entered by
  exactly one of them, `0x4038DEE4`.)
* **0** of the 53 sites materialises `0x401` into `r0` within its 64-word window. The full ID
  resolution is T-195's CFG work (histogram: `0x300`×18, `0x500`×15, `0x201`×5, `0x501`×4,
  `0x100`×3, `0x105`×2, `0x180`×2, `0x101`/`0x102`/`0x600`/`0x200`×1 each — zero `0x400`, zero
  `0x401`).

### 4.2 Materialisation forms — zero hits

| Form | Result | Note |
|---|---|---|
| F1 raw 32-bit word in extent | **0** | the whole image is scanned word-aligned; a table entry, a jump-table slot, or a pointer literal would appear here |
| F2 `LDR`-literal pool word in extent | **0** | both `U` directions |
| F3 MOVW/MOVT pair into extent | **0** of 50,166 MOVW/MOVT words | adjacent, both orders, same `Rd` |
| F4 ADR into extent | **0** | `ADD/SUB Rd,PC,#rotimm` with the full rotate decode |
| F5 offset form | **0** dwords `== 0x0038DDB0`; 1 dword anywhere in the offset extent (`0x40A143D8 = 0x0038DE7F`, not 4-aligned); 21 halfwords `0xDDB0`, **0 inside an indexed function** | 32-bit relative tables and 16-bit halfword tables are covered |
| F6 `ADD/SUB Rd,Rn,#imm` landing in the extent | **0** | 17,251 resolvable sites, 5,711 land in the image (control) |
| F7 indirect-transfer target register in the extent | **0** | 42,192 `BLX`/`BX` sites; 3,322 resolve to in-image constants (control) |
| F8 `ADD pc,pc,Rm,lsl#2` switch | **0** inside indexed code (1 raw data-region match at `0x408FEC10`) | indexed `LDR pc` tables hold absolute words, covered by F1 |
| F9 table+base (register `ADD`) | **0** scaled deltas | 1,185 resolved bases; 4 plausible (`0`, `0x40004064`, `0x40000B00`, `0x40000C80`); bases above the target and RAM bases are excluded as non-reachable by a non-wrapping `ADD` |

**The closest "near miss" is honest:** F7 resolves 52 indirect targets into
`0x40380000–0x403A0000` — 22 in `0x4038E8xx–0x4038EBxx` and 30 in `0x4039Fxxx`. All are literal-pool
function pointers used by the `0x4032Exxx` and `0x4039Fxxx` modules; **none is in
`[0x4038DDB0,0x4038E204)`**. F5's single in-extent-offset dword (`0x40A143D8 = 0x0038DE7F`) is not
a call target (`w & 3 = 3`; `0x38DE7F + 0x40000000` is not an instruction boundary) and sits in a
data region.

**What this means.** There is no in-image code path that puts the dispatcher's address in a register
or a table. An indirect caller would have to receive the address from **memory written by someone
else** (an external core, a runtime patch, or dynamic code) or from an **argument supplied by
someone else** — neither exists in the held image (the dispatcher is a *callee*, not an exported
entry with an address token), and §5/§6 close the peer lanes.

---

## 5. (b) Interface checks

### 5.1 The dispatcher is a multi-module API — the host surface reaches it, but not with `0x401`

The 53 clients span the image: the shell/test-command handlers (`0x4031D624`/`0x4031DA54`/…,
`0x40684D28`–`0x40684D74`), the UVC extension-unit registration
(`0x406149FC`–`0x40614A6C`, `0x4061B0CC`–`0x4061B140`), the USB mode/status module
(`0x4038E29C`/`0x4038E2EC`/`0x4038E3C4`), and assorted subsystem registrations. That is *why* the
API exists: it is a shared event/registration interface, and half of its ID space
(`0x103/0x104/0x106–0x108/0x202–0x207/0x301–0x304/0x400/0x401/0x700–0x702`) has no client in this
image.

The **host lane** is code-level here and validated elsewhere:

* The diagnostic test-command table `[0x40DFC0D0,0x40DFC250)` holds 16-byte `{name, handler, help, 0}`
  records: `fhelp, fct, frpsz, fsif, fpg, fpllset, fedge, fralign`, then `usbmm, usbsc, usbms,
  usbls, **usb**, usbt`, then `rtcs, rtcg, rtct, **rtcreg**, htmrs, htmre, htmrd, dly` (a zero
  record at `0x40DFC150` separates the two groups).
* The group is appended to a command-group list: `0x4031D35C ldr r0,=0x40DFC0D0;
  b 0x401EFC18`, and `0x401EFC18` passes the current head at `0x40FD1210+4` and the new pointer to
  `0x401EFB90`, storing the return back into the head. The head `0x40FD1210` is referenced only by
  functions in the shell command-engine cluster `[0x401EED00,0x401F0000)`, which contains the
  line/token parser and 4 `strcmp` dispatch sites.
* **F72** (validated T-193) establishes that the `rtcreg` row on this same table is
  **console/EUC-reachable** (host-composable at code level). Therefore the table is on the host
  lane; the `usb` row at `0x40DFC1A0` → handler `0x4031D700` is on it too.
* The `usb` row handler `[0x4031D700,0x4031DCA8)` parses sub-commands (`change`, `UAC`,
  `chargedet`, `h264fps`, `h264size`, `bulkmode`, `bulkauto`, `forceISO`, `singleISO`, …), calls
  the **consumer** `0x4038DC10` at `0x4031D7F4`, and calls the dispatcher at `0x4031DA54` and
  `0x4031DAC0` — **both with ID `0x201`** (T-195). It never sends `0x401`.

So the host lane can *trigger the consumer* (and thus the `blx` at `0x4038DD6C` if the slot is
nonzero), but it cannot **install** the slot: no row sends `0x401`, and no row materialises the
dispatcher address.

### 5.2 The dual-OS tunnel: the peer cannot supply a callee

`[0x4064460C,0x40644A98)` (the tunnel server) validates `word[0]` against the `0xABCDEFxx` family
(`movw/movt` building `0xABCDEF01/11/12/21/FFF` at `0x40644640`–`0x4064466C`), takes `chan_id` from
the peer descriptor, and calls a **fixed object slot**:

```
0x406449B8  ldr   r3,[r4,#0x120]      ; peer word[0]
0x406449C0  cmp   r3,r8               ; == 0xABCDEF11 ?
0x406449C4  ldr   r3,[r4,#0x124]      ; peer channel index
0x406449C8  ldreq ip,[r4,#0x1d0]      ; callee = fixed slot +0x1d0
0x406449D4  ldrne ip,[r4,#0x1d4]      ; or fixed slot +0x1d4
0x406449E0  blx   ip                  ; args: r0 = channel-table[index], r1..r3 = peer words
```

The peer controls the **index/argument**, not the callee. No branch in the server targets the
dispatcher. A `0x401` value in the descriptor is not an opcode (it is not `0xABCDEFxx`) and is
ignored; even as a data word it reaches a fixed handler, which (like every handler) cannot call the
dispatcher with a runtime ID because no such site exists.

### 5.3 The named channels: data-only, and no handler hosts a dispatcher call

`ampIpcResRecv` `0x40022E60` is a name lookup (`strcmp` loop at `0x40022EBC`) returning a
**peer-supplied option word** and a payload pointer; a name not in the registry yields `−6`
(`0x40022F04`). Both 31-name tables contain 62 pointers / 30 distinct texts (`nand` twice); 14
in-image literal loads name a channel. **None of the functions containing those loads hosts any of
the 53 dispatcher call sites.** The channel-side dispatcher clients are the UVC registration pair,
and they use `0x500`/`0x501` only.

The RTC channel is the worked negative already sealed by T-194: the channel is **not created** at
all, so its `ldrls pc` opcode dispatch (bound 5) is statically unreachable — a fortiori not a `0x401`
producer.

### 5.4 The doorbell/mailbox lane is write-only, event-shaped

`0x40003EBC` = `DSB; r3 = 0x10401000; str (target<<16|event),[r3,#0xF00]` — a write-only peer event
lane (T-174), with no code address in its payload. `0x3F001000`/`0x3F001010` are data message
structures. Neither carries a callee.

### 5.5 The `0x401` constants in the image

* **31 immediate materialisations** of `0x401` exist (`MOVW`/`MOV` into `r0`–`r10`). Exactly **one**
  feeds the dispatcher: the compare at `0x4038DED8`. None is an `r0` value in a dispatcher-call
  window (§4.1). None is in the `usb` row handler's extent.
* **451 data words** equal `0x401`. The only one adjacent to code pointers is `0x40D732E8`, inside a
  table of USB-stack code pointers at `0x40D732xx` (neighbours `0x4016947C`, `0x401678C0`, used by
  the `0x4015xxxx`/`0x4016xxxx` USB request cluster). That code contains no dispatcher call site.
  This is the labelled alternative interpretation of "a `0x401` record": a **USB request/interface
  code**, not a message to `0x4038DDB0`.

### 5.6 Held peer components

* **Linux zImage** (decompressed in memory, 3,486,368 B): the dispatcher VA and its offset
  `0x0038DDB0` occur **0** times. Positive control: the peer mailbox constant `0xF1002000` occurs
  **5** times (the ipc driver path of T-130), so the scan is not blind.
* **SquashFS** (raw): 0 occurrences of either pattern. Limitation: per-block compression means a raw
  scan can miss content; userspace ELF address spaces do not contain the ThreadX link address in any
  case, and no decompression/extraction was performed (not approved for this task).

---

## 6. (c) Per-producer classification

Every candidate producer class, with its evidence and its stop-condition class:

| # | Candidate producer class | Evidence | Class |
|---|---|---|---|
| 1 | The 53 direct dispatcher callers | T-195 CFG histogram: no `0x401`; independent 64-word scan: no `0x401` into `r0` | **(i) static, all ≠ `0x401`** |
| 2 | In-image indirect/computed callers | F1–F9: no materialisation of the address; 42,192 indirect sites, 0 in the extent | **absent (no path)** |
| 3 | Shell / EUC test-command rows (host lane, F63/F72) | `usb` row calls the **consumer** and sends `0x201`; no row sends `0x401`; no row materialises the address | **(ii) host-influenced, but only toward the *consumer*, not the installer** |
| 4 | UVC / IPC channel module clients | `0x406149FC`–`0x4061B140`: `0x500`/`0x501` only | **(i) static ≠ `0x401`** |
| 5 | Named-channel receive handlers (31 names) | data-only API; 0 of the 14 name-loading functions hosts a dispatcher site; peer option word never becomes a dispatcher ID (no runtime-`r0` site) | **absent (no path)** |
| 6 | Dual-OS tunnel data dispatch | fixed callee slots `+0x1d0`/`+0x1d4`; peer controls index/data only | **absent (no call-target control)** |
| 7 | Doorbell / mailboxes | write-only `(target<<16|event)`; data structures only | **absent (no call target)** |
| 8 | Linux kernel (zImage) | 0 references to the dispatcher VA/offset (positive control passes) | **absent** |
| 9 | SquashFS userspace | raw scan 0; userspace address space distinct; compression blind spot noted | **absent (scoped)** |
| 10 | UPD component (held, out of charter) | not opened; a UPD-resident caller would need to execute in the APP's address space and know `0x4038DDB0` | **UNKNOWN by charter** |
| 11 | Unheld images / RAM code / runtime patch | no held artifact references the address; no publication of it | **(iii) runtime/external, interface named** |

**No candidate is `(ii) host-influenced toward the installer`**, and none is `(iii)` with a *named
in-image interface* — the in-image producer set is empty.

---

## 7. (d) Verdict

**`PASS-all-static` (empty-producer variant).**

* The composed indirect call (`0x401` → `S2+0x20` → `blx` at `0x4038DD6C`) is **not host-composable**.
  The host-facing lane that reaches the same code surface (F63/F72) can *run the consumer* but every
  path that writes the slot is absent from the held image.
* Stronger than the fork's usual reading: the `0x401` case is **statically unreachable** — the
  dispatcher address is never materialised (9 forms with controls), no caller supplies `0x401`
  (53 sites, both the cited CFG histogram and the independent window scan), and no external branch
  enters an interior case.
* The `0x200` → `S2+8` edge is unchanged and remains the internal static-install example (T-195/
  T-197; F57's C6 ruling stands).

**Residual — `INCONCLUSIVE` for unheld images only.** For the case to be produced, an image that is
not this APP (or a runtime patch/dynamic code) would have to call `0x4038DDB0` by absolute address
with `r0 = 0x401`. No held component contains that address, and the APP never publishes it on any
lane it owns (no store of the address exists anywhere — F1–F9). The named interface for that
residual is the **peer mailbox/doorbell lane** (`0x3F001000`/`0x3F001010`, `0x10401F00`, the
`0x70`-byte tunnel frame), which by construction carries data/events into fixed handlers — not a
call target. The UPD component is the only held-but-unexamined artifact (out of charter).

*Taxonomy note for the lead:* if `PASS-all-static` is required to name at least one non-vacuous
producer, the correct fork label is **`INCONCLUSIVE` (producers beyond the held images)**, and the
**decision result is unchanged** — the composed indirect call is not host-composable and has no
producer in any held component.

---

## 8. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | The dispatcher has exactly 53 direct entries; no external interior entry | every aligned word; `B`, `BL`, `BLX(imm)`; targets recomputed | computed targets (covered by F1–F9 for *address* formation); other instruction modes |
| N2 | The `0x401` block is entered only by `0x4038DEE4` | dispatcher extent `[0x4038DDB0,0x4038E204)`, 86 internal branches | a branch from outside into the block (none — N1) |
| N3 | No in-image materialisation of any in-extent address | 9 forms; whole slice; positive controls on each | an unrecognised arithmetic chain; a target loaded from RAM written by another core; RAM-copied/dynamic code; the UPD and unheld images |
| N4 | No `0x401` reaches `r0` at a dispatcher call | 53 sites; 64-word windows; plus T-195's CFG histogram (cited) | a site whose `r0` comes from an unmodelled path (T-195 found none; its model is the authority) |
| N5 | The tunnel server cannot be made to call the dispatcher | its 12 opcode/callee words; 0 dispatcher sites in its extent | corruption of the tunnel object at runtime; a different tunnel implementation |
| N6 | Named channels never forward a peer option word to the dispatcher | 14 name-load sites; 53-site containment; data-only API | channel handlers whose name is materialised by a route other than `LDR`-literal (not enumerated); other IPC implementations |
| N7 | No held peer component references the dispatcher | zImage decompressed; SquashFS raw | SquashFS compression; other components not extracted; UPD out of charter |
| N8 | The `usb` shell row does not send `0x401` | `[0x4031D700,0x4031DC5C)`; word scan + call sites | the exact shell→row path for *this* row is inferred from the shared table/F72, not re-derived end-to-end |

**Deliberately not claimed:** that any producer ever executes; that `S2+0x20` is nonzero on a
device; that the consumer `blx` is ever taken; that the `usb` shell row executes; that the tunnel
object's fixed slots cannot be corrupted at runtime; that `S2` is or is not in shared physical
memory; that the PROVISIONAL mapping is physical; anything about the UPD slice.

---

## 9. Alternatives considered

1. **"A hidden module calls the dispatcher indirectly with a computed address."** Refuted within
   the slice for every constant-forming mechanism (F1–F9). The only surviving form is a target read
   from RAM that another core wrote — which requires the address to be published; it never is.
2. **"The `0x401` at `0x40D732E8` is the message record."** It is a field in a USB-stack pointer
   table (`{…, 0x401, 0x481, 0x401678C0}`-shaped records, consumers in `0x4015xxxx`/`0x4016xxxx`);
   none of that code calls the dispatcher. Numeric coincidence, different namespace.
3. **"The IPC tunnel can pass an arbitrary `msgId` to the dispatcher."** It can pass arbitrary
   *data* (T-130: `{handle, msg_id, req_ptr, reply_ptr, word4}`), but the ThreadX side selects a
   **fixed** handler slot; no handler calls the dispatcher with a runtime ID (0 such sites).
4. **"The `usb` shell row composes it because it calls the consumer."** Calling the consumer is the
   *read* side. The slot is written only by the `0x401` case; the row never sends `0x401`.
5. **"The case is dead, so T-197's primitive is meaningless."** The primitive is a property of the
   instruction stream (T-197); this task shows it is not *reachable* from the held image. Both
   statements are useful: there is no composed primitive to exploit, and the code shape remains a
   template if a future/other image supplies the producer.
6. **"Maybe another dispatcher copy in the image handles `0x401`."** The `0x401` immediate occurs in
   31 places; the only dispatcher-facing one is `0x4038DED8`. The store's sole writer is
   `0x4038E18C` (T-197). A second copy would have its own slot and would not write `S2+0x20`.

---

## 10. Single best next experiment

**Question:** can the peer core write the APP's `S2+0x20` slot **without** calling the dispatcher —
i.e. is `S2 = 0x4138E5C4` inside a physically shared window the peer can map?

**Why:** this is the only remaining way to turn the composed indirect call into a cross-core
primitive, and it is independent of the (empty) producer set. It is a bounded, static question about
the APP's memory map plus the peer's shared-memory window.

**Method (offline, ~1–2 h, no new charter):** (1) trace every reference to the APP's RAM-region
bounds and any MMU/PRRR/NMRR setup or shared-memory window descriptor in the APP slice; (2) compare
`S2`'s region with the physical windows the Linux kernel maps (`ipcSharememMap` /
`0xF1000000`-class; T-125/T-130); (3) if no shared mapping covers `0x4138E5C4`, the cross-core write
path is positively excluded and the dispatcher arc closes outright. **Stop condition:** either a
shared window contains `S2` (then a named cross-core store interface exists), or no window does
(the `S2+0x20` install is uncomposable from every held lane).

**Cheaper prior step if the lead prefers:** nothing further is needed for the fork — the verdict is
already scoped. If an independent check is wanted, re-run F1–F9 (≈17 s) and re-read `0x406449C8`/
`0x406449E0` and the 53-site entry list.

---

## 11. Reproduction

```sh
python3 scripts/disassembly/t198_id401_producer_trace.py             # 36 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t198_id401_producer_trace.py --markdown  # entry sites, 0x401 immediates, near-targets
python3 scripts/disassembly/t198_id401_producer_trace.py --json      # machine-readable check list
```

The script re-hashes the APP slice and the function index before the first query, decompresses the
zImage in memory only (no write), writes nothing, exits **2** on any artifact/hash/tool failure and
**1** on any failed assertion. Two runs are byte-identical.

---

## 12. Explicit non-claims

This report does not establish runtime execution of the dispatcher, the `0x401` case, the consumer
`0x4038DC10`, the `usb` shell row, or the tunnel server; does not prove that `S2+0x20` holds any
value on a device; does not prove the absence of an unheld-image or runtime-created producer; does
not prove the physical memory map or that `S2` is not shared; does not analyse the UPD; and does not
assign any function a role. No canonical grade is changed here — the lead promotes after independent
validation.

---

## 13. Validator focus

1. Re-derive the `0x401` chain: `0x4038DED8 E3001401`, `0x4038DEDC E1520001`,
   `0x4038DEE0 1A0000C3` → `0x4038E1F4`, `0x4038DEE4 EA0000A6` → `0x4038E184`,
   `0x4038E18C E5832020`, pool `0x4038E208 = 0x4138E5C4`.
2. Confirm `0x4038E184` is the target of exactly one branch (`0x4038DEE4`) and that **no** branch
   from outside the extent enters any interior address (expect 0).
3. Re-run F1/F2/F5: no dword or `LDR`-literal pool word in `[0x4038DDB0,0x4038E204)`; no
   `0x0038DDB0` dword; 21 `0xDDB0` halfwords, all outside indexed functions. Re-run F7/F9 and confirm
   0 resolved targets in the extent with 3,322 in-image constants as the control.
4. Re-derive the tunnel words `0x40644640`–`0x4064466C` and `0x406449B8`–`0x406449E0`; confirm the
   callee comes from `[r4,#0x1d0]`/`[r4,#0x1d4]` and the peer word is only the index.
5. Re-read the command table row at `0x40DFC1A0` (`"usb"` → `0x4031D700`) and the registration
   stub `0x4031D35C` → `0x401EFC18` (list head `0x40FD1210`); confirm the `usb` handler's only
   dispatcher calls are at `0x4031DA54`/`0x4031DAC0` with `0x201`.
6. Check the scoping of §8 and that the verdict is stated as **PASS-all-static (empty-producer)**,
   with the unheld-image residual labelled INCONCLUSIVE and the interface named.
