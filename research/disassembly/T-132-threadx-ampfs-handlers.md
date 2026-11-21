# T-132 — ThreadX-side AMPFS handlers: 0xFFFF inquiry reply and the op-10/12 parser

**Task:** T-132 (disassembly-analyst). Scope: the **ThreadX endpoint of the validated AMPFS
transport** (Finding F57), its control-channel `0xFFFF` name-inquiry reply, its op-10/12
request parser, and the immediate call path after an accepted write.

**Charter.** Operates under the owner-approved **narrow T-056 exception** (2026-11-20) for
exactly this question. The T-056 STOP otherwise stands: no general APP/UPD disassembly was
performed, the UPD slice was not touched, and nothing here investigates host reachability
(L1/L2), completion on hardware (L8), persistence/storage geometry (L9) or execution (L10).

**Status:** investigative. **Pending independent validation.** Nothing is promoted; the lead
owns canonical grades.

**Result in one paragraph.** The ThreadX image contains the **full iCatOs `ampIpc` peer** of
the Linux `ipc` driver *and* the **AMPFS server**: it builds the same 31-name registry
(`"ampfs"` = **index 5**), receives the control channel `0xFFFF` in a dedicated slot, resolves
incoming inquiry names with `strcmp`, and replies with the index word. The AMPFS server
(`ampFsdMain`, thread registered on `"ampfs"` at service index 5) dispatches `op = u16(word0)`
through a 42-entry table to `ampFsdOpen`/`ampFsdRead`/`ampFsdWrite`; **op 10/11/12 are parsed
with the `ampmount` (client) field order, not `ampfsd`'s** — `{12, fh, off_lo, off_hi, size,
address}` and `{10, flags, path_ptr}` — so the T-125 §8 open question is decided in favour of
the client layout. An accepted write performs a 64-bit seek to `off` (when `off != 0`) then
`write(fh, addr, size)` into the POSIX/VFS layer, whose final hop is an **indirect** call
through the file object's method table; the reply `{op, ret}` is posted back synchronously
through mailbox block `0x3F001000` + **SGI 13**. Every link is graded below; the one link that
stays **PROVISIONAL** is the *physical* identity of the two cores' mailbox views
(`0x3F00x000` vs `0xF100x000`) — the protocol layout, field offsets, magic and SGI numbers are
identical and interlock, but no SoC map is available in this artifact.

---

## 0. Provenance, tools, reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT` (immutable; not modified) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, original `[0x8FE3D20,0x9E1C120)`, 14,910,464 B (`0xE38400`) |
| APP slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed**, matches the task pin) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed**) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice verification, `branch_target`); Capstone 5.0.7 ARM/LE **interactive exploration only** — no assertion depends on it |
| REA | not used for the APP slice (Ghidra provider unconfigured; `GHIDRA_INSTALL_DIR` unset); no REA evidence ID is relied on |
| Linux-half cross-checks | two spot reads of the decompressed 2.00 `Image` (slice `877dc1b0…5118`, Image `d3e1cfb1…28a87`) were used **only** to confirm the Linux instruction word cited in §3.2/§3.4; the committed script is APP-only per the charter |

**Address model.** `VA = 0x40000000 + file_offset` (**PROVISIONAL-strong**, physical load
address UNKNOWN). Every range is **end-exclusive**. Slice file offset = `VA − 0x40000000`;
absolute container offset = `0x8FE3D20 + slice_offset`. The image is A32 (ARM) little-endian:
all cited instruction sites are 4-byte aligned and every branch/PC-literal recomputation
reproduces the cited target.

**Reproduction.**

```sh
python3 scripts/disassembly/t132_threadx_ampfs.py          # 165 PASS, 0 FAIL ; exit 0
python3 scripts/disassembly/t132_threadx_ampfs.py -v       # per-assertion listing
```

The script re-hashes the slice on every run (`xhalf.load_slice`), fails closed (exit 2) if the
hash/artifact is wrong, and exits 1 on any FAIL. It writes nothing.

---

## 1. Method and how to read the verdicts

* Every claim was re-derived from **raw 32-bit little-endian words**. The script asserts word
  values and decoded fields (branch imm24 → `pc+8+sext(imm<<2)`; LDR-literal → `(pc+8)+imm12`;
  imm12/imm4 offsets; MOVW/MOVT) with its own small decoders, and includes negative controls
  (`mov r0,r0` is not a branch; a post-indexed LDR is rejected by the load-store decoder).
* Disassembly was used **to find candidates** and to read long functions; no verdict rests on
  a disassembler mnemonic alone. Roles are only named where the function **self-names** via a
  `__func__` string (all names below do), and where behaviour matches that name.
* Verdicts: **PASS** (supported as stated), **FAIL** (contradicted), **INCONCLUSIVE**.
* Chain-link grades used in §8: **DIRECT** (bytes/instruction in this artifact),
  **DATA FLOW** (value flow demonstrated across ≥1 hop), **INDIRECT-RESOLVED** (computed
  target resolved to a concrete destination), **UNKNOWN**.

---

## 2. Claim table

| ID | Claim | Verdict | Evidence |
|---|---|---|---|
| **T132-C1** | Inputs and architecture: the approved APP slice is the hash-pinned A32/LE image; all cited sites decode as A32 and branch/PC arithmetic reproduces the cited targets | **PASS** | §0, script C1/C13 |
| **T132-C2** | The ThreadX ipc registry is built from a **31-entry** name table (`0x40B30868`, duplicate copy `0x40C13640`); **index 5 = `"ampfs"`**, index 0 = `"inquiry"`, index 30 = `"end"`, index 6 repeats `"nand"`; the registry key is the **table position** | **PASS** | §3.1 |
| **T132-C3** | The control channel `0xFFFF` is received by the ThreadX SGI-14 ISR into slot `obj+0xF10` and signals the semaphore indexed by the mailbox **handle**; Linux's inquiry send uses channel `0xFFFF` and handle **0** | **PASS** (ThreadX side DIRECT; Linux side cited validated T-130) | §3.2 |
| **T132-C4** | The 0xFFFF *inquiry server* on ThreadX is `procInquiry` (`0x4002306C`): it waits on service name `"inquiry"` (index 0), `strcmp`s the 0x70-byte payload against the registry, and replies with **word 0 = the matching index** | **PASS** | §3.2 |
| **T132-C5** | The reply egress is `ampIpcResSend` → mailbox block **`0x3F001000`** (+`0xA` msg-id bytes, +`0xB`, +`8` channel, +`0xC` handle, `0x70` payload at +`0x10`) + **SGI 13**; the layout is byte-for-byte the ThreadX mirror of Linux's `0xF1001000`/SGI-13 handler (`0x164FC`) | **PASS** (layout DIRECT; physical mailbox identity **PROVISIONAL**, §3.5) | §3.3 |
| **T132-C6** | **For `"ampfs"` the peer replies index 5** (question (a)) — the resolution is a string compare against a table whose 6th entry is `"ampfs"`, and the reply word is the loop index | **PASS** | §3.2, §3.4 |
| **T132-C7** | The ThreadX AMPFS **server** is `ampFsdMain` (`0x4002333C`), a thread registered on service `"ampfs"`; it bounds `op ≤ 0x29`, `volume ≤ 0x1A`, and dispatches through a **42-entry** handler table at `0x40ADE688` | **PASS** | §4 |
| **T132-C8** | **op 12** (`ampFsdWrite`) parses the **`ampmount` client layout**: `word1 = fh`, `word2:word3 = 64-bit offset`, `word4 = size`, `word5 = buffer address` (question (b)) | **PASS** | §5.1 |
| **T132-C9** | **op 10** (`ampFsdOpen`) parses `word1 = flags`, `word2 = pointer to the path string`, `word0[31:16] = volume` (⇒ root prefix `"A:"…"Z:"`) — again the `ampmount` layout, not `ampfsd`'s swapped one | **PASS** | §5.2 |
| **T132-C10** | An accepted op-12 write seeks to `off` (64-bit, whence 0) when `off != 0`, then `write(fh, addr, size)`; the reply `{12, ret}` is sent through `ampFsdFuncRet` → `ampIpcResSend` before the handler returns (question (c), bounded) | **PASS** (write front-end DIRECT; final filesystem method **INDIRECT**, target not resolved) | §6 |
| **T132-C11** | The endpoint is **statically reachable**: a boot-time init copies the name table, calls `ampIpcInit`, and dispatches service id **12** to `ampFsdInit`, which creates the `ampFsdMain` thread | **PASS** (static); actual execution on device **UNKNOWN** | §7 |
| **T132-C12** | Scoped negatives: exactly one listener on `"ampfs"`; no LDR-literal and no MOVW/MOVT reference to the Linux mailbox addresses in the whole slice; `ampFsdMain` has no direct `BL` caller (thread entry only) | **PASS (scoped)** | §9 |
| **T132-C13** | The ThreadX mailbox base for this transport is `0x3F002000` (RX-A) / `0x3F003000` (RX-B) / `0x3F000000` (TX-A) / `0x3F001000` (TX-B), not the Linux literals `0xF100x000`; whether the two are the same physical block is **PROVISIONAL** | **PASS** (addresses DIRECT) / **PROVISIONAL** (identity) | §3.5 |

**Explicit non-claims.** This report does **not** establish: host reachability; that a write
completes on hardware; that the write reaches persistent storage (or which blocks); that any
written byte becomes executable; or that the ipc/FS code paths are reachable from an
external interface. It also does not connect AMPFS to the known in-image execution primitive
(which reads device id 1) — see §9.4.

---

## 3. The ThreadX `ampIpc` peer (question (a))

The APP image contains the **same ipc library** as the Linux driver, compiled for ThreadX:
self-named functions `ampIpcInit`, `ampIpcMsgSend`, `ampIpcEvtSend`, `ampIpcInquiryReq`,
`ampIpcNotify`, `ampIpcResSend`, `ampIpcResRecv`, `procInquiry` (strings at
`[0x40ADE475,0x40ADE5E6)`), plus a mirror of the driver's fixed-address mailbox protocol.

### 3.1 Registry: 31 names, `"ampfs"` = index 5 — **PASS**

Two byte-identical 31-pointer tables exist:

* `0x40B30868` — used by the boot init (§7); copied with `memcpy(stack, 0x40B30868, 0x7C)`
  (`mov r2,#0x7c` at `0x402957F4`, source literal at `0x40295880`), then
  `ampIpcInit(stack, 31)` (`mov r1,#0x1f` at `0x40295808`, call at `0x4029580C`).
* `0x40C13640` — used by the tunnel-side init at `0x40644DD0` (`ampIpcInit(sp+4, 31)`).

Both have the **same order** (verified entry by entry):

| idx | name | idx | name | idx | name |
|---:|---|---:|---|---:|---|
| 0 | `inquiry` | 11 | `stream` | 22 | `tul2_T` |
| 1 | `demo1` | 12 | `video0` | 23 | `tul2_L` |
| 2 | `demo2` | 13 | `video1` | 24 | `tul3_T` |
| 3 | `frame_send` | 14 | `video2` | 25 | `tul3_L` |
| 4 | `nand` | 15 | `video3` | 26 | `tul4_T` |
| **5** | **`ampfs`** | 16 | `alsa` | 27 | `tul4_L` |
| 6 | `nand` (repeat) | 17 | `ampgpio` | 28 | `tul5_T` |
| 7 | `upgrade` | 18 | `tul0_T` | 29 | `tul5_L` |
| 8 | `power_I2L` | 19 | `tul0_L` | 30 | `end` |
| 9 | `power_L2I` | 20 | `tul1_T` | | |
| 10 | `boot_trace` | 21 | `tul1_L` | | |

This is **identical to the Linux driver's table** recovered in T-130 §5.1 (including the
duplicate `"nand"` at 6 and `"end"` at 30), so the two cores agree on the name→index
namespace; `"ampfs"` is 5 on both.

`ampIpcInit` → `0x4005202C` builds the registry: `malloc(0x10F0)` receive object, then
`malloc(count << 5)` = 31 × **0x20-byte** inline name entries (`E1A04286` = `lsl r4,r6,#5` at
`0x4005209C`), `strlen` + `memcpy` per entry (`BL 0x40008B8C` at `0x40052108`), then one
semaphore per entry stored in a parallel word array. The registry **key is the array
position** — nothing hashes or sorts the names.

`ampIpcResRecv` (`0x40022E60`) finds its own index by `strcmp` over the 0x20-byte entries
(`add r1,r1,r4,lsl #5` at `0x40022EC4`; `BL 0x40021768` at `0x40022EC8`), then waits on
`sem[handle]` and scans the 16 receive slots for a message whose stored handle equals that
index.

### 3.2 Control channel `0xFFFF` → `procInquiry` — **PASS**

**Receive (ThreadX).** The SGI-14 ISR (`0x40052884`, installed in §3.5) reads the mailbox,
selects the slot by the `+8` selector, and signals `sem[handle]` where `handle` is the `+0xC`
word:

```
400528b4  movw r2,#0xffff
400528bc  addeq r4,r4,#0xf10        ; 0xFFFF -> control slot obj+0xF10
400528c4  movw r2,#0xfffe
400528cc  addeq r4,r4,#0x1000       ; 0xFFFE -> obj+0x1000
400528d4  cmp  r3,#0xf              ; else 0..15 -> obj+0x10 + 0xF0*id
400528dc  mlals r4,r2,r3,r4
4005293c  ldr  r3,=recv_obj         ; 0x40E4E574
40052948  ldr  r3,[r3,#0xc]         ; semaphore array
4005294c  ldr  r0,[r3,r2,lsl #2]    ; r2 = handle
40052954  b    sem_post
```

**Request (Linux, validated T-130).** `ampIpcInquiryReq` (`0x175AC`) zeroes a 0x70 buffer,
copies the name, and calls the control send with **handle 0** (`movs r0,#0` at file `0x1f5e8`)
and channel `0xFFFF`. Address `+0xA/+0xB` msg-id bytes are 0. So the control message is
`{selector 0xFFFF, handle 0, name[]}`, which on ThreadX lands in slot `+0xF10` and posts
`sem[0]`.

**Handler (ThreadX).** `procInquiry` (`0x4002306C`) is the thread that waits on the service
named `"inquiry"` — index **0**, i.e. exactly `sem[0]`:

```
4002306c  push {r4,r5,r6,lr} ; sub sp,#0xe8
40023078  r5 = sp+0x78                          ; msg buffer
4002307c  r0 = "inquiry" (0x40ADE5E6)
40023088  bl ampIpcResRecv(name, &chnl(sp+4), msg)   ; returns 0xFFFF in chnl
4002308c  cmn r0,#2 ; beq retry                 ; -2 = "no message"
400230a4.. r4 = 0 ; loop: strcmp(msg, registry[i]); i < count
400230ec  str r4,[sp+8]                         ; reply word 0 = index
400230f4  bl ampIpcResSend(chnl, sp+8)
```

A miss replies `-1` (`mvn r4,#0` at `0x400230E4`). For `"ampfs"` the compare succeeds at
`i = 5`, so the reply payload's first word is **5**.

**Verdict (a): PASS.** The peer handles the `0xFFFF` inquiry and answers `"ampfs"` with index
**5**. The reply *value* is now derived from ThreadX bytes (table position), not merely
expected from the Linux side.

### 3.3 Reply egress — **PASS (layout) / PROVISIONAL (physical mailbox identity)**

`ampIpcResSend` (`0x40022D0C`) reuses the receive slot as the descriptor, validates
`slot.handle < count`, and calls the **B sender** `0x40052AEC` with the reply buffer:

```
40052b00  r3 = 0x3F001000                      ; mailbox block B
40052b20  r2 = 0x4950432D ; cmp [r3,#4],r2     ; magic handshake (receiver-stamped)
40052b40  [r3,#0xa] = desc[2]   (msg-id lo)
40052b4c  [r3,#0xb] = desc[3]   (msg-id hi)
40052b54  [r3,#8]   = u16 desc[0] (channel selector, echoed)
40052b5c  [r3,#0xc] = desc[4]   (handle, echoed)
40052b64  memcpy(0x3F001010, reply, 0x70)
40052b74  mov r0,#2 ; mov r1,#0xd ; bl sgi_trigger   ; SGI 13
```

The **A sender** (`0x40052A48`) is the request path and writes the same fields (from descriptor
offsets `+0x10/+0x12/+0x13/+0x14`, payload `+0x24`) to `0x3F000000` and raises **SGI 12**.

### 3.4 The full inquiry round trip

| Hop | Evidence | Grade |
|---|---|---|
| `ampmount`/kernel `ioctl(0x8200)` → control send, channel `0xFFFF`, handle 0, msg-id 0 | T-130 §5.3 (validated T-131); spot-rechecked word `movs r0,#0` @ Image `0x1f5e8` | DIRECT |
| Linux writes `0xF1002000` block, raises SGI 14 to CPU0 | T-130 §4.2–4.3 (validated) | DIRECT |
| ThreadX SGI-14 ISR copies 0x70 B into slot `+0xF10`, posts `sem[0]` | `0x40052884`, §3.2 | DIRECT |
| `procInquiry` resolves the name by `strcmp` and sets reply word 0 = 5 | `0x4002306C`, §3.2 | DIRECT |
| Reply goes out on `0x3F001000` + SGI 13 | `0x40052AEC`, §3.3 | DIRECT |
| Linux SGI-13 handler (`0x164FC`, block `0xF1001000`) stores the reply in its control slot `obj+0x1A8` and posts a semaphore | T-130 §4.4 (validated) | DIRECT |
| `ampIpcInquiryReq` returns `reply[0]` → handle **5** | T-130 §5.3 (validated) | DIRECT |
| `0x3F001000` and `0xF1001000` are the same physical block | behavioural pairing only (§3.5) | **PROVISIONAL** |
| The `"ampfs"` handler is the ThreadX AMPFS server | §4–§7 (registry index + single listener + boot init) | DIRECT |

### 3.5 Mailbox blocks and SGI numbers — what is DIRECT and what is not

| Direction / role | ThreadX side (this slice) | Linux side (zImage, validated) |
|---|---|---|
| T→L request | `0x3F000000` + SGI 12 (`0x40052A48`) | `0xF1000000` + SGI 12, handler `0x1644C` |
| T→L reply | `0x3F001000` + SGI 13 (`0x40052AEC`) | `0xF1001000` + SGI 13, handler `0x164FC` |
| L→T request | `0x3F002000` + SGI 14, ISR `0x40052884` | `0xF1002000` + SGI 14 (ioctl `0x8200`/`0x8201`) |
| L→T reply | `0x3F003000` + SGI 15, ISR `0x4005279C` | `0xF1003000` + SGI 15 (SGI-15 encoding exists; which ioctl uses it **UNKNOWN**) |

Hardware init (`0x40052B9C`, called from `ampIpcInit`) makes the pairing explicit: it zeroes
both receive blocks (`0x3F002000`, `0x3F003000`, 0x80 B each), installs `0x4005279C` for SGI
15 and `0x40052884` for SGI 14, and **stamps the magic `0x4950432D` at `0x3F002004` and
`0x3F003004`**. Linux does the mirror in `ampIpcInit`: it zeroes/stamps `0xF1000004` and
`0xF1001004`, and its send routine verifies the magic at `0xF1002004`/`0xF1003004` before
writing. The **receiver stamps, the sender checks** — the same handshake appears on both sides
with the addresses shifted by the base difference. The ThreadX SGI-15 ISR completes ThreadX's
own pending request node (`[node+0x18] == 0x80000005` check, payload copied to `node+0x94`,
`sem[node+0x1c]` posted), which is exactly the reply slot for ThreadX requests.

**Independent corroboration that the two cores use different bases for the same blocks.**
The SGI trigger is a second, unrelated peripheral with the identical pattern: ThreadX's helper
`0x40003EBC` writes the **GICD_SGIR** at `0x10401000 + 0xF00 = 0x10401F00`, while the Linux
helper (T-130 §4.3) writes `0xF0401000 + 0xF00 = 0xF0401F00`. Same register, same `+0xF00`
offset, different base — exactly like the mailbox. The interrupt-install helper `0x40003D7C`
indexes a **16-entry** vector table by the id in `r0` (`cmp r6,#0xf`, `table[id]=handler`), and
`ampIpcInit` installs ids **14** and **15**, i.e. SGIs, matching the Linux side.

* **DIRECT:** addresses, offsets, magic, SGI numbers, handshake direction, and the fact that
  each side's sender/receiver pair interlocks with the other side's.
* **PROVISIONAL (strong):** that `0x3F00x000` and `0xF100x000` decode to the **same physical**
  block. Supporting: the stamp/check handshake pairs up exactly, and the GICD base delta shows
  the two cores already use different bases for the same peripheral. Alternative not excluded:
  a hardware bridge between two register blocks would produce the same software picture. No
  SoC memory map or MMU translation table is in this artifact, and the base delta
  (`0xB2000000` for the mailbox, `0xEC000000` for the GICD) is explained by nothing here.
* **Correction to prior wording:** F57 says "ThreadX receives via SGI 14, reading mailbox
  `0xF1002000`". `0xF1002000` is the **Linux-side** address from the zImage. The ThreadX code
  reads `0x3F002000`. T-074 §5.1's "`memcpy(obj+0x120, mailbox+0xF20, 0x70)`" is also a
  misreading of `ampIpcResRecv`: the source is the **receive object's** control slot
  (`rx_obj+0xF20`), not a mailbox. Both refinements preserve every previously validated
  behavioural claim; they only re-anchor the addresses.

---

## 4. The AMPFS server — `ampFsdMain` — **PASS**

`ampFsdMain` (`[0x4002333C,0x40023450)`, self-names at `0x40ADE67A`) is a thread registered on
service `"ampfs"` (literal `0x40ADE8B2` at `0x40023454`):

```
40023358  ldr r0,="ampfs" ; r1=sp+0x24 ; r2=sp+0x28
40023364  bl ampIpcResRecv
40023368  cmn r0,#2 ; beq retry
40023390  r2 = [sp+0x28]                 ; word0
40023394  r4 = uxth(r2)                  ; op
40023398  r2 = r2 >> 16                  ; volume id
4002339c  cmp r4,#0x29 ; cmpls r2,#0x1a  ; op <= 41, volume <= 26
400233a4  mvnhi r3,#0x25 ; reply {op,-0x25}
400233b4  cmp r4,#0x27 ; beq generic_reply     ; op 39 = reply-only
400233dc  r3 = *(0x40ADE600 + 4*volume)  ; volume descriptor -> drive letter
40023430  r3 = *(0x40ADE688 + 4*op)      ; handler
40023440  blx r3                         ; r0=chnl, r1=msg
```

The handler table is a **42-entry** pointer array in the literal/string region
`[0x40ADE688,0x40ADE730)` (it ends exactly where the `"ampFsdVersion"` string begins):

| op | handler | role (from `__func__`) | op | handler | role |
|---:|---|---|---:|---|---|
| 1 | `0x40024554` | `ampFsdGetattr` path | 15 | `0x40023978` | `ampFsdRelease` |
| 2 | `0x40024464` | `ampFsdPosixGetattr` | 16 | `0x4002388C` | `ampFsdRename` |
| 3 | `0x400243CC` | `ampFsdMkdir` | 17 | `0x40023804` | `ampFsdFlush` |
| 5 | `0x4002408C` | `ampFsdReaddir` | 18 | `0x40023720` | `ampFsdTruncate` |
| 9 | `0x40023FC8` | `ampFsdRmdir` | 21 | `0x40023544` | `ampFsdDiskInfo` |
| **10** | **`0x40023E08`** | **`ampFsdOpen`** | 35 | `0x400234D0` | (`ampFsdAddFs`-shaped) |
| **11** | **`0x40023C3C`** | **`ampFsdRead`** | 38 | `0x400231A8` | `ampFsdFreeIBuf` |
| **12** | **`0x40023B34`** | **`ampFsdWrite`** | 40 | `0x40023468` | `ampFsdVersion` |
| 14 | `0x40023A60` | `ampFsdUnlink` | | | |

**Shape match with the Linux client.** Every opcode the stock `ampmount` client actually
issues (T-125 §3: `{1,2,3,5,9,10,11,12,14,15,16,17,18,21,38,39,40}`, with 39 reply-only and
handled by the generic branch) has a non-NULL ThreadX handler; the "raw-disk"/format ops the
client never sends (22–27) are NULL. Op 40 replies `{40, 0x010104}` (`mov r2,#0x28` at
`0x40023488`, literal `0x00010104` at `0x400234C4`), which satisfies `ampmount`'s
`reply[1] > 0x010103` gate and matches `ampfsd`'s exact-equality expectation of `0x010104`.

---

## 5. Parser layout — the T-125 §8 open question (question (b))

The two Linux implementations disagree (T-125 §5):

| op | `ampmount` (client) sends | `ampfsd` (server) reads |
|---|---|---|
| 10 | `{10, flags, path_handle}` | `w1 = path handle, w2 = flags` (**swapped**) |
| 11 | `{11, fh, off_lo, off_hi, size}` | `w1 = fd, w2 = size` (no offset) |
| 12 | `{12, fh, off_lo, off_hi, size, buf_addr}` | `w1 = fd, w2 = size, w3 = addr` |

### 5.1 op 12 — `ampFsdWrite` — **PASS (client layout)**

`ampFsdWrite` (`[0x40023B34,0x40023C2C)`):

```
40023b54  ldrd r2,r3,[r4,#8]          ; words 2,3 = 64-bit offset
40023b5c  r7 = [r4,#4]                ; word 1 = fh
40023b60  r8 = [r4,#0x10]             ; word 4 = size
40023b64  sl = [r4,#0x14]             ; word 5 = buffer address
40023b58  orrs r1,r2,r3 ; beq write   ; off == 0 -> skip seek
40023b78  bl 0x400103FC               ; 64-bit seek to off (off_lo:off_hi in r2:r3, whence word 0)
40023bcc  r2 = r8 ; bl 0x4002F878     ; write(fh, addr, size)
40023bec  reply[0] = 12 ; reply[1] = ret ; ampFsdFuncRet
```

Reading this with `ampfsd`'s layout would make `offset = size`, `size = buf_addr` and leave the
address unread — incoherent with the code that actually calls `write()`. The field positions
are unambiguous: **the ThreadX server parses the `ampmount` layout.**

### 5.2 op 10 — `ampFsdOpen` — **PASS (client layout)**

`ampFsdOpen` (`[0x40023E08,0x40023FAC)`):

```
40023e28  r5 = [r6,#4]                 ; word 1 = flags
40023e2c  access = r5 & 3              ; 0->0x10, 1->0x100, 2->0x20, else EINVAL
40023ea4  r0 = u16[msg+2]              ; word0[31:16] = volume
40023eb0  r2 = [r6,#8]                 ; word 2 = pointer to the path string
40023eb8  bl 0x40023218                ; path = row[volume] prefix + peer string
40023ef4  bl 0x4001019C                ; _open(path, mapped_flags, 0)
40023f54  reply[0] = 10 ; reply[1] = fh
```

The path formatter `0x40023218` copies **2 bytes** from `*(0x40ADE5F0 + 0x10 + 4*volume)` —
the volume table at `0x40ADE600` whose entries are `"A:"`…`"Z:"` (volume 1 → `"A:"`, …, 26 →
`"Z:"`) — then appends the peer-supplied string (`strlen`+1 `memcpy`). Flags are *not* the
first word here, so this is again the client layout, not `ampfsd`'s swap.

### 5.3 op 11 — `ampFsdRead` (corroboration)

`ampFsdRead` (`[0x40023C3C,0x40023DE8)`) reads `word1 = fh`, `word2:word3 = 64-bit offset`,
`word4 = size`; it seeks, `malloc(size)` (`0x400231F0`), reads into that buffer
(`0x4002F770`), and replies `{11, n, buffer_address}`. That is exactly what `ampmount` expects
(T-125 §3: `read` takes `reply[2]` as the buffer address). Offsets are present — `ampfsd`'s
offset-less read layout would not fit.

**Verdict (b): PASS.** For ops 10, 11 and 12 the ThreadX parser uses the **`ampmount`** field
order. `ampfsd`'s layout is excluded by the field positions (and by the fact that the ThreadX
server would otherwise never pass a buffer address to `write`).

---

## 6. Bounded call path after an accepted write (question (c))

### 6.1 The path

```
ampFsdWrite (0x40023B34)
  ├─ 0x400103FC  lseek64 wrapper      -> BL 0x4002FA08 (VFS seek)          DIRECT
  └─ 0x4002F878  write front-end
       ├─ 0x4002D1DC  fd -> FILE object   (fds 1..0x3C, 16-byte table)     DIRECT
       ├─ 0x4002D0DC  descriptor/cookie resolve                            DIRECT
       ├─ 0x4002CCAC / 0x4002CCE0  descriptor lock / unlock               DIRECT
       └─ blx [FILE->+0x264]->+0x54  (cookie, ?, buf, 64-bit count)        INDIRECT (target not resolved)
  └─ ampFsdFuncRet (0x400232B8) -> ampIpcResSend (0x40022D0C)
       -> 0x40052AEC: mailbox 0x3F001000 + SGI 13                          DIRECT
```

Evidence at the decisive points:

* `0x4002F8C0` `tst r4,#2` gates on a descriptor flag bit before any copy; `0x4002F8E4`
  resolves the descriptor; `0x4002F9A4` loads the method pointer (`ldr ip,[r3,#0x50]`) and
  `0x4002F9E0` `blx ip` dispatches into the filesystem driver.
* `0x4002D1E4` `cmp r3,#0x3b` bounds the fd table (fds 1..0x3C), `0x4002D1F4` 16-byte stride:
  this is the C library's `__sf`-style descriptor table, so the write is a **POSIX-level file
  write**, not a raw block write.
* The reply is **synchronous**: `ampFsdFuncRet` tail-calls `ampIpcResSend` (`b` at `0x4002332C`)
  before `ampFsdMain` loops back to `ampIpcResRecv`. There is no separate completion thread.

### 6.2 Completion edge

`{op, ret}` is written into a 0x70-byte stack reply buffer (`reply[0] = op`, `reply[1] = ret`)
and sent on the **same channel selector / msg-id / handle** as the request. It leaves through
`0x3F001000` + SGI 13; its Linux mirror (`0xF1001000`, SGI 13, handler `0x164FC`) copies the
payload into the control/`0xFFFE`/per-channel slot and posts the semaphore, and the
`ioctl(0x8201)` that issued the request copies 0x70 bytes back to user space (T-130 §3.3,
validated T-131). `ampmount` consumes `reply[1]` as the byte count (T-125 §3).

**Verdict (c): PASS (bounded).** File-op → `lseek64`/`write` POSIX entry → `__sf` descriptor →
**indirect** filesystem method (target not resolved; that is the storage/FAT layer, L9, out of
scope) → synchronous reply through the mailbox.

**Remaining gap inside (c): the buffer address.** `ampFsdWrite` passes the peer's `word5`
straight to `write()` with **no translation**, so the peer-supplied address must already be
valid in ThreadX's address space. `ipcAlloc`'s handle/virtual-address convention (T-125 §2)
and the shared-memory window mapping are a kernel/`ipcAlloc` question, not an AMPFS-server
question; it is UNKNOWN here and does not affect the parser-layout verdict.

---

## 7. Reachability and static initialisation — **PASS (static)**

* Boot init `[0x402957EC,0x40295880)`:
  `memcpy(sp+0xC, 0x40B30868, 0x7C)` → `ampIpcInit(sp+0xC, 31)` → service dispatcher calls
  `(0x0E,1)`, `(0x10,0,7,1)`, `(5,0)`, `(8,0)`, **`(0x0C,0)`** → `ampFsdInit`, `(0x14,0)`.
* Service dispatcher `[0x402F38F8,0x402F3A50)`: `r3 = id-1`, `cmp r3,#0x18`,
  `ldrls pc,[pc,r3,lsl #2]` over a 25-entry table at `0x402F3928`; slot 11 (id **12**) is
  `0x402F39E8` → `bl 0x400247F0`.
* `ampFsdInit` (`0x400247F0`) reads `"ampfsd-debug=%d"`, then creates the `ampFsdMain` thread:
  entry literal `0x4002333C` (`0x40024918`), name `"ampfs"` (`0x4002491C`), priority `0xE`,
  stack `0x1000`, thread-create-shaped call `0x4000C420` (`0x400248A0`).
* `ampIpcInit` itself is reached through the veneer `0x402F38D8` (`b 0x40022778`) from the same
  boot init and from `0x40644DD0` (tunnel-side init).

So the endpoint is **not** runtime-registered without a traceable initializer: the chain
boot-init → registry → `procInquiry`/`TxReq` threads → `ampFsdInit` → `ampFsdMain` is a static
call/tail-call/thread-create chain inside one slice. Whether the boot init actually runs on a
retail device is a runtime fact this task cannot show (UNKNOWN, as with every static
reachability claim in this repo).

---

## 8. Chain-link table for Finding F56/F57 L7

| # | Link | Grade | Basis |
|---|---|---|---|
| L7.1 | Linux `ioctl(0x8200)` name inquiry carries `{channel 0xFFFF, handle 0, name}` | DIRECT | T-130 §5.3 + spot word `0x1f5e8` |
| L7.2 | ThreadX receives it at `0x3F002000` + SGI 14 into control slot `+0xF10`, posts `sem[0]` | DIRECT | `0x40052884`, `ampIpcInit` hwinit |
| L7.3 | `procInquiry` resolves `"ampfs"` by `strcmp` and replies index **5** | DIRECT | `0x4002306C`, registry table |
| L7.4 | Reply leaves via `0x3F001000` + SGI 13 with the request's channel/msg-id/handle | DIRECT | `0x40052AEC`, `0x40022D0C` |
| L7.5 | That block is the Linux `0xF1001000`/SGI-13 receive window | **PROVISIONAL** | layout/handshake interlock; no physical map |
| L7.6 | Linux returns index 5 to the caller as the AMPFS handle | DIRECT | T-130 §5.3 (validated) |
| L7.7 | AMPFS requests then use handle 5 → `sem[5]` → `ampFsdMain`, the server on name `"ampfs"` | DIRECT | §3.1, §4, §7 |
| L7.8 | The server parses ops 10/11/12 in the `ampmount` layout | DIRECT | §5 |
| L7.9 | An accepted write calls `lseek64`/`write` on an `__sf` descriptor; the final filesystem method is indirect | DIRECT / INDIRECT | §6.1 |
| L7.10 | The reply `{op, ret}` returns synchronously through the mailbox | DIRECT (ThreadX) + cited validated (Linux) | §6.2 |
| L7.11 | The write reaches persistent storage / a specific medium | **UNKNOWN** | out of scope (L9) |
| L7.12 | Any external host can reach AMPFS | **UNKNOWN** | out of scope (L1/L2) |

**Net effect:** Finding F56's "L7 ThreadX endpoint identity — PROVISIONAL" is now resolved to
a **named ThreadX server with a decided parser layout**. The only residual PROVISIONAL inside
the endpoint itself is the physical mailbox-address identity (L7.5). This does **not** move
L1/L2 (host reachability), L8 (completion on hardware), L9 (persistence) or L10 (execution).

---

## 9. Scoped negatives, alternatives, blind spots

### 9.1 Exactly one `"ampfs"` listener — **PASS (scoped)**

The only pointers to the `"ampfs"` string in the slice are `0x40023454` (`ampFsdMain`'s
`ampIpcResRecv` argument), `0x4002491C` (the thread **name** passed to thread-create) and
`0x400549D4` (an `ampIpcInquiryReq` call at `0x40054878` — the ThreadX **client** asking for a
peer, not a listener). The client-side `"amc"` waiter (`0x40054C58`) is a different name. Blind
spots: computed name pointers, a second table built by `movw/movt`, and any string not
byte-identical to `"ampfs"`.

### 9.2 No Linux mailbox address in the APP — **PASS (scoped)**

* `xhalf.literal_refs(0xF1002000)` and `(0xF1003000)` → **0** LDR-literal sites.
* A full MOVW/MOVT pair scan (4-byte adjacent, same Rd) → **0** values in
  `0xF1000000..0xF1003FFF`.
* Raw 4-byte occurrences of `0xF1000000` (223) / `0xF1001000` (8) exist **only at unaligned
  offsets**, i.e. inside instruction bytes, not as words/literals.
* Blind spots: a base computed by arithmetic from another constant; a register-indirect
  mailbox pointer passed in from a table.

### 9.3 Call-graph limits

The index records direct `BL`/`BLX(imm)` only, and `ampFsdMain` has **no** direct `BL` caller
(it is a thread entry reached through a literal). `0x40022E60`/`0x40022D0C` are called through
the veneers `0x402F38F4`/`0x402F38F0` as well as directly. Absence of an indexed caller is
never treated as absence of a call here.

### 9.4 Alternative interpretations considered

1. **"ThreadX replies with its own local index, not the protocol's."** Excluded for the
   client's purpose: the reply value *is* the peer's index by construction (`ampIpcResRecv`
   looks its own name up in the same table), and Linux uses the returned value as an opaque
   handle. The two tables are identical, so 5 is correct in both namespaces.
2. **"The 0x70-byte unit is a coincidence with the DualosIPC transport" (T-125 §2).** Now
   resolved: the ThreadX AMPFS server reads 0x70-byte messages because the Linux AMPFS ioctl
   copies a fixed 0x70 bytes (T-130 §3.3). The 0x70 is the AMPFS message unit, not a shared
   coincidence with the tunnel.
3. **"The parser matches `ampfsd`'s layout after all."** Excluded: `ampFsdWrite` would then
   pass the buffer address as a size; `ampFsdOpen` would read flags from the path word. Both
   are contradicted by the following calls (`write(fh,addr,size)`, `_open(path,flags,0)`).
4. **"The mailbox is not the same memory, so the round trip cannot work."** Open: the
   behavioural interlock is strong but no physical map is available. If a later artifact shows
   two separate blocks with a hardware bridge, only the *name* of the mechanism changes — the
   handler identities and parser layout do not.

### 9.5 Not investigated (deliberately)

Storage geometry, FAT/cluster placement, cache maintenance, execution, the `ampFsc` POSIX
client cluster (`0x40053xxx`–`0x40054xxx`), the DualosIPC tunnel's own command channels, and the
UPD slice.

---

## 10. Corrections / refinements to earlier reports (for the lead, not applied to their files)

1. **T-074 §5.1 / T-125 §2:** `0x40022E60` is not a mailbox reader. It is `ampIpcResRecv`, which
   `memcpy`s from the **receive object's** control slot (`rx_obj+0xF20`) to the caller's buffer.
   The mailbox copy happens in the SGI ISRs (`0x40052884`, `0x4005279C`).
2. **F57 / T-130 wording:** `0xF1002000` is the **Linux** transmit view; the ThreadX receive
   view is `0x3F002000` (SGI 14). The protocol offsets are identical; the base differs.
3. **T-125 §2 "0x70 coincidence, DETECTED only":** superseded — the ThreadX peer *is* the AMPFS
   server, so the 0x70-byte unit is the AMPFS message size by design (0x70 request, 0x70 reply,
   fixed by the Linux ioctl).
4. **T-125 §5 / §8 "ThreadX parser UNKNOWN":** now decided in favour of the `ampmount` layout.

---

## 11. Function index (new, task-scoped)

Roles are **tentative**; each name comes from that function's own `__func__` string and is
consistent with its behaviour. Extents are index-derived; `*` = not in the index (derived here).

| VA | size | tentative role | evidence | confidence | direct BL callers |
|---|---:|---|---|---|---|
| `0x40022778` | 0xE8 | `ampIpcInit` — registry + threads + hw init | `__func__` `0x40ADE475`; calls 0x4005202C/0x40051EA4/0x40052B9C | PROVISIONAL (role) | veneer `0x402F38D8` |
| `0x4002306C` | 0xA8 | `procInquiry` — 0xFFFF name server | `__func__` `0x40ADE4D6`; `strcmp` + index reply | PROVISIONAL | thread entry only |
| `0x40022E60` | 0x1F4 | `ampIpcResRecv` | `__func__` `0x40ADE4C8`; sem[handle] + slot scan | PROVISIONAL | 0x40023088, 0x40023364, 0x40054C70 |
| `0x40022D0C` | 0x138 | `ampIpcResSend` | `__func__` `0x40ADE4BA`; slot reuse + 0x40052AEC | PROVISIONAL | 0x400230F4, 0x4002332C (tail) |
| `0x40022B08` | 0xC4 | `ampIpcInquiryReq` | `__func__` `0x40ADE49C`; handle 0 + channel 0xFFFF | PROVISIONAL | 0x4005487C |
| `0x4005202C` | 0x1A0 | registry build (0x20-B entries + semaphores) | `lsl #5`, `strlen`/`memcpy` | DIRECT (behaviour) | 0x400227C8 |
| `0x40052B9C` | 0x68 | `ampIpc` hardware init (blocks, SGI 14/15, magic) | 0x3F002000/0x3F003000, SGI install | DIRECT | 0x40022808 |
| `0x40052884`* | 0xD4 | await/receive ISR, block A (SGI 14) | reads `0x3F002000`, slot select, `sem[handle]` | DIRECT | installed as SGI 14 |
| `0x4005279C`* | 0xD4 | reply ISR, block B (SGI 15) | reads `0x3F003000`, completes request node | DIRECT | installed as SGI 15 |
| `0x40052A48` | 0x9C | sender A (requests): `0x3F000000` + SGI 12 | literal `0x4950432D`, `mov r1,#0xc` | DIRECT | 0x40022C94 |
| `0x40052AEC` | 0xA4 | sender B (replies): `0x3F001000` + SGI 13 | literal `0x4950432D`, `mov r1,#0xd` | DIRECT | 0x40022E00 |
| `0x4002333C` | 0x114 | `ampFsdMain` — AMPFS server loop | `__func__` `0x40ADE67A`; 42-entry table | PROVISIONAL | thread entry only |
| `0x40023B34` | 0xF8 | `ampFsdWrite` (op 12) | `__func__` `0x40ADE79C`; `ldrd`, `write` | PROVISIONAL (role) / DIRECT (parser) | via table |
| `0x40023E08` | 0x1A4 | `ampFsdOpen` (op 10) | `__func__` `0x40ADE7B3`; `_open` | PROVISIONAL / DIRECT (parser) | via table |
| `0x40023C3C` | 0x1AC | `ampFsdRead` (op 11) | `__func__` `0x40ADE7A8`; `malloc`+`read` | PROVISIONAL / DIRECT (parser) | via table |
| `0x400232B8`* | 0x78 | `ampFsdFuncRet` — reply + debug | `__func__` `0x40ADE66C`; tail to `ampIpcResSend` | PROVISIONAL | all handlers |
| `0x40023218` | 0x40 | volume-prefix + peer path formatter | table `0x40ADE5F0`, 2-byte prefix | DIRECT | `ampFsdOpen` and others |
| `0x40023468` | 0x68 | `ampFsdVersion` (op 40) | replies `0x010104` | DIRECT | via table |
| `0x400247F0` | 0x110 | `ampFsdInit` — creates `ampFsdMain` | `__func__` `0x40ADE813`; thread create | PROVISIONAL | veneer `0x402F39E8` |
| `0x4001019C` | 0xEC | `_open` wrapper (flag translation) | newlib-style mapping | DIRECT | `ampFsdOpen` |
| `0x4002F878` | 0x188 | `_write` front-end | fd check, method `blx` | DIRECT | `ampFsdWrite` |
| `0x400103FC` | 0x54 | `lseek64` wrapper | 64-bit return compare | DIRECT | `ampFsdRead`, `ampFsdWrite` |
| `0x4002D1DC` | 0x48 | fd → FILE lookup | fds 1..0x3C, 16-B stride | DIRECT | `_write`, `_read` |

---

## 12. Remaining uncertainty and the single best next experiment

**Unresolved, in priority order**

1. **Physical identity of the mailbox views** (`0x3F00x000` ↔ `0xF100x000`). The only
   PROVISIONAL link in the endpoint (L7.5). Everything else in L7 is DIRECT.
2. **Buffer-address validity** for `word5`/path pointers: the server uses the peer's pointer
   without translation; whether `ipcAlloc` returns an address valid on both cores depends on
   the shared-memory map (not in this slice).
3. **Runtime execution** of the boot init (static reachability only).
4. The Linux-side sender of the **reply block** (`0xF1003000` + SGI 15) was not identified in
   T-130 (which ioctl uses it) — not needed for the inquiry round trip, which uses SGI 13.

**Single best next experiment → proposed T-133 (bounded, same artifact).**
Find and decode the ThreadX **MMU/memory-map initialisation** for the `0x3F000000` window (and
the peripheral window that Linux sees as `0xF1000000`) — first-level translation-table setup,
section descriptors, or a static register-map table in the APP slice. Success converts L7.5
from PROVISIONAL to DIRECT (or refutes the alias, which would itself be decisive and would
re-open the L7 transport question). It is one subsystem, uses the already-approved slice, needs
no hardware, and is the only remaining link inside the endpoint.

*Fallback if no MMU table is in the APP slice:* the same question against the UPD slice (a
separate, narrower charter: the early-stage MMU setup), or an owner-approved read of public
SoC documentation — not new firmware interaction.

---

## 13. Artifacts and reproduction

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-132-threadx-ampfs-handlers.md` |
| Assertions (165 checks) | `scripts/disassembly/t132_threadx_ampfs.py` |

```sh
python3 scripts/disassembly/t132_threadx_ampfs.py     # exit 0: 165 PASS, 0 FAIL
```

Nothing was written under `firmware/`; no file was executed; no Linear/Notion record was
modified; the legacy `fujifilm-firmware-playground` repository was not read.
