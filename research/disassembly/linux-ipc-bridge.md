# Linux ↔ ThreadX dual-OS IPC bridge (static disassembly)

**Task:** recover the inter-core IPC mechanism between the OpenWrt connectivity OS
(AMP secondary core) and the ThreadX camera core — transport framing and the
command set — as a follow-up to `research/firmware-format/linux-rootfs.md` §6.

**Status:** investigative, **pending independent validation**. `CONFIRMED (static)`
headings are the author's bounded static observations, not lead-promoted findings.
The ThreadX→Linux shell-command channel is distinct from externally reachable
host→ThreadX execution; no device test or independent recovery is shown.
Proposed shared-file deltas in §6; no single-writer files edited.

**Date:** 2026-11-13. **Tool:** REA (`rea-agents@6.7.0`) driving **Ghidra 12.1.4**
headless (ARM, ELF). Read-only; binaries inspected, never executed.

## 1. Provenance

Both binaries are from the decompressed 2.00 SquashFS rootfs
(`squashfs_0x86C3D20-0x8FD2820.bin`, see linux-rootfs.md §1):

| Binary | rootfs path | SHA-256 | Ghidra image base |
|---|---|---|---|
| `libdualosipc.so.1.0.0` | `/usr/lib/` | `27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa` | `0x10000` |
| `systemipcd` | `/usr/bin/` | `87881f377a349c0a7b2ab41b3566b0dc052d7ffdb067d1ad02c66f7a1d728a82` | `0x10000` |

Evidence IDs (REA/Ghidra session): `DualosIpc_ChannelSend`
`ev_32f97998…`; `GetShareMemoryInfo` `ev_5cd2119f…`; connect `ev_e01a7642…`;
systemipcd cmd handler `ev_76e47b4f…`. Pseudocode is Ghidra output, not source.

## 2. Transport layer — `libdualosipc.so.1.0.0` — CONFIRMED (static)

A request/response tunnel over **physically shared memory** plus a doorbell.

- **Shared memory** (`DualosIpc_GetShareMemoryInfo`): `gShareMemBase =
  ipcSharememMap() + 0x400000`, `gShareMemSize = ipcSharememSize() - 0x400000`.
  The physical base comes from the lower `ipc*` primitive layer (imported:
  `ipcSharememMap`, `ipcSharememSize`, `ipcIcatmemMap`, `ipcAlloc`, `ipcResRecv`,
  `ipcInquiryReq` — not resolved in this slice; a kernel/driver mmap). The first
  4 MiB (`0x400000`) is reserved; usable tunnel memory starts above it.
  `DualosTunnel_Phy2VirtMmap` maps that physical region into the process.
- **Channel object** (offsets observed in `DualosIpc_ChannelSend`): `+0x20`→tunnel
  handle, `+0x24`→channel id, `+0x27`→a caller flag, `+0x28/+0x2c`→reply words
  (flag selects which), `+0x30`→second reply word, `+0x50`→a tag u32, `+0x58`→the
  **shared request buffer** (payload memcpy destination), `+0x60`→sequence
  counter, `+0x74`→reply semaphore, `+0x7c`→send mutex.
- **Send path** (`DualosIpc_ChannelSend(chan, buf, len, *out_a, *out_b, flag)`):
  take mutex → `memcpy` payload into the shared buffer at `chan+0x58` → build a
  **6-word descriptor** `{0xABCDEF11, channel_id, len, tag(+0x50), 0, seq}` →
  `DualOsTunnelClient_Send` (doorbell to the other core) → wait on semaphore
  (40 s timeout) → read reply words back from `chan+0x28/+0x2c/+0x30`.
  **Framing magic = `0xABCDEF11`.**
- **Connect/handshake** (`DualOsTunnel_Linux_ConnectToThreadxTunnelServer`): polls
  a status byte (`chan[6]`) set by the ThreadX side; retries a "check" send ~10×
  at 200 ms, then waits up to ~5 s (`0x1f5`×10 ms) for the ready flag.

So Linux-side data crosses to the ThreadX core by being copied into a shared
physical buffer and announced via a small magic-tagged descriptor + doorbell,
with a blocking reply. Direction here is **Linux → ThreadX request/response**.

## 3. Command layer — `systemipcd` `LinuxSystemipcd_CmdChannelServerCB` — CONFIRMED (static)

`systemipcd` registers a **server** callback (`FUN_00010bfc`, string
`LinuxSystemipcd_CmdChannelServerCB`) that the **ThreadX side invokes** over the
channel. Message = `{u32 msgId, payload…}`. The handler dispatches on `msgId`:

| msgId | Action | Notes |
|---|---|---|
| `0x22220001` | `popen(payload, "r")` | appends ` &` (background); fire-and-forget |
| `0x22220002` | `popen(payload, "r")`, **capture stdout** | up to `0x3FC` (1020) bytes returned in the reply buffer |
| `0x22220011` | `popen(payload + " >> /dev/ttyS1", "r")` | appends ` &` too |
| `0x22220012` | `popen(payload + " >> /dev/ttyS1", "r")` | logged to serial |
| default | rejected | prints "Unknow SYSTEM Ch MsgId" |

Reply codes written back: `0x33330001` (ok), `0x33330002` (ok + output),
`0x44440001` (popen/exit failure). The payload string is used **verbatim as a
shell command**; there is **no validation, allow-list, or sanitization**.

**This is a ThreadX→Linux remote-shell-execution channel:** the camera core can
run arbitrary OpenWrt shell commands as root on the connectivity core and read
their output. `systemipcd` also handles disk mount/unmount
(`iAMW_Os_MountDiskEx`/`UnmountDiskEx`, the `ampmount`/AMPFS plumbing).

## 4. Protocol constants (observed)

- Tunnel descriptor magic: `0xABCDEF11`
- System command channel msgIds: `0x22220001/02/11/12`
- Replies: `0x33330001`, `0x33330002`, error `0x44440001`

## 5. Relevance to the research goals

- **Modification (H12), direction matters.** The transport proves host(Wi-Fi)-side
  bytes are copied into memory the camera core reads, under a defined descriptor
  protocol — but it is a structured RPC, not a write-anywhere primitive; whether
  any request lands host bytes at an executable address is a **ThreadX-side**
  question (the server handlers in the main app), not decidable from these Linux
  binaries. Separately, the command channel is a powerful lever: a modified
  ThreadX app — or any party able to inject a `0x2222xxxx` message on the tunnel
  — gets **root shell execution on the Linux core**. The trust between cores is
  unconditional in this direction.
- **Recovery (H13):** unchanged. This bridge requires both OSes already running
  (ThreadX main up, Linux up); it is not a pre-main or cold-recovery path.
- **New lead:** the `ipc*` primitive layer (`ipcSharememMap`, `ipcInquiryReq`, …)
  is the actual kernel/driver interface to shared memory and the doorbell. It is
  imported, not in these slices — resolving it (kernel module in the rootfs, or
  the ThreadX-side tunnel server) would pin the physical shared-memory address
  and whether it relates to the ThreadX `0x3F000000` boot window (items 36–37).

## 6. Proposed deltas for the research-lead (not applied)

- **hypotheses.md H12:** add the dual-OS IPC bridge as CONFIRMED (static):
  shared-memory request/response tunnel (magic `0xABCDEF11`) + a ThreadX→Linux
  command channel that runs arbitrary shell via `popen` (`0x2222xxxx`). Note the
  host-bytes→executable-address question stays on the ThreadX side; the Linux
  command channel is an unconditional root-exec lever between cores.
- **Next experiment (ThreadX side, existing approved APP slice):** find the
  main-app peer that *emits* `0x2222xxxx` / consumes `0xABCDEF11` to map the
  camera core's half of this protocol and what drives the shell channel.

## 7. Reproduction

Open each binary in REA with `provider_id: "ghidra"` (both need an explicit
provider — Hopper is also registered). Key procedures: `DualosIpc_ChannelSend`,
`DualosIpc_GetShareMemoryInfo`, `DualOsTunnel_Linux_ConnectToThreadxTunnelServer`
(`0x1357c`) in the lib; `0x10bfc` (`LinuxSystemipcd_CmdChannelServerCB`) in
`systemipcd`. Symbols via `objdump -T`.

## 8. ThreadX-side peer (APP slice) — CONFIRMED (static)

Traced in the approved 2.00 main-app slice (`main-app_0x8FE3D20-0x9E1C120.bin`,
SHA-256 `80350bd2…d923`), opened in Ghidra as raw-binary ARM @ `0x40000000`
(link base, PROVISIONAL per item 13). Evidence IDs: send primitive
`ev_52b44b9a…`, mount caller `ev_d18c44e9…`, unmount caller `ev_27e713f0…`,
constant search `ev_db0155f9…`.

- **ThreadX send primitive `FUN_40643998(msgId, payload, len, *out_buf, *out_len)`**:
  gets a channel message buffer (`FUN_4061a03c(*DAT_40643abc)`), writes an
  **8-byte header `{msgId:u32, len:u32}`**, `memcpy`s the payload after it, and
  requires `len + 8 < 0x41` — so **a control message is ≤ 64 bytes total (payload
  ≤ 56)**. It then calls the lower tunnel send `FUN_4061a064(chan, buf, len+8,
  &reply, …)` and classifies the reply status word: `-0xf`/`-0xd` = success with
  returned `{ptr,len}` data; `-0xe`/`-0xc` = success no data; else error. This is
  the camera core's equivalent of the Linux `DualosIpc_ChannelSend`.
- **The framing magic `0xABCDEF11` is not a literal word anywhere in the APP
  slice** (full 14,910,464-byte search, 0 hits). It is produced *below*
  `FUN_4061a064` (the ThreadX tunnel-client layer), consistent with the Linux
  side where the magic is written by `DualOsTunnelClient_Send`, not the channel
  API. So the tunnel layer that stamps `0xABCDEF11` is either deeper in this
  slice (built via `MOVW/MOVT`, not a pooled word) or in the ThreadX RTOS layer.
- **Two resolved command callers** of `FUN_40643998`:
  - `FUN_40615954(disk)` — **mount a Linux disk**: guard `FUN_406433a8()`
    ("Linux OS initialised?"), else logs *"Linux mount fail: Linux OS not
    initial"*; sends msgId **`0x22220001`** with a 4-byte disk-letter payload;
    failure logs *"Linux Mount %c fail"* (strings at `0x40c0d5bf/e7/fc`).
  - `FUN_406159e4(disk, …)` — paired **unmount/notify** (fire-and-forget: null
    out-params).
  - Only two *direct* callers resolve; indirect/computed callers are a known
    blind spot.

**Two distinct channels (resolved).** `FUN_40643998`'s callers ride a **control
channel** (`*DAT_40643abc`): mount (`0x22220001`) and unmount (`0x22220002`) —
msgIds are channel-local, so these numbers do **not** mean the `popen` ops of §3.
The shell channel has its own, separately identified ThreadX sender.

- **`HceWiFi_LinuxCommand` = `FUN_405e6304`** (entry `0x405e6304`, non-contiguous
  body `0x405e613c–0x405e62bb` + `0x405e6304–0x405e633b`; evidence
  `ev_3a1e954b…`). Named by its own literal pool (string `HceWiFi_LinuxCommand`
  at `0x40c05217`); logs the command it sends via **`[Linux command:%s]`**
  (`0x40c0528d`). It emits on the **Cmd (shell) channel** through
  `FUN_40617bb8(chan, msgId, 0)` using msgIds **`0x22220002`** (`DAT_405e62e4`,
  capture-stdout) and **`0x22220011`** (`DAT_405e62f0`, ` >> /dev/ttyS1`) — the
  exact ids serviced by `systemipcd`'s no-validation `popen` handler (§3).
  `FUN_40617bb8` is the Cmd-channel send primitive (distinct from the control-
  channel `FUN_40643998`).
- **Command surface:** `HceWiFi_LinuxCommand` has **5 resolved callers**
  (`0x4052241c`, `0x40582d68`, `0x405fa7c0`, `0x40615b9c`, `0x4061802c`) plus ≥1
  unresolved (indirect) — a broadly used internal command path, not a one-off.
- **Concrete command observed:** the APP slice contains the literal shell string
  **`` kill `pidof ablinuxmain` ``** (`ablinuxmain` = the Linux main process),
  alongside lifecycle strings `WiFiMain_LinuxStartIPCs`, `HceWiFi_LinuxBoot`,
  `Linux is ready, activate process`, and IPC-server names `WiFiMonitor` /
  `WiFiMain` / `BTMain` / `PTPIP` / `WiFi EMI`. So the camera core uses this
  channel to boot, start IPC servers on, and kill processes inside the Linux
  core via shell.

**Conclusion (CONFIRMED end-to-end):** the camera core (ThreadX) has a named
routine, `HceWiFi_LinuxCommand`, that ships arbitrary shell-command *strings* to
the Linux `systemipcd` Cmd channel, which runs them verbatim as root via `popen`
(§3). This **resolves** the §5/§6 open "which core emits on the shell channel"
question: the ThreadX→Linux root-shell channel is real and actively used. It
does **not** bear on the reverse direction (host/Linux → ThreadX code exec),
which stays a separate ThreadX-server question.

**Updated proposed delta (supersedes §6 bullet 1's implication):** hypotheses.md
H12 can record the ThreadX→Linux root-shell channel as CONFIRMED end-to-end
(`HceWiFi_LinuxCommand` → Cmd channel `0x22220002/11` → `systemipcd` `popen`),
with 5+ in-firmware call sites and a concrete `kill`pidof ablinuxmain``
example. The host→ThreadX-exec question (the modification lever's other half)
remains open and ThreadX-server-side.

## 9. ThreadX tunnel SERVER / receive side (reverse direction) — CONFIRMED (static)

The peer of the Linux client (`DualOsTunnel_Linux_ConnectToThreadxTunnelServer`,
§2). Located via string anchors in the APP slice: `DualOsTunnelServer_Init`
(`0x40c135b4`), `DualOsTunnel_Server_Thread` (`0x40c135e4`),
`TunnelServer:Get 0:%x…` (`0x40c13b9c`). The receive loop that both the server-
thread name and the `TunnelServer:Get` log reference is one function:
**`DualOsTunnel_Server_Thread` = `FUN_4064460c`** (`0x4064460c–0x40644a97`,
evidence `ev_9fbd34bb…`). The APP also carries the Linux callback names
`LinuxSystemipcd_CmdChannelServerCB` (`0x40c0dbb4`) and
`LinuxSystemipcd_CtrlChannelServerCB` (`0x40c134a0`) — confirming the two Linux
server channels (Cmd = shell §3, Ctrl = mount §8).

Loop (per tunnel object `param_1`; receive buffer at `+0x120`, 8 words):

1. `thunk_FUN_40022e60(param_1+0x10, …, param_1+0x120)` — **blocking receive**
   of an 8-word descriptor from the other core into `+0x120..+0x13c`.
2. Log `TunnelServer:Get` with those 8 words.
3. Dispatch on **word[0]** (`*(param_1+0x120)`), a **closed opcode set**:
   - `0xABCDEF01` — connect/handshake: sets state flags, runs `FUN_406440f8`/
     `FUN_4064449c`, and if `*(param_1+0x3c)` is non-null calls it `(state)`
     (a connection-state callback).
   - `0xABCDEF11` / `0xABCDEF12` — **data message** (see below).
   - `0xABCDEF21` — channel-ready query (sets a ready flag from the channel
     table; no dispatch).
   - `0xABCDEFFF` — disconnect/teardown (clears flags).
   - any other value — **ignored** (falls to `LAB_40644804`, no action). So an
     arbitrary first word cannot drive the dispatch; the magic family is checked.
4. Reply/semaphore post (`FUN_400465c0/c8` on `+0x1e8`) unless it was a
   disconnect.

**Data path (`0xABCDEF11`/`0xABCDEF12`) — the security-relevant part:**
```
chan_id = *(int*)(param_1+0x124);          // word[1], straight from the peer
slot    = *(int*)(param_1 + (chan_id + 0x6c)*4);   // channel table @ obj+0x1b0 + id*4
if (slot != 0) {                            // channel registered?
    disp = (word[0]==0xABCDEF11) ? *(code**)(param_1+0x1d0)
                                 : *(code**)(param_1+0x1d4);
    disp(slot, word[3], word[2], word[5]);  // descriptor words passed through
}
```
- Observations (CONFIRMED static): the **channel id is taken verbatim from the
  peer-supplied descriptor and used as an unchecked array index** into the
  tunnel object's per-channel table; the entry found there is passed as the
  first argument to a **fixed dispatch function pointer** (`+0x1d0`/`+0x1d4`,
  populated at channel registration — not peer-controlled), together with
  peer-controlled descriptor words `word[2/3/5]`.
- Inference / PROVISIONAL concern: no bounds check on `chan_id` is visible in
  this function, so a peer that can emit on the tunnel could index out of the
  channel table (`obj + (chan_id+0x6c)*4`) and, if that out-of-range slot reads
  non-zero, cause the dispatcher to be invoked with an attacker-influenced
  "channel object" pointer. Whether that yields a controlled call / memory
  corruption depends on (a) whether `thunk_FUN_40022e60` or the transport
  constrains `chan_id` upstream, and (b) what the dispatch trampoline at
  `+0x1d0`/`+0x1d4` does with `arg0`. Both are **not yet analyzed** — this is a
  lead, not a demonstrated exploit. The dispatched pointer itself is fixed, so
  this is not a direct "peer supplies the callee address" primitive.

**Relevance to H12 (reverse direction):** the mechanism that would let
Linux-side (or host-influenced) bytes affect ThreadX control flow is now
located and named: `DualOsTunnel_Server_Thread`'s data dispatch. It is a
structured, opcode-validated RPC with a **function-pointer dispatch keyed by a
peer-supplied, unbounded channel index** — the exact shape worth auditing for a
Linux→ThreadX escalation, but no arbitrary-exec primitive is proven from this
function alone.

**Proposed deltas for research-lead:** record §9 as CONFIRMED (static) for the
receive/dispatch structure; open a PROVISIONAL sub-item for the unchecked
`chan_id` index as a Linux→ThreadX attack-surface lead, with the two concrete
follow-ups above (transport-side id validation; the `+0x1d0/+0x1d4` dispatch
trampolines).

### 9.1 Dispatch lead chased — severity downgraded (static)

Followed the two §9 questions. Evidence: receive primitive `FUN_40022e60`
(`ev_b647b8c9…`), tunnel-object constructor `FUN_40643d48` (`ev_65465b8f…`),
`DualOsTunnelSet_Init` `FUN_40644b68` (`ev_a18df44a…`).

- **Object layout fixes the "dispatch pointer" reading.** The tunnel object is a
  **`0x1f0`-byte heap allocation** (`thunk_FUN_40021010(1,0x1f0)` in the
  constructor `FUN_40643d48`). The server loop's channel-table index
  `obj + (chan_id + 0x6c)*4` = `obj + 0x1b0 + chan_id*4`, so **16 in-bounds
  slots** fill `0x1b0..0x1ef` exactly. The "dispatch pointers" `+0x1d0` / `+0x1d4`
  are therefore just **channel-table slots 8 and 9** (`0x1b0 + 8*4`, `+9*4`) —
  fixed, in-bounds, written at channel registration.
- **The callee is NOT peer-controlled (main worry disproven).** On a data
  message the opcode only *selects which fixed slot* supplies the callee — slot
  8 for `0xABCDEF11`, slot 9 for `0xABCDEF12`. The peer's `chan_id` word selects
  the **first argument** (`slot[chan_id]`), not the called address. So this is
  not a "peer supplies the function pointer" control-flow-hijack primitive.
- **Receive primitive does not bound the id (confirmed).** `FUN_40022e60` copies
  a fixed **`0x70` (112)-byte** sender message into the server buffer and returns;
  it never inspects word[1]. Delivery is gated only by which tunnel mailboxes are
  registered (its `uVar8 < count` scan); the `chan_id` *field inside the payload*
  is free. So `chan_id` is genuinely attacker-settable and unclamped.
- **Residual surface = an out-of-bounds READ, dispatcher-dependent.** For
  `chan_id >= 16`, `obj + 0x1b0 + chan_id*4` reads **past the 0x1f0 allocation**;
  that OOB word becomes **arg0** to the fixed slot-8/9 dispatcher. Weaponizability
  depends entirely on what that dispatcher does with arg0 (if it dereferences it
  as an object with its own vtable/fptr, an attacker who can also groom heap
  bytes after the object could reach a controlled call — a multi-step
  type-confusion chain, none demonstrated). The slot-8/9 dispatcher handler is
  installed by a channel-registration call **not located**. Excluded by
  inspection: the constructor `FUN_40643d48`, `DualOsTunnelSet_Init`
  `FUN_40644b68`, the channel-semaphore setup `FUN_406440f8`, and the
  connect-request sender `FUN_4064449c` — none write `obj+0x1d0/0x1d4`. The
  `…CmdChannelServerCB`/`…CtrlChannelServerCB` name strings are loaded only by
  small MOVW/MOVT trampolines adjacent to the send primitives (`FUN_40617bb8` /
  `FUN_40643998`), not by a registration table, so they don't lead to the
  install site either. Finding it needs the register-API trace or runtime —
  beyond a cheap static hop.

**Net:** the §9 lead is **downgraded** from "function-pointer dispatch keyed by
peer input" (which read like direct control-flow hijack) to "**unchecked channel
index → OOB heap read → arg0 of a fixed dispatcher**" — a real memory-safety lead
for a Linux→ThreadX escalation, but not a proven exploit and not a direct
callee-control primitive. Closing it needs (a) the slot-8/9 dispatcher handler
(the channel-registration call that writes `obj+0x1d0/0x1d4`) and (b) heap-layout
reasoning about what follows a `0x1f0` tunnel object — both beyond static
certainty here; a runtime/emulation step would settle it.

The §9 "Observations" bullet above overstated the callee as peer-reachable;
§9.1 supersedes it: the callee is fixed (slot 8/9), only arg0 is index-driven.
