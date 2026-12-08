# T-360 Part B — the AllocNode host's consumption census (XHF-593)

**Task:** XHF-593 (`T-360` Part B), `disassembly-analyst`. **Date:** 2026-12-07.
**Mode:** static, offline, read-only. **No camera, no USB, no live work, no fix work, no Linear write.**
**Inputs:** the hash-pinned 2.00 APP slice
`firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (14,910,464 B, SHA-256
`80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`, re-verified in-script);
the function index; the sealed T-354/T-357 builds
(`build/payloads/t354_install_stage2.bin` `d9dab854…`, `t354_trampoline_placement.bin` `69d9ea0e…`);
the round logs `t351-sink-logger-round-2026-12-07.log`, `t354-stage1/2-2026-12-07.log`,
`t357-round-a-2026-12-07.log`, `t357-a-poll-*`, `t357-round-aw-2026-12-07.log`,
`t359-baseline-2026-12-07.log`; runbook S69–S75 + the dated corrections; the m2s precedent
(`research/checkpoints/2026-12-04-feasibility-map.md` §2, Failure F105; T-313 C-4);
T-269 (`research/disassembly/T-269-ptp-allocnode-reach.md`); T-234/T-236/T-245/T-249;
T-356b (`research/disassembly/T-356b-ownership-and-caller.md`).
**Script:** `scripts/disassembly/t360b_host_consumption.py` (SHA-256 `9ce5e7a1…97aa`;
`--all`, `--check`; `--check` 0 failures). Every range is `[start, end)`, end-exclusive.
`VA = 0x40000000 + file_offset` is **PROVISIONAL**.

---

## 0. Verdict summary

| Claim | Verdict | Grade |
|---|---|---|
| **The k=1 hook-return contract**: the host holds `r4=node, r5=rec, r6=k, r7=free`, `sp=AllocNode`'s 24-B frame, `lr=0x4005C6F0`, the VFS lock held; it consumes `r0` and `r4/r5/r6/r7` after the hook; `r0–r3/ip/flags` are free. | **The contract is exactly the AAPCS callee-saved rule plus the `r0` return and the lock** | **CONFIRMED (DIRECT)** |
| **The delayed-consumer set**: AllocNode's post-hook path and the whole caller chain (`FileDentry2FileID` → `FsOpenFile_S` → `posix_open` → `0x405AD608` → the `0x1008` arm → `posix_close`) run **inside the same request**; only the **next** open/mount consumes the pool/k-slot, and the code line is consumed only by a later #0 execution (no held USB path). | **Immediate consumers only in the 0x1008 request; deferred consumers are request/mount-driven** | **CONFIRMED-scoped** |
| **No periodic AllocNode/FreeNode/open consumer**: the six `AllocNode` BL sites fall in five open/path-walk/mount functions; no timer ISR or periodic thread is among them. | **The AllocNode/file-layer state has no periodic consumer** | **CONFIRMED-scoped** |
| **The T-354/T-357 patch branch's write set**: **zero writes to `r4–r11`/`sp`/`lr`**; no `PUSH`/`STM`; the only memory writes are the DATA save words, the BUF counter/status, the k=1 slot (restored+verified), and the sink word; the CP15 ops are `DCCMVAU`/`ICIALLU`. | **No callee-saved/stack clobber exists** | **CONFIRMED (byte scan of the built image)** |
| **The m2s class (clobbered callee-saved/stack consumed after the hook)** | **REFUTED for the T-354/T-357 install payload and the trampoline handler**; the exact m2s consumer site (`str r3,[r4]` after the hook) is present at `0x4005C71C`, and `r4` is untouched. | **REFUTED (byte-level)** |
| **The m2s class as the wedge cause** | **NOT SUPPORTED**: the round-aw wedge had **zero host traffic** (no next open/mount → no AllocNode/file-layer consumer), and the payload writes no host-consumed register/stack/pool/dentry word. | **REFUTED as the leading cause; the mechanism (the code-line store + `DCCMVAU`) survives** |
| **The ~1/5/<7-min timing gradient** | No single named periodic consumer fits it; the ~5-min USB idle/auto-off boundary fits round A, but T-359 (no install, 7 min) was clean, so it is the **installed state's interaction** with the boundary, not the boundary alone; the faster stage-2/aw wedges do not fit a fixed period. | **UNKNOWN / does not fit a fixed consumer; fits an asynchronous mechanism** |

**Net for the lead:** the host-consumption side **does not supply the m2s clobber**. The
payload branch is AAPCS-clean by construction and by byte scan; the host's live state is
untouched; the round-aw no-traffic wedge eliminates the request-driven consumers entirely.
The surviving candidate is Part A's **(i) the code-address store + `DCCMVAU`**, not **(ii)
host-state corruption**. T-361's S1-long/W-target pair tests the mechanism, and the consumer
side predicts **CLEAR for both under the m2s class** — so any wedge in either round would
refute the m2s class and indict the store/cache form.

---

## 1. The k=1 hook-return contract

### 1.1 The slot, the call site, and the live state

The `0x124A` block starts at `[VFS+0x8AC] = 0x40E4F14C` (record 0's `+0x8AC` = record 1's
`+0x88C`; T-269 §2.4). Its stock value is the k=1 worker `0x4005B8C4`, installed at boot by
`FUN_4005BC7C` (`0x4005BE78 ldr r3,=0x4005B8C4`; `0x4005BE84 str r3,[r4,#0x8AC]`).

`AllocNode` `0x4005C5F4`:

```
0x4005C5F4  E92D40F8  push {r3,r4,r5,r6,r7,lr}   ; 24 B, sp 8-aligned
0x4005C5F8  E2505000  subs r5,r0,#0              ; r5 = rec
0x4005C5FC  E1A06001  mov  r6,r1                 ; r6 = k
0x4005C61C  E59F4168  ldr  r4,=0x40E4E8A0        ; VFS
0x4005C624  E594000C  ldr  r0,[r4,#0xC]          ; lock object
0x4005C634  E12FFF33  blx  r3                    ; LOCK (held across the hook)
0x4005C6B8  E5934004  ldr  r4,[r3,#4]            ; POP: node = [slot+0x87C]
0x4005C6D8  E592388C  ldr  r3,[r2,#0x88C]        ; the hook slot
0x4005C6E4  E1A00005  mov  r0,r5                 ; arg0 = rec
0x4005C6E8  E1A01004  mov  r1,r4                 ; arg1 = node
0x4005C6EC  E12FFF33  blx  r3                    ; <<< the k=1 hook
```

**Live state at the `blx`:** `r0 = rec`, `r1 = node`, `r2 = VFS + 32·k`,
`r3 = slot target`, `r4 = node`, `r5 = rec`, `r6 = k`, `r7 = 0` (free),
`sp = AllocNode`'s 24-B frame, `lr = 0x4005C6F0`, **VFS lock held**
(`[VFS+0x14994]` on `[VFS+0xC]`, released at `0x4005C760`). This matches T-269 §4.3.

### 1.2 The stock worker `0x4005B8C4`

```
0x4005B8C4  E92D4010  push {r4,lr}
0x4005B8C8  E1A00001  mov  r0,r1          ; node
0x4005B8CC  E1A04001  mov  r4,r1          ; save node in r4
0x4005B8D0  E3A02018  mov  r2,#0x18
0x4005B8D4  E3A01000  mov  r1,#0
0x4005B8D8  EBFEC544  bl   0x4000CDF0     ; memset(node,0,0x18)
0x4005B8DC  E1A00004  mov  r0,r4
0x4005B8E0  E8BD8010  pop  {r4,pc}         ; return the node; preserve r4
```

The worker preserves `r4`, clobbers `r0–r2` (caller-saved), and returns the node in `r0`.

### 1.3 The post-hook consumption inside `AllocNode`

```
0x4005C6F0  E2507000  subs r7,r0,#0        ; consumes r0 (the hook return)
0x4005C6F4  1A000005  bne  0x4005C710      ; non-zero -> success
0x4005C710  E59F2074  ldr  r2,=0x40E4E8A0  ; SUCCESS: reload VFS (r2 free)
0x4005C714  E3A03000  mov  r3,#0           ; r3 free
0x4005C71C  E5843000  str  r3,[r4]         ; <<< node->next = 0   (consumes r4)
0x4005C720  E7923281  ldr  r3,[r2,r1,lsl #5] ; in-use head (r1 = k+0x44, reloaded)
0x4005C744  E5834000  str  r4,[r3]         ; append node          (consumes r4)
0x4005C74C  0584506C  streq r5,[r4,#0x6c] ; k==0: node->rec = rec (consumes r4,r5)
0x4005C760  E12FFF32  blx  r2              ; VFS unlock
0x4005C780  E1A00004  mov  r0,r4           ; return the node
0x4005C784  E8BD80F8  pop  {r3,r4,r5,r6,r7,pc}
```

**The exact m2s consumer site is here:** `0x4005C71C str r3,[r4]` — the caller stores
through `r4` (the node) after the hook returns. The m2s v5 was itself the **k=1** payload
(the `0x124A` slot, the same `AllocNode` return — T-258/T-261/T-280), so this is the **same
consumer**, not an analogy. Its failure was precisely a payload that left `r4 = 1`, so this
store hit address 1 ("the store to address 1, the system-level USB death", Failure F105).
The T-354/T-357 install does **not** write `r4`, so `r4` is still the node, and this store is
correct.

**The contract, stated:** preserve `r4–r11`, `sp`, and `lr`'s return; `r0–r3`, `ip` and the
flags are free; `r0` is the return value (non-zero = success); do not re-enter
`AllocNode`/`FreeNode` or the VFS lock. The T-354/T-357 install satisfies every clause (§3).

---

## 2. The delayed-consumer census

### 2.1 Immediate consumers (inside the same `0x1008` request)

| Site | Bytes | What it consumes |
|---|---|---|
| `AllocNode` success | `0x4005C71C str r3,[r4]`; `0x4005C744 str r4,[r3]`; `0x4005C74C streq r5,[r4,#0x6c]` | `r4` (node), `r5` (rec), `r6` (k) |
| `FileDentry2FileID 0x4005C8E8` | `0x4005C934 E1C020F8 strd r2,r3,[r0,#8]`; `0x4005C93C E5804014 str r4,[r0,#0x14]`; `0x4005C940 E5803010 str r3,[r0,#0x10]` | the returned **node** (`r0`) and the **dentry** (`r4`) |
| `FsOpenFile_S 0x40033664` | `0x400336E4 E595341C ldr r3,[r5,#0x41c]`; `0x400336EC E5C43087 strb r3,[r4,#0x87]`; `0x400336F4 EB00A47B bl FileDentry2FileID`; `0x4003370C E5D43088 ldrb r3,[r4,#0x88]`; `0x40033718 E5C43088 strb r3,[r4,#0x88]` | `r4` (dentry), `r5` (rec) |
| `posix_open 0x4002ED9C` | `0x4002EE5C E5920260 ldr r0,[r2,#0x260]`; `0x4002EE68 E12FFF33 blx r3` (the FS open entry) | `r4/r5/r6` (callee-saved; restored by `AllocNode`) |
| `0x405AD608` (the `0x1008` probe) | `0x405AD60C EBE98F06 bl 0x4001122C`; `0x40011294 bl posix_fstat`; `0x400112A4 bl posix_close` | the path buffer and the open handle |
| `0x1008` arm `0x405808B0` | `0x405808B0 EB00B354 bl 0x405AD608`; `0x405808B4 E59D7038 ldr r7,[sp,#0x38]`; `0x405809E8 EB00B306 bl 0x405AD608` | the PTP task's own stack/structs |
| `posix_close 0x4002F49C` | `0x4002F4F8 E5923264 ldr r3,[r2,#0x264]`; `0x4002F504 E5933048 ldr r3,[r3,#0x48]`; `0x4002F528 E12FFF33 blx r3` (FS close) | the open FS object; the close runs in the same request |

All of these run **inside the same `0x1008` open/probe/close request**. They are
**immediate**, not deferred. The payload does not write the node, the rec, the dentry, or the
pool heads.

### 2.2 Deferred consumers (next request / mount / code execution)

* **k=1 slot `0x40E4F14C`** — re-read by `AllocNode` on the **next** open
  (`0x4005C6D8 ldr r3,[r2,#0x88C]`). The payload restores it to `0x4005B8C4` and verifies
  (`0x40E4EFE0..0x40E4EFF4`).
* **Free/in-use pool heads** — consumed by the **next** `AllocNode`/`FreeNode` (a later open
  or a mount). The payload never writes them.
* **Dentry tree** — consumed by the **next** path walk. The payload never writes it.
* **The APP code line `[0x4043B580,0x4043B5C0)`** — consumed by the **next execution of sink
  #0**. T-356b: the only held path is the factory `dosd` debug command (`0x40E17AC4` entry 72
  → `FUN_4066C888` case 5 → `BL 0x4066D060`); no USB/PTP path, and the 27-entry draw table
  and the USB 5-level closure exclude #0. In round A/aw the stored word is the **identical
  stock word** `0xE92D4070`, so even a #0 execution would run stock.

### 2.3 Periodic consumers — none of the AllocNode/file-layer state

The six `AllocNode` BL sites fall in five enclosing functions:

| Enclosing function | Trigger |
|---|---|
| `CreateNodeIntoTree 0x40031D78` | create / path-walk |
| FAT mount `0x40032B30` | mount (card event/boot) |
| `FileDentry2FileID 0x4005C8E8` | every successful file open (k=1) |
| `FindChildInDentryDir 0x40064804` | path scan/insert (k=0) |
| exFAT mount `0x4007C904` | mount (card event/boot) |

**No timer ISR or periodic thread is among them.** The ThreadX **System Timer Thread**
(entry `0x4001FAD8`, T-018) and the UI/ISR timers exist, but they do not call
`AllocNode`/`FreeNode`/`posix_open`; the file-layer state is strictly request/mount-driven.
The camera's ~5-min USB idle / auto-off boundary (S73 note) is a named periodic **candidate**,
but it is not an AllocNode/file-layer consumer.

### 2.4 The round-aw elimination

Round aw (identical word, **zero host traffic** after the install, the camera watched)
**wedged well inside 7 minutes** (S75; `t357-round-aw-2026-12-07.log`). With no host request
there was **no next open, no next mount, no next path walk, and no #0 execution** — so **no
consumer of the AllocNode/file-layer state or the code line ran** after the install. The only
things left running were the camera's internal periodic subsystems and the cache/writeback
hardware. This is the decisive elimination: the m2s class needs a **consumer**, and the
request/mount-driven consumers were all silent.

---

## 3. The payload's writes ∩ the host's consumers

### 3.1 The patch branch's write set (built bytes)

`t354_install_stage2.bin` (`d9dab854…`, 376 B; code 324 B at `0x40E4EF10`). The byte scan
(`t360b_host_consumption.py --all`) finds **0 register writes to `r4–r11`/`sp`/`lr`** and
**no `PUSH`/`STM`**. The eight `STR` sites are:

| Site | Instruction | Target |
|---|---|---|
| `0x40E4EF14` | `str r0,[ip]` | DATA+0 (saved `r0`) |
| `0x40E4EF18` | `str r1,[ip,#4]` | DATA+4 (saved `r1`) |
| `0x40E4EF28` | `str r3,[ip,#0x10]` | BUF+16 (`0x40E4EB10`, the install counter) |
| `0x40E4EF40` | `str r3,[r0,#8]` | DATA+8 (saved CPSR) |
| `0x40E4EFA8` | `str r1,[ip]` | **the sink word `0x4043B580`** (patch) |
| `0x40E4EFE4` | `str r1,[r0]` | **the k=1 slot `0x40E4F14C`** (restore) |
| `0x40E4F000` | `str r1,[r0,#0xc]` | BUF+12 (status = 1) |
| `0x40E4F010` | `str r1,[r0,#0xc]` | BUF+12 (status = 0xE0) |

The CP15 ops: `0x40E4EFAC mcr p15,0,ip,c7,c11,1` (**DCCMVAU**, `ip = 0x4043B580`) and
`0x40E4EFC0 mcr p15,0,r2,c7,c5,0` (**ICIALLU**). The install tail at `0x40E4F02C` loads
`0x4005B8C4` and `ldr pc` — the stock worker, with `lr = 0x4005C6F0` still live.

**Register set used:** `r0, r1, r2, r3, ip`, plus `mrs r3`/`msr cpsr_c`. All caller-saved.
No `r4–r11`, no `sp`, no `lr` write. This matches Part A's independent diff
(`research/patches/T-360a-patch-branch-diff.md` §1: "Stack writes in the entire install
payload: NONE"; "r4–r11/sp/lr were never written").

**Counter overlap (for the telemetry reading):** the install counter is `BUF+16 =
0x40E4EB10`; the handler's first record W0 also lands at `0x40E4EB10` (`BUF+4 + 12`). The
install is one-shot, so a later handler record overwriting the install counter is not a
re-entry hazard; for T-357/T-361 telemetry, `report` at BUF+16 is the install counter only
when the handler count at `BUF+4` is 0 (round A: `hdr_count=0`).

### 3.2 The intersection

| Host-consumed state | Does the patch branch write it? | Verdict |
|---|---|---|
| `r4` (node) — consumed at `0x4005C71C` | no (never written) | **safe** |
| `r5` (rec) — consumed at `0x4005C74C` (k=0) and the callers | no | **safe** |
| `r6` (k) — consumed at `0x4005C748`/`0x4005C720` | no | **safe** |
| `r7` (free) — consumed at `0x4005C6F0`? (`r7` is the return scratch) | no | **safe** |
| `sp` — AllocNode's frame | no (no PUSH/STM) | **safe** |
| `lr = 0x4005C6F0` — the return | no (tail-jump; the worker's `push {r4,lr}` returns it) | **safe** |
| flags (NZCV) — caller-saved | clobbered, but AAPCS-free | **safe** |
| k=1 slot `0x40E4F14C` | **yes** (`str` then verify) | **restored to `0x4005B8C4`, verified; safe** |
| node / pool heads / dentry tree | no | **safe** |
| code line `0x4043B580` | **yes** (`str` + `DCCMVAU`) | consumed only by a #0 execution (no held USB path); identical word in round A/aw; **the mechanism candidate** |
| BUF output span / DATA install span | yes | host tool only (0x1027 telemetry); not an internal consumer |

**The register/stack intersection is empty.** The only host-consumed memory the payload
touches is the k=1 slot (restored+verified) and the code line. Therefore **the m2s class is
refuted for the install payload**: there is no callee-saved/stack clobber to consume later.

### 3.3 The trampoline handler (stage 2 only)

The handler `0x40E4E9A0` (`push {r0-r3,ip,lr}`, CPSR save, `cpsid if`, …) uses
`r0,r1,r2,r3,ip,lr` and **no `r4–r11`**; its stack use is 28 B, balanced. It preserves the
AAPCS callee-saved set too. It runs only if a patched sink fires; in round A/aw the word is
identical (no branch), so the handler is unreachable. In stage 2, T-356b found no held USB
path to #0. So the handler adds no m2s-class clobber in these rounds.

---

## 4. The timing question

### 4.1 The observed gradient (the round record)

| Round | Code write | Host traffic | Result |
|---|---|---|---|
| T-359 baseline | none | 210 polls, 7 min | **CLEAN** |
| T-354 stage 1 (verify-only) | none | session + probe | **CLEAN, no recorded duration** |
| T-357a round A | identical word (no branch) | 149 polls, ~4.9 min | **WEDGE at poll 150 (~298 s)**; switch dead, **LED not red** |
| T-357aw option (a) | identical word (no branch) | **NONE** | **WEDGE well inside 7 min** |
| T-354 stage 2 | the real branch word | none post-install | **WEDGE at ~1 min**; **LED red** |

### 4.2 What fits and what does not

* **The m2s class would need a fixed consumer.** The same payload write set and the same host
  state are present in every wedged round; a fixed periodic consumer would produce a
  **repeatable** time (or a multiple of one period). The observed times are 1 min, ~5 min, and
  <7 min — **not a single period**. The m2s class also has **no clobber to consume** (§3), and
  round aw had **no request-driven consumer at all** (§2.4). So the m2s class fails both the
  intersection and the timing test.
* **The ~5-min USB idle / auto-off boundary** (S73 note: the timer is reset only by standard
  PTP activity, not by `0x1027` reads) **fits round A** (~298 s). But **T-359 baseline (no
  install, 210 polls, 7 min) was clean**: the boundary alone does not wedge. So round A is the
  **installed state's interaction** with the boundary, not the boundary alone — and the
  stage-2 (~1 min) and aw (<7 min) events do not fit the 5-min boundary.
* **The periodic subsystems** (System Timer Thread `0x4001FAD8`, the UI/ISR timers, the
  power-save/auto-off) exist, but **none is shown to consume the payload's write set** (§2.3).
* **What survives:** an **asynchronous mechanism** — the code-line store + `DCCMVAU`
  (Part A's (i)/(a)–(d)) — whose fault lands at a variable time (a later cache/writeback or a
  housekeeping interaction), not at a named consumer's fixed period. The round-aw no-traffic
  wedge and the empty m2s intersection both point here.

**Conclusion:** the timing gradient is **not explained by any named periodic consumer of the
AllocNode/file-layer state**. The only named periodic candidate that fits one round is the
~5-min USB idle boundary (round A), and T-359 shows it is clean without the installed state.
The variable 1/5/<7 times fit the **mechanism**, not a consumer.

---

## 5. T-361 prediction inputs (the consumer side)

| Hypothesis | S1-long (verify-only install, 10-min watch) | W-target (patch branch, store+`DCCMVAU` to a harmless window address) |
|---|---|---|
| **(ii) m2s host-state corruption** | **CLEAR** — the patch branch never runs; no clobber | **CLEAR** — the patch branch's register/stack set is host-safe and the target is not a host-consumed word |
| **(i) code-address store + `DCCMVAU`** | **CLEAR** — no store to the code line | **CLEAR if the code address is the trigger; WEDGE if any store+`DCCMVAU` is the trigger** |
| **Common scaffolding (ICIALLU/verify/install)** | **WEDGE if the scaffolding is the cause** (S1-long is the only test of it) | **CLEAR** (the scaffolding is common to both) |

**Reading the pair (consumer side):**
* **S1-long clears** ⇒ the patch branch is implicated (the m2s class or the store/cache). If
  **W-target also clears**, the **code address** is implicated (the store/cache to the APP
  code specifically) — the m2s class is refuted (the W-target store is harmless) and the
  mechanism is narrowed to the code target.
* **S1-long clears + W-target wedges** ⇒ the **store+`DCCMVAU` form** is implicated regardless
  of address; the m2s class is refuted (the target is a window address; no host consumer).
* **S1-long wedges** ⇒ the **common scaffolding** (the ICIALLU/verify/install) is implicated;
  neither the m2s class nor the code-line store is necessary.
* **Both clear** ⇒ neither the scaffolding nor the patch branch reproduces the wedge; the
  cause is timing/context (the slower 5–7-min rounds), and the m2s class remains consistent
  but unproven.

The **m2s class predicts CLEAR in both rounds**. Therefore **any wedge in either round
refutes the m2s class** (unless the W-target address happens to be host-consumed, which the
design avoids).

---

## 6. Pre-handoff self-check

1. **Bytes/operands/ranges.** The slice and the built install are hash-pinned/re-read; every
   VAs is quoted from the raw words (`0x4005C6EC` `E12FFF33`, `0x4005C71C` `E5843000`,
   `0x4005C6F0` `E2507000`); the install's store set is byte-scanned (0 `r4–r11`/`sp`/`lr`
   writes; 8 `STR`; no `PUSH`/`STM`).
2. **Branch/CFG.** The hook target `0x4005C6D8 ldr r3,[r2,#0x88C]` → `0x4005C6EC blx r3` →
   the payload → `ldr pc,=0x4005B8C4` → the worker → `0x4005C6F0`; the post-hook path is
   followed instruction by instruction. No source-order assumption.
3. **Value/length flow.** The report distinguishes the **slot address** `0x40E4F14C` from its
   **runtime target** `0x4005B8C4`; the **install counter** `BUF+16 = 0x40E4EB10` from the
   **handler record count** `BUF+4 = 0x40E4EB04`. (Note: Part A §3's `0x40E4EB74` is the
   T-350 `BUF+16`; the T-354 build's install counter is `0x40E4EB10`.)
4. **Alternative interpretation.** The strongest alternative to "the m2s class is refuted" is
   a **computed/indirect consumer** not in the direct call graph; it is a documented blind
   spot, but the round-aw no-traffic wedge would still need it to run without host traffic,
   and no such periodic caller exists among the six `AllocNode` sites.
5. **Label/stop condition.** The contract and the write set are **CONFIRMED (byte-level)**;
   the "no periodic consumer" is **CONFIRMED-scoped**; the m2s class is **REFUTED** for the
   install payload; the timing is **UNKNOWN** (does not fit a fixed consumer). The task is
   complete when the contract, the consumers, the intersection and the timing are graded; they
   are, and the runtime-feed question is now T-361's.

---

## 7. Evidence index (exact VAs / bytes)

| Item | Value | Source |
|---|---|---|
| k=1 slot | `0x40E4F14C` (window off `0x124A`) | T-269 §2.4 |
| stock k=1 worker | `0x4005B8C4` (`E92D4010 … E8BD8010`) | slice |
| `AllocNode` | `0x4005C5F4`; hook `blx` `0x4005C6EC`; return `0x4005C6F0` | slice |
| post-hook consumer | `0x4005C71C str r3,[r4]`; `0x4005C744 str r4,[r3]`; `0x4005C74C streq r5,[r4,#0x6c]` | slice |
| callers | `0x40031DB4`, `0x40031F44`, `0x40032C10`, `0x4005C908`, `0x40064AB4`, `0x4007C9E4` | slice |
| caller functions | `0x40031D78`, `0x40032B30`, `0x4005C8E8`, `0x40064804`, `0x4007C904` | index |
| stage-2 install | `build/payloads/t354_install_stage2.bin` `d9dab854…`, 376 B | manifest |
| install store set | 8 `STR` at `0x40E4EF14/18/28/40/A8/E4/F000/F010`; 0 `r4–r11`/`sp`/`lr` writes | `t360b_host_consumption.py` |
| DCCMVAU / ICIALLU | `0x40E4EFAC` `mcr p15,0,ip,c7,c11,1`; `0x40E4EFC0` `mcr p15,0,r2,c7,c5,0` | built image |
| tail literal | `0x4005B8C4` | built image (pool) |
| m2s precedent | v5 loaded `r4/r5`, never restored; caller's `str r3,[r4]` with `r4=1` | Failure F105; checkpoint 3 §2 |
| C-4 gate | widened ABI classifier for `r4–r11`/`sp`/`lr` writes | T-313 |
| round record | T-359 clean 7 min; round A ~298 s; aw <7 min; stage 2 ~1 min | S73–S75 |

**Scanned classes / blind spots:** direct `BL`/`BLX(imm)` callers, the five enclosing
functions, the post-hook instruction path, the built install's register/memory write set, and
the post-open caller chain. **Not visible:** computed/indirect callers of `AllocNode`/`posix_open`
(the index covers 38.5 % of bytes, direct edges only), Thumb-only code, and the runtime
contents of the window (the slot, the pool). The negative on periodic consumers is scoped to
the held direct-call graph and the five identified enclosing functions.

---

## 8. Single best next experiment

**T-361's W-target** (the patch branch byte-identical except the store + `DCCMVAU` target a
harmless cited window address). From the consumer side it is the clean test of the surviving
mechanism: the host's delayed-consumer set is **empty of the payload's register/stack writes**,
so a **W-target wedge** cannot be an m2s-class fault — it would indict the store/cache form
itself (and, with **S1-long clearing**, exclude the common scaffolding). A **W-target clear**
with **S1-long clearing** narrows the cause to the **code address** specifically. Run
S1-long first (10-min watch) to clear the scaffolding, then W-target.

*Offline, read-only, no camera. The lead integrates this with Part A's write set and the
menu hypotheses; the canonical grades are the lead's.*
