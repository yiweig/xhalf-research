# T-356 Part B — the stage-2 window spans' ownership and the #0 caller (XHF-590)

**Task:** XHF-590 (`T-356` Part B), `disassembly-analyst`. **Date:** 2026-12-07.
**Mode:** static, offline, read-only. **No camera, no USB, no live work, no fix work, no Linear write.**
**Inputs:** the hash-pinned 2.00 APP slice
`firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (14,910,464 B, SHA-256
`80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`, re-verified in-script);
the function index `research/tooling/firmware-2.00-app-index.json`; the sealed T-354 artifacts
(`build/payloads/t354_manifest.json`, `t354_trampoline_placement.bin`, `t354_install_stage2.bin`);
the round logs `research/captures/t354-stage1-2026-12-07.log`,
`t354-stage2-2026-12-07.log`, `t351-sink-logger-round-2026-12-07.log`; runbook S69–S72 and the
dated corrections; T-345 (`research/validation/T-345.md`); T-216/T-245/T-261 (span provenance);
T-353b (`research/disassembly/T-353b-sink-reachability.md`).
**Script:** `scripts/disassembly/t356_census.py` (SHA-256 `1a7d8980…3501`; `--spans`, `--caller`,
`--check`; `--check` 0 failures). Every range is `[start, end)`, end-exclusive. The VA mapping
`VA = 0x40000000 + file_offset` is **PROVISIONAL**.

> **Consequence check first.** The spans are **outside** the APP slice
> `[0x40000000,0x40E38400)`: `0x40E4E900` and above are **runtime RAM** (the `0x1027` window /
> VFS objects), not bytes in the app file. "Held-image reference" therefore means a **constant
> in the held code** that names a span address. The stock content of the spans is not in the
> file to read; it is initialised at boot (S29: power-cycle-volatile).

---

## 0. Verdict summary

| Question | Verdict | Grade |
|---|---|---|
| **Q1 — static ownership** of the three spans | **No constant reference of any class** (aligned word, LDR-literal pool word, MOVW/MOVT, ADR, B/BL/BLX-imm) names any address in any span. 0 across the board. The spans are inside the VFS file-record objects. | **CONFIRMED-scoped** |
| **Q1 — T-348's proof vs the full spans** | T-348 proves **two 16-B spots only** (`0x9FE`/`0x40E4E900` and `0xBFE`/`0x40E4EB00`), across **one unplug→use→replug arc, no power cycle**. The full 432 B / 416 B spans and the install span `0x100E` are **not proven**; power cycles remain volatile. | **CONFIRMED (record restated)** |
| **Q1 — reuse/overwrite in USB within ~1 min** | The **stubs span is inside OBJ0's 0x200-B long-name buffer** (F71 unbounded copy can reach it). The output and install spans are in the object **tails** with **no known writer beyond the install payload itself**. No overwrite was observed in the T-354 arc; stage 1 held with the same spans occupied. | **PARTIAL / UNKNOWN** |
| **Q2 — who calls #0 in USB mode** | The held image has **exactly one** path to `0x4043B580`: the factory **`dosd` debug command** (`FUN_4066C888` case 5). The draw-callback table `0x404E40A8` does **not** contain #0 and its 4-level closure does **not** reach it. #0 is **not** in the USB/PTP 5-level direct closure. | **UNSUPPORTED (scoped)** |
| **Q2 — ~1-minute timing** | No OSD redraw timer or other periodic edge to #0 exists in the held direct/closure graphs. The identified path is a command shell fed by a command queue, not a timer. The ~1 min does **not** fit any identified #0 path. | **UNKNOWN** |
| **Q3 — prediction inputs** | Supplied: `H-C` (runtime dispatch / #0 executes), `H-W` (install write/flush), `H-S` (span write corrupts a then-executed stub), `H-X` (unrelated). Prediction table in §3. | — |

**Net for the lead:** the T-345 "runtime-registered draw site" blind spot does **not** hide an
OSD path to #0. It hides the **debug command shell** — the only route to #0 is a factory `dosd`
command. On the held image, **#0 should not fire in USB mode**. That makes the stage-2 wedge,
if reproducible, point at the **install's own write/flush to `0x4043B580`'s line** (or at an
unseen dispatch), not at the trampoline's execution. T-357a is the clean discriminator.

---

## 1. Q1 — the spans' ownership

### 1.1 Geometry (re-derived from the T-216/T-245/T-261 literals)

The VFS object is `VFS = 0x40E4E8A0`; its file records are `OBJ0 = 0x40E4E8B8`,
`OBJ1 = 0x40E4ECE8` (stride `0x430`). Each record has a **0x200-byte long-name buffer**
`[OBJ, OBJ+0x200)` (T-255/T-280), a short-name field at `+0x200`, and a `+0x400` block.

| Span | Range | Window off | Containing object | Overlaps |
|---|---|---|---|---|
| stubs/handler | `[0x40E4E900, 0x40E4EAB0)` (432 B) | `0x9FE` | `OBJ0+0x48 … OBJ0+0x1F8` | **inside OBJ0's long-name buffer `[0x40E4E8B8,0x40E4EAB8)`** |
| output/buffer | `[0x40E4EB00, 0x40E4ECA0)` (416 B) | `0xBFE` | `OBJ0+0x248 … OBJ0+0x3E8` | OBJ0 tail; **no** long-name overlap |
| install image (stage 2) | `[0x40E4EF10, 0x40E4F088)` (376 B) | `0x100E` | `OBJ1+0x228 … OBJ1+0x3A0` | OBJ1 tail; **no** long-name overlap |
| install span (task) | `[0x40E4EF10, 0x40E4F090)` (384 B) | `0x100E` | `OBJ1+0x228 … OBJ1+0x3A8` | OBJ1 tail; **no** long-name overlap |
| install span (layout B) | `[0x40E4EF10, 0x40E4F0C0)` (432 B) | `0x100E` | `OBJ1+0x228 … OBJ1+0x3D8` | OBJ1 tail; 0x28 B below `OBJ1+0x400` |

The known live writer `strb r3,[r2,#0x200]` at `0x40034DE4` writes the **short name** at
`OBJ+0x200` (`OBJ0+0x200 = 0x40E4EAB8`, just past the stubs span; `OBJ1+0x200 = 0x40E4EEE8`,
0x28 B before the install span). The **long-name** copy is the unbounded one (F71/T-255); on
OBJ0 it reaches the stubs span directly, and an overrun past `+0x200` could reach OBJ1's
install span with a name longer than `0x228` bytes.

### 1.2 The held-image constant census (re-run, six classes)

`t356_census.py --spans` scans the whole 14,910,464-byte slice for every address in each span:

| Class | stubs | output | install |
|---|---|---|---|
| aligned raw 32-bit word (offset ≡ 0 mod 4) | **0** | **0** | **0** |
| LDR/LDRB/LDRH pc-relative **pool word** | **0** | **0** | **0** |
| **MOVW/MOVT pair** | **0** | **0** | **0** |
| **ADR** (`ADD/SUB pc,#imm`) | **0** | **0** | **0** |
| **B/BL/BLX(imm)** target | **0** | **0** | **0** |
| unaligned byte pattern (coincidence, not a constant) | 2 | 3 | 0 |

The only "hits" are **unaligned** byte sequences (e.g. `00 EA E4 40` at `0x40022C16`), which are
not address constants and cannot be a load base. This reproduces T-216/T-245's "0 constant
references" over the new exact extents. **Scope of the negative:** it resolves constants and a
bounded dataflow; it cannot see a **pointer-argument write** (a function receiving `VFS`/`rec`
and writing anywhere in the object), a caller-computed base, Thumb-only code, or the 61.5 % of
bytes without index records (T-245 §4.3). This is exactly the writer class §1.4 addresses.

### 1.3 What T-348 proved — and what it did not

T-348 (runbook S69, log SHA `3de30ff8…`) wrote a 16-B marker (`T348-M2-RAMTEST1`) at **two**
locations — `0x9FE` (`0x40E4E900`) and `0xBFE` (`0x40E4EB00`) — after a backed-up zero-fill
read, held an in-USB-mode M1 control for the full stated **120 s**, then ran **one**
unplug→Classic-Negative shot→film-lever review→replug arc (**no power cycle**) and read the
marker back **byte-exact at both locations**. The pool-head fingerprint line was **withdrawn as
corroboration** by the dated correction (an unchanged in-use head is also a fresh-boot value).

Therefore, **proven:** those two 16-B spots persist across **that arc class**. **Not proven:**
the other 400 B of the stubs span, the other 400 B of the output span, the entire install span
`0x100E`, any longer arc, and any power cycle (S29 "power-cycle-volatile" stands). The
within-session readbacks in the T-354 rounds are **immediate** (write→readback in the same
round), not delayed; the T-348 120-s M1 control is the only delayed within-session hold, and it
covers one 16-B spot.

### 1.4 Historical freshness / zeroing / reuse in USB mode

* **What zeroes the spans between sessions:** a power cycle re-initialises the window (S29;
  T-236 §4.3). The T-245 output pre-state is zeros except the seed words; the mount does not
  touch the gap. The spans are **BSS-like volatile RAM**, not persisted.
* **The one known runtime writer that can reach a span:** the VFS **long-name copy** into
  OBJ0's `[0x40E4E8B8,0x40E4EAB8)` buffer (F71/T-255: unbounded on an exFAT card). The stubs
  span is inside that buffer. A file operation that stores a name longer than 0x48 B reaches
  `0x40E4E900`; the BRN-guard GetObjectInfo sweep the T-354 driver ran at session start
  **could** be one such operation. The **output/install spans are outside** the long-name
  buffers and have **no known static reference and no known *other* runtime writer** (T-245
  §4.4: unowned; T-261: no VFS field writes; the observed mount does not touch the gap). The
  install span is written by the T-354 install payload itself; nothing else is evidenced to
  write it.
* **Did it happen in the T-354 arc?** Stage 1 wrote the **same** 336-B trampoline and the
  buffer prestate, published them, ran a verify-only payload at the **same** `0x40E4EF10`, and
  the camera **survived for minutes** with full readbacks and a separate probe session. That is
  a scoped **negative** for a span overwrite during that arc — but stage 1 never patched #0, so
  a later #0 execution could not have been the differentiator even if a name write had occurred.
* **Conclusion for reuse:** the stubs span is **writable in USB mode** by the VFS name store;
  no evidence it **was** written in the T-354 arc; the output and install spans have no known
  writer. A name write is a **data** write to a name buffer, not a code fetch; it can only
  affect the trampoline if a patched sink (**#0**) then executes. Since §2 finds no USB path to
  #0, the span-write class does not by itself explain the wedge. **Grade: PARTIAL/UNKNOWN.**

---

## 2. Q2 — who calls #0 `0x4043B580` in USB mode

### 2.1 The sole static caller

`0x4043B580` = `E92D4070` `push {r4,r5,r6,lr}` (the manifest's `first_word`). The census finds:

| Class | Count | Sites |
|---|---|---|
| direct B/BL/BLX(imm) | **1** | `0x4066D060` `BL 0x4043B580` (word `EBF73946`) inside `FUN_4066C888` |
| raw 32-bit word | 0 | — |
| LDR-literal pool word | 0 | — |
| MOVW/MOVT pair | 0 | — |
| ADR | 0 | — |

So **no held pointer, literal, MOVW/MOVT or ADR names #0**. There is no static vtable/table entry
to hide a second caller, and no raw pointer for a runtime table to install.

### 2.2 The single path — a factory `dosd` debug command

The `BL` is in **case `[arg+4] == 5`** of `FUN_4066C888`. Around it (`0x4066D02C`–`0x4066D0B0`):

```
0x4066D034  ldrb r0,[r4,#8]        ; layer/plane byte
0x4066D038  mov  r1,#0
0x4066D03C  bl   0x4042D870
0x4066D058  ldrb r0,[r4,#8]
0x4066D05C  mov  r1,#9             ; FSIM index 9 (clamped >13 -> 0 inside #0)
0x4066D060  bl   0x4043B580        ; <-- the only call to #0
```

`FUN_4066C888` is the handler of the **debug command table** entry at `0x40E17E24` (entry 72 of
135; each entry is 12 B `{name, description, handler}`):

```
0x40E17E24  name    = 0x40CE2978  "dosd"
0x40E17E28  desc    = 0x40CE530C  "osd command"
0x40E17E2C  handler = 0x4066C888
```

The table is walked by the **runtime-registered** dispatcher `FUN_4067880C`
(`ldr sl,=0x40E17AC4` @`0x40678828`; loop `add #1; cmp #0x88` @`0x40678888`; string compare
`0x40021768`; `blx r3` of `[entry+8]` @`0x40678880`). `FUN_4067880C` is **not** called directly;
it is installed into the RAM slot **`0x412C702C`** by the registration stub `0x4067D3D8`
(`ldr r2,=0x4067880C; ldr r3,=0x412C702C; str r2,[r3]`), called from boot init at
`0x4001CDC8` and `0x40158DB8`. The consumer is the **"backdoor command" shell**
`FUN_40295948` (strings `appBkCmd`, `customization/command.c`; `bk cmd task=%x`), which loads
`[0x412C702C]` and `blx r3` @`0x40296824`; it is entered by the worker task `FUN_402969FC`
(`bl 0x40295948` @`0x40296A18`) from a command queue.

This is the T-344/T-345 "runtime registration" blind spot made concrete — but it registers the
**debug shell**, not an OSD draw. The full chain, every link byte-anchored:

```
command queue → FUN_402969FC (worker) → FUN_40295948 (parser, command.c)
  → [0x412C702C] = FUN_4067880C (dispatcher) → table 0x40E17AC4 entry "dosd"
  → FUN_4066C888 case 5 → BL 0x4066D060 → 0x4043B580 (#0)
```

### 2.3 The draw-callback table and descriptor fill do **not** reach #0

`0x404E40A8` has 27 entries: `0x404E3BAC, 0x404E010C, 0x404E0ECC, 0x404E29EC, 0x404E05DC, …,
0x404E1814` (all in the `0x404E0xxx–0x404E3xxx` range; `FUN_404E3C80` copies them into the
`0x413D1C28` descriptor at `+0x354…`, which is T-344's `comm`-menu descriptor fill). **#0 is not
an entry**, and the **4-level direct closure of the 27 entries is 278 functions; it does not
contain #0.** The FSIM-preview element `[4]` `0x404E05DC` calls `0x402294D4`/`0x40438210`, not
#0. So the `0x404E40A8` class is not the route.

### 2.4 USB-mode closure containment

With T-353b's 9 USB/PTP/VFS entries and a **5-level** direct-edge closure (1703 functions),
none of `#0 0x4043B580`, the `dosd` handler `0x4066C888`, the dispatcher `0x4067880C`, the
shell `0x40295948`, the worker `0x402969FC`, or the register stub `0x4067D3D8` is present.
The PTP `0x1008` path draws no OSD (T-353b §3.1); the debug shell is a different task fed from
a command queue, not from the PTP object path.

### 2.5 The ~1-minute timing

No periodic edge to #0 was found: the only identified route is a **command dispatch**, and the
shell is event-driven (a command must be posted). The 27-entry draw table and the USB closure
both exclude #0. The only `0x3c` constant near the draw area is in `0x404E0628`, which calls
`0x4006A074` (an `r0`-dispatched scaling helper) and has no edge to #0; it is not an identified
OSD timer to #0. So the ~1 min does **not** fit any identified #0 path; it remains **UNKNOWN**. (The stage-2 log itself shows the install reply, the hook restore, and the
driver's readbacks all completing **before** the wedge — the wedge is post-install, not during
the install.)

### 2.6 Grade

**"#0 fired via runtime dispatch in USB mode" = UNSUPPORTED (scoped).** The held image yields
one route — the factory `dosd` debug command — and no held-image path from the USB/PTP task.
This is not a strict refutation: computed/indirect dispatch, unindexed bytes, other boot
stages, and the possibility that the PTP-AP or command queue is fed over USB remain blind
spots. But the **positive** hypothesis has no supporting evidence, and the T-344/T-345
blind spot is now explained as the **debug shell**, not an OSD draw.

---

## 3. Q3 — prediction inputs for T-357a / T-357b

Hypotheses (Part B adds H-W and H-S to Part A's H1–H7):

* **H-C** — #0 **executes** in USB via an unseen dispatch; the trampoline runs.
* **H-W** — the install's **write + `DCCMVAU` on `0x4043B580`'s line** is causal,
  **independent of the branch**. The stage-2 sink-affecting delta from stage 1 (`patch_count`
  0→1) is exactly this store/flush; stage 1 never touched the line.
* **H-S** — a **span write** (VFS long-name into OBJ0) corrupts the stub, which then executes
  (**requires H-C**).
* **H-X** — unrelated / coincidence (not tested by these two rounds).

| Hypothesis | T-357a (identical-word patch; same `str`+`DCCMVAU`+`ICIALLU`, no branch) | T-357b (stage-2 replay + read-only polling) |
|---|---|---|
| **H-C** (#0 executes) | **CLEARS** — no branch to the stub; the trampoline never runs | **count > seed+1 and/or a record appears** before the wedge; the Part A partial-record signature then separates the fault: count=0 = pre-log (handler entry/stack), count=1 with W5 sentinel = the slot `ldrh`, count>0 partial = post-claim (e.g. CNTPCT) |
| **H-W** (install write/flush) | **WEDGES** — the write/flush is unchanged; the reverse-write of the identical word is irrelevant | **count = seed+1, no record, WEDGES** |
| **H-S** (span write + H-C) | **CLEARS** — no branch, so the corrupted stub is not executed | **count = seed+1 (branch to a corrupted stub faults before the handler claim), WEDGES**; the stub bytes should read as non-code after the wedge (poll them **before** the camera dies, if the design can) |
| **H-X** | **CLEARS** | **CLEARS** or non-reproducible |

**Reading the pair:**
* **357a wedges** ⇒ the *write+flush mechanism* is causal (H-W) or the same `str`/flush itself
  faults; trampoline execution is **not** required. This is the outcome that the §2 census
  predicts most strongly (since #0 has no USB path).
* **357a clears + 357b wedges** ⇒ **execution** is implicated (H-C/H-S); the 357b record/count
  pattern then separates pre-log faults (count 0 or 1-partial) from post-log ones.
* **357a clears + 357b clears with count=seed+1** ⇒ #0 never fired; the static census is
  **confirmed** and the stage-2 wedge is not reproducible in the instrumented replay — the
  next question is what else differs (timing, host requests, the polling itself).
* **357b count>seed+1** ⇒ #0 **did** fire, contradicting §2 — the dispatch is real and unseen;
  the telemetry should then be mined for the exact sink context (CPSR mode, caller).

**Two design cautions for the lead/patch-engineer:**
1. 357a must perform the **same `str` + `DCCMVAU` + `ICIALLU`** as stage 2 (writing `0xE92D4070`
   back over itself) or it does not isolate H-W.
2. The count word is **`BUF+4 = 0x40E4EB04`** (the built placement pool at offset `0x148` is
   `0x40E4EB04`; manifest `buf_va=0x40E4EB00`). Part A §3 cites `0x40E4EB74` — that is the
   T-350 BUF+16 layout, not the T-354 build; 357b's poll should use `0x40E4EB04`.

---

## 4. Pre-handoff self-check

1. **Bytes/operands/ranges.** The census reads the hash-pinned slice (SHA verified in-script);
   every span is `[start, end)`; `0x4043B580`'s first word `0xE92D4070`, the patch word
   `0xEA284CDE` (`imm24=0x284CDE`, offset `0xA13378`, target `0x4043B580+8+0xA13378 = 0x40E4E900`),
   and the stub words are recomputed mechanically. The spans are outside the slice and are
   treated as RAM, not file bytes.
2. **Branch target / CFG.** The one `BL` target `0x4066D060 → 0x4043B580` is recomputed; the
   `dosd` chain is followed through actual instructions (`ldr sl,=0x40E17AC4`, the `cmp #0x88`
   loop, `blx r3`, `str r2,[0x412C702C]`, `ldr r3,[r3]; blx r3`). No source-address-order
   assumption is made.
3. **Value/length flow.** The report distinguishes a **pointer slot's address** from its
   **runtime target**: `0x412C702C` holds `0x4067880C`; the table entry holds
   `0x4066C888`; the `BL` holds `0x4043B580`. The 357b count address is the **literal in the
   built placement**, not an assumed offset.
4. **Alternative interpretation.** The strongest alternative to §2's negative is a computed
   dispatch that is invisible to direct-edge/pointer/ADR scans (documented blind spot), and
   the leading mechanism alternative is H-W (the write/flush). Both are stated and both are
   discriminated by 357a.
5. **Label/stop condition.** Q1's static negative is **CONFIRMED-scoped**, not "never used";
   Q2's positive is **UNSUPPORTED**, not "refuted"; the ~1-min timing is **UNKNOWN**. The task
   is complete when the spans and the #0 path are graded; it is, and no further static scan
   can resolve the runtime-feed question without live telemetry (357b).

---

## 5. Evidence index (exact VAs / ranges)

| Item | Value | Source |
|---|---|---|
| APP slice | 14,910,464 B | `main-app_0x8FE3D20-0x9E1C120.bin` |
| slice SHA-256 | `80350bd2…62f1d923` | re-verified in `t356_census.py` |
| stubs/handler span | `[0x40E4E900,0x40E4EAB0)` | manifest / `t354_build.py` |
| output span | `[0x40E4EB00,0x40E4ECA0)` | manifest |
| install image (stage 2) | `[0x40E4EF10,0x40E4F088)` (376 B) | manifest `stages.2` |
| install span (task / layout B) | `[0x40E4EF10,0x40E4F090)` / `[0x40E4EF10,0x40E4F0C0)` | task text / T-258 |
| VFS / OBJ0 / OBJ1 | `0x40E4E8A0` / `0x40E4E8B8` / `0x40E4ECE8`, stride `0x430` | T-216/T-245/T-261 |
| long-name buffer | `[0x40E4E8B8,0x40E4EAB8)` (0x200 B) | T-255/T-280 |
| short-name writer | `0x40034DE4` `strb r3,[r2,#0x200]` | T-261 |
| #0 | `0x4043B580` `E92D4070`; patch `0xEA284CDE` → `0x40E4E900` | manifest |
| #0 direct caller | `BL 0x4066D060` in `FUN_4066C888` | raw scan |
| `dosd` table entry | `0x40E17E24` name `0x40CE2978`, desc `0x40CE530C`, handler `0x4066C888` | raw scan |
| debug dispatcher | `0x4067880C`; `ldr sl,=0x40E17AC4` @`0x40678828`; `blx r3` @`0x40678880` | raw scan |
| registration | `0x4067D3D8` stores `0x4067880C` → `0x412C702C` | raw scan |
| shell / worker | `0x40295948` (`command.c`); `0x402969FC`; `blx` @`0x40296824` | raw scan + index |
| draw table | `0x404E40A8`, 27 entries; 4-level closure 278, no #0 | `t356_census.py` |
| USB 5-level closure | 1703 functions; no #0 / handler / dispatcher / shell | `t356_census.py` |
| count word | `0x40E4EB04` (placement pool off 0x148) | `t354_trampoline_placement.bin` |

**Scanned classes / blind spots:** direct B/BL/BLX(imm), raw aligned words, LDR-literal pool
words, MOVW/MOVT pairs, ADR (ADD/SUB pc), and unaligned byte patterns. **Not visible:** `BX`/
`BLX Rn`, computed/table-dispatched calls built at runtime, registered callbacks whose table
entry is itself computed, Thumb-only code, other boot stages, and the 61.5 % of bytes without
index records. The negative on #0 is scoped to these classes and the held slice.

---

## 6. Single best next experiment

**T-357a (identical-word patch, same `str`+`DCCMVAU`+`ICIALLU`).** It is the smallest round
that separates the two live hypotheses this report raises: a **wedge** confirms the
install/write mechanism (H-W) and clears the trampoline-execution class; a **clean survival**
confirms that trampoline execution is required and sends T-357b after the #0 call with the
`0x40E4EB04` count/record telemetry. No new static scan can resolve the runtime-feed question;
357a is the cheaper discriminator than 357b.

*Offline, read-only, no camera. The lead integrates this with Part A's H1–H7 table and owns
the canonical grades.*
