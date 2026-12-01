# T-255 — Can the writer's long-name copy reach the payload? (T-253 amendment A3)

**Task:** T-255 (Linear `XHF-438`), amendment A3 of T-253. **Status:** static, read-only, offline. **No live round is authorised by this task.**
**Script:** `python3 -I scripts/disassembly/t255_longname_reach.py` → **68/68 checks PASS**, exit 0 (`--check` prints failures plus the summary; two runs are byte-identical). Script SHA-256 `723ce160e415573fd1d74ee381fe5060bc12df83f938d1a2fc7b9d73c3e49f68`.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified on every run through `xhalf.load_slice`). `VA = 0x40000000 + file offset` (**PROVISIONAL**, inherited).
**Index:** `research/tooling/firmware-2.00-app-index.json` (38.5 % of slice bytes, direct `BL`/`BLX(imm)` edges only) — used only for function containment; "no indexed caller" is never read as "never called" here.
**Inputs:** T-252 (`research/disassembly/T-252-placement-amendment.md`, corrected at `95552c5`), T-253 (`research/validation/T-253.md`, A1–A3), T-216 census, T-223 U2 (the card's FS is runtime), the live log §30–§31, the T-251 forensic capture.
**Bounds kept:** no device/USB/camera operation, no extraction, no write to `firmware/original/`, no Linear/Notion write, no new loader/decoder (all decoding is local and explicit below). `tools/h12/sidc-payload.py` was **not** edited — the agent's edit policy allows only `research/disassembly/*` and `scripts/disassembly/*`; §6.4 gives the exact three-hunk patch and the hash its new mode produces.

---

## 0. Answer in one paragraph

**FAIL — the long-name copy can reach the code region on an exFAT-formatted volume, and the T-252 Stage-1 code span is inside the buffer it writes.** `0x40034E20..0x40034E28` (`mov r0,r4; add r1,r1,#0x9c; bl 0x40008D10`) copies the node's **NUL-terminated long name** to the status object's **+0x0**; `0x40008D10` is a six-word **byte `strcpy` with no length argument and no limit** — the `cmp r3,#0x20 / bls` at `0x40034E18/1C` only *gates* the copy on `node+0x30`, it is not a clamp. The status object's `[+0x000, +0x200)` is exactly a **0x200-byte long-name string buffer** (the dirent parser is handed `dst = node+0x9c, size = 0x200`; the name compare bounds it at `len < 0x200`; a FAT op then copies `status+0` out with the same `strcpy`, and `status+0x200` as the short name). Object 0 is `VFS+0x18 = 0x40E4E8B8`, so its long-name buffer is `[0x40E4E8B8, 0x40E4EAB8)` and the T-252 code `[0x40E4E900, 0x40E4EAB0)` lies **entirely inside it** (offsets `+0x48..+0x1F8`). The minimum trigger is a **72-character name** (`L = 0x49` bytes including the NUL) at object 0; the output `[0x40E4EB00,0x40E4ECA0)` is **not** reachable (it would need `L ≥ 0x249` = 584 chars, beyond the 0x200 field), and object 1 (`0x40E4ECE8`) cannot reach either region because both lie *below* its base. **The gate is FS-type-dependent and that decides the exposure:** on an **exFAT** volume (`record+0x29c == 4`) `node+0x30 = (GeneralSecondaryFlags+1)<<5` — ≥ 0x40 for an ordinary file — and the exFAT parser fills `node+0x9c` with the NUL-terminated converted name (`0x4007F800..0x4007F814`), so a 72+ character exFAT name **is** copied into object 0; on a **FAT** volume (types 1/2/3) the same slot is 1 on the normal path and 2 only when exactly one LFN chunk was processed, i.e. the gate passes only for ≤13-character names, so the FAT leg writes ≤ 14 bytes and cannot reach `+0x48` (control-flow reading, §7.1). Object 0 is the **default** staging buffer (single global `VFS+0x10` event group, initialised to flags 3 → state 3 → object 0, live-confirmed by the 2026-12-01 write at object 0 `+0x200`), and all 12 FS op-table entries that call the writer obtain that object first. **Mitigation:** move only the code to object 1's unused middle span `[0x40E4EF10, 0x40E4F0C0)` (0x1B0 = 27 blocks; 0x18 B clear of the object-1 short-name field, 0x28 B below its `+0x400` block; T-216 census clean; image bytes unchanged; output unchanged) — the stub proves a 200-character name breaks the old layout (rc 115) and cannot touch the new one (rc 0), with a 71/72-character boundary pair.

---

## 1. Grades

| Req | Check | Grade | One line |
|---|---|---|---|
| **Q1** | the long-name copy: instructions, units, bound | **PASS** (copy/gate/width **CONFIRMED**; the FS-specific gate *values* are DATA FLOW) | `0x40008D10` is an unbounded byte `strcpy`; the source is the NUL-terminated `node+0x9c` field (0x200 bytes); `node+0x30` only gates the copy: exFAT `(flags+1)<<5`, FAT `0x20` except single-chunk LFNs (`0x40`). |
| **Q2** | the status object's layout | **PASS** (CONFIRMED) | `[+0x0,+0x200)` is a 0x200-B long-name string buffer; A3's "`+0x0` write" is a `strcpy` of up to 0x200 bytes. Exact field map in §3. |
| **Q3** | reach for each object base | **FAIL (reach possible)** | Object 0: the code span is *entirely inside* the long-name buffer; 72 chars hit the first code byte, 503 would cover it all, 255 (legal) cover 0xB8 B. Output: unreachable (needs 584). Object 1: unreachable (regions are below its base). FS scope: **exFAT yes, FAT bounded to ≤14 B**. |
| **Q4** | exposure during a round | **PROVISIONAL** | The writer is on the round's own FS path (observed), object 0 is the default staging buffer, and all 12 ops stage the node's name; the trigger is a ≥72-char entry on an **exFAT** card in a directory the firmware enumerates while the payload is installed. The card's FS type is runtime (T-223 U2). |
| **Q5** | mitigation | **PASS (static + stub)**; tool mode **BLOCKED** by permissions | Corrected safe spans `[obj+0x210,obj+0x400)` (0x1F0 each). Recommended: code → `[0x40E4EF10,0x40E4F0C0)`, output unchanged. Stub: old layout + 72/200-char name → rc 115; new layout + 200-char name → rc 0. Patch specified in §6.4, **not applied** (edit policy). |

**Overall: FAIL** — the copy is unbounded and a reachable FS path (exFAT) can stage a ≥72-character name into object 0's long-name buffer, which contains the whole Stage-1 code span. Q1/Q2 fail in no respect; Q3 is the decisive negative; Q4's residual is the card's format.

**BA3 (the amendment this task closes):** T-253 A3's "the function also copies a long name … **no layout impact**" is **overturned**. The long-name target is not a harmless out-of-extent field: for the *normal* status object it is the 0x200-byte buffer that contains the entire Stage-1 code span, and on exFAT volumes the copy runs for ordinary file names. T-252's safe-span list must also be corrected: the span `[0x40E4E8B9,0x40E4EAB8)` (0x1FF), listed as the largest safe span, is **inside** the long-name buffer and is not safe.

---

## 2. Q1 — the long-name copy, from the bytes

### 2.1 The call site and the gate

```
40034E0C  E5C43000  strb r3,[r4]          ; the short-name path's NUL at status+0 (r3=0)
40034E10  E5951014  ldr  r1,[r5,#0x14]    ; node*
40034E14  E5913030  ldr  r3,[r1,#0x30]    ; node+0x30  <-- the GATE field
40034E18  E3530020  cmp  r3,#0x20
40034E1C  9A000002  bls  0x40034e2c       ; skip the long copy when node+0x30 <= 0x20
40034E20  E1A00004  mov  r0,r4            ; dst = the status object base (r4 = the r1 argument)
40034E24  E281109C  add  r1,r1,#0x9c      ; src = node+0x9c (the long-name field)
40034E28  EBFF4FB8  bl   0x40008D10       ; <- the copy
```

`0x40034E1C` is **LS** (`cond = 0x9`): "skip when `node+0x30 ≤ 0x20`". It consumes only the gate field; **no length is computed and none is passed** to the callee (`Q1.1–Q1.3`).

### 2.2 The copy routine `0x40008D10` is a byte `strcpy`

```
40008D10  E1A03000  mov  r3,r0
40008D14  E4D12001  ldrb r2,[r1],#1        ; B=1, post-index #1
40008D18  E4C32001  strb r2,[r3],#1        ; B=1, post-index #1
40008D1C  E3520000  cmp  r2,#0
40008D20  1AFFFFFB  bne  0x40008d14
40008D24  E12FFF1E  bx   lr
```

Two arguments only (dst `r0`, src `r1`); the loop's single comparison is the **copied byte against 0** — no counter and no limit (`Q1.4–Q1.8`). The written extent is **`[status, status + L)`** with `L = strlen(node+0x9c) + 1`.

### 2.3 The node's long-name field and its width

* The dirent parser is handed the destination and the size: `0x40064B64 mov r2,#0x200`, `0x40064B78 add fp,r5,#0x9c`, `0x40064B7C str r2,[sp,#4]`, `0x40064B8C str fp,[sp]` — **(dst = node+0x9c, size = 0x200)** (`Q1.9`). The frame arithmetic (`9` pushes `0x24` + `sub 0x14` = `0x38`) maps `[sp+0x38]`/`[sp+0x3c]` to the caller's `dst`/`0x200`, the conversion call's `r0`/`r1` at `0x40065D60/64` (`Q1.10/11`).
* **Units are bytes**: the conversion returns a byte count in `r0` and the parser writes the NUL at `dst[r0]` (`0x40065D70/74/78`, `Q1.12`).
* The **name compare** on the same field independently bounds it at `0x200`: `0x400641C8 cmp r4,#0x200; bhs` and `0x400641D4 ldrb r3,[r3,#0x9c]` (`Q1.13`).
* The field is `[node+0x9c, node+0x29c)` = **0x200 bytes**; a legal name is ≤ 255 characters (FAT LFN / exFAT NameLength — **FS specification, not slice-derived**; the slice's own bound is the 0x200 field and the compare's `< 0x200`).

### 2.4 `node+0x30` is a gate, and its value is FS-type-dependent

The field is written once by the node builder as `node+0x30 = (out) << 5` (`0x40064C74 lsl r2,r2,#5` / `0x40064C78 str r2,[r5,#0x30]`), where `out` is the flag slot the dirent parser fills (`Q1.14`). Which parser runs is selected by `record+0x29c`: **4 → `0x4007F4C0` (exFAT), else `0x40065B4C` (FAT)** (`0x40064740 ldrb r8,[r7,#0x29c]`, `0x4006474C cmp r8,#4`, `Q1.16`; the mount code stores 1/2/3 from the FAT mount and 4 from the exFAT mount, `Q1.17`).

* **exFAT (type 4):** `node+0x30 = (GeneralSecondaryFlags + 1) << 5` (`0x4007F2DC ldr r3,[r6]; 0x4007F2E4 add r3,#1; 0x4007F2E8 lsl r3,#5; 0x4007F2EC str r3,[r5,#0x30]`), with `out = dirent[1]` of the 0x85 stream-extension entry (`0x4007F0F4 ldrb r3,[r4,#1]; 0x4007F0F8 str r3,[r6]`, `Q1.15`). For an ordinary file (`AllocationPossible` and/or `NoFatChain` set) the value is 0x40/0x60/0x80 → **the gate passes**.
* **exFAT fills the field the writer reads:** `0x4007F800 add r0,r7,#0x9c; 0x4007F804 bl 0x40008B8C (memcpy); 0x4007F808 ldr r3,[sb,#4]; 0x4007F810 add r3,r7,r3; 0x4007F814 strb r2,[r3,#0x9c]` — the converted name, length `[sb,#4]`, **NUL-terminated at `node+0x9c+len`** (`Q1.18`), with the short name written the same way at `+0x8c` (`Q1.19`).
* **FAT (types 1/2/3):** the same slot is `1` on the normal path (`0x40065DC8 mov r3,#1; 0x40065DCC str r3,[r8]`) and becomes `2` only when exactly one LFN chunk was processed (`0x40065E3C cmp sl,#1; 0x40065E40 addeq r7,r7,#1; 0x40065E44 streq r7,[r8]`; error path stores 0 at `0x40065E90/94`, `Q1.14`). So `node+0x30` is `0x20` (gate fails) unless the name is a single 13-character LFN chunk (`0x40`, gate passes, L ≤ 14). The FAT long-name field *is* filled (`0x40065D48..78`) but the writer never copies it for multi-chunk names.
* Whether the gate passes is a **runtime value of the node** (data flow, not a constant). It is not a clamp: the copy that follows has no limit of its own (`Q1.20`).

---

## 3. Q2 — the status object's layout, re-checked in A3's light

`FUN_4005C3B4` returns object 0 `VFS+0x18 = 0x40E4E8B8` (state 1/3) or the literal `0x40E4ECE8` (state 2); stride `0x430`; table end `0x40E4F118 = VFS+0x878` (`Q2.1/2`).

Exact writer spans, from the function's own stores (`Q2.3/3b/4/5`):

| Field | Object-relative | Size | Written by |
|---|---|---|---|
| long name | `+0x000 .. +0x200` | 0x200 B | `strcpy 0x40008D10` (**data-dependent length**, NUL-terminated) |
| short name | `+0x200 .. +0x210` | ≤ 0x10 B | `strb r3,[r2,#0x200]` loop + terminator (16-byte source field) |
| attributes | `+0x400 .. +0x406` | 6 B | six `strb` (`0x40034E80`, `0x40034E90`, `0x40034EA0`, `0x40034EB0`, `0x40034EC0`, `0x40034F40`) |
| timestamps | `+0x406 .. +0x416` | 16 B | `memcpy 0x40008B8C` (`0x40034E70`) |
| `+0x418 .. +0x41C` | 4 B | `str r3,[r4,#0x418]` (`0x40034F70`) |
| `+0x420 .. +0x428` | 8 B | `strd r2,r3,[r4,ip]`, `ip=0x420` (`0x40034E5C`) |
| `+0x428 .. +0x42C` | 4 B | `str r3,[r4,#0x428]` (`0x40034E68`) |

The single store at `+0x0` (`0x40034E0C strb r3,[r4]`) is the short-name path's NUL; the long-name `strcpy` then overwrites `[+0, L)`.

**`[+0, +0x200)` is a long-name *string* buffer, not a scalar.** Proof from a consumer: the FAT op `0x40059AB4` copies `status+0 → caller+0` and `status+0x200 → caller+0x200` with the same `0x40008D10` `strcpy` (`0x40059AF4/8/FC` and `0x40059B00/4/08`, `Q2.7`), and the exFAT op `0x4005E3B4` repeats the shape (`0x4005E3FC/400/408`, `Q2.8`). The object is a **staging record** whose +0 field is a full path-name string.

---

## 4. Q3 — reach (the reach table)

| Object | Base | Maximum copy extent | Code `[0x40E4E900,0x40E4EAB0)` | Output `[0x40E4EB00,0x40E4ECA0)` |
|---|---|---|---|---|
| **0** | `0x40E4E8B8` | `[0x40E4E8B8, 0x40E4EAB8)` (0x200 B) | **INSIDE**: `+0x48..+0x1F8`; first byte hit at `L = 0x49` (**72 chars**); all 0x1B0 B covered at `L = 0x1F8` (**503 chars**) | **NOT reachable**: needs `L ≥ 0x249` (**584 chars**) > 0x200 |
| **1** | `0x40E4ECE8` | `[0x40E4ECE8, 0x40E4EEE8)` (0x200 B) | not reachable (both ends are below the base) | not reachable (same) |

* **Minimum name length that reaches the code: 72 characters** (`L = 0x49`) on a path that passes the gate. 71 characters (`L = 0x48`) end exactly at the code's first byte and write nothing of it (`Q3.6`, the stub boundary control).
* **A legal 255-character name** (`L = 0x100`) overwrites the first **0xB8** of the 0x1B0 code bytes — the first 46 of the 93 image words (`Q3.4`). Full coverage of the code needs 503 chars (`L = 0x1F8`) and of the whole 372-B image 444 chars (`L = 0x1BD`): both above the 255-char FS limit, so a *legal* name always destroys most of the image and its entry, not the entire span.
* **Per-FS consequence of the gate** (§2.4): FAT volumes pass the gate only for single-chunk LFNs, so the copy is bounded to 14 bytes (max offset `0x0D < 0x48`) — **no reach** (`Q3.8`); exFAT volumes pass it for ordinary files and fill up to 255 characters — **reach at 72** (`Q3.9`).
* The **short-name field** `[0x40E4EAB8,0x40E4EAC8)` is **not** touched by the long copy (0x200 max ends exactly at 0x40E4EAB8) — the T-252 NOTE wording stays valid about that field.
* Nothing in the arithmetic depends on which op site fired or on the trigger: only on the object base, the name length, and whether the gate passes.

---

## 5. Q4 — exposure (PROVISIONAL)

**The path is live in our rounds, not hypothetical.** The 2026-12-01 Stage-1 failure itself was this function writing object 0's `+0x200` (`VFS+0x18+0x200 = 0x40E4EAB8`, `Q4.6`), i.e. the FS stat ran on object 0 inside the round's own task context.

* **12 call sites** (whole-slice direct `BL` scan, `Q4.1`): `0x40059AD0 40059C1C 40059D88 40059F48 4005A59C 4005A964 4005E3D0 4005E51C 4005E688 4005E860 4005EE44 4005F1E0`. They are the 6+6 FAT/exFAT op-table entries (FAT base `0x40D64F40` `+0x94/0x98/0x9C/0xA8/0xB0/0xD4`; exFAT base `0x40D65040` `+0x38/0x3C/0x40/0x4C/0x54/0x78`, `Q4.2`) and **every one** of the 12 enclosing functions calls `FUN_4005C3B4` first (`Q4.7`, 12/12). The 12 include the exFAT open (`+0x38 = 0x4005ECD0`, chain `0x4005EE34 → 0x4005EE44`) and stat-like/readdir-like ops that copy the staged names out (`0x40059AB4`, `0x4005E3B4`, §3).
* **The selector is a single global event group at `VFS+0x10`** (`0x4005C3B8 ldr r4,=0x40E4E8A0` from the pool at `0x4005C444`; `0x4005C3BC ldr r3,[r4,#0x10]`; `0x4005C3E8 ldr r0,[r4,#0x10]`); no device value enters the selection (`Q4.3`). The VFS initialiser creates the group and **sets flags 3** with option 0 = OR/set (`0x4005BE08/0C/10/14`); the two later calls with that group also *set* bits (`0x4005C428/2C`, `r1=2`; `0x4005C480/84`, `r1=1<<k`; both `r2=0`, `Q4.5b`); state 3 → `VFS+0x18`, state 2 → `0x40E4ECE8` (`Q4.4`). **Object 0 is therefore the default staging buffer**, and the live observation agrees. A scoped negative: none of the *indexed* functions that call the flag setter contains the VFS literal (`Q4.5`) — no resolved clear of bit 0; blind spots: unindexed code (61.5 % of the slice), computed bases.
* **Which nodes, and which media:** any node the VFS stages through those 12 ops — any directory entry the camera opens, stats or enumerates. The internal `A:` volume is FAT (T-041's FAT16 volume in the update container), so its names (8.3 resources such as `USBSTR.TXT`, 11 chars) never pass the FAT gate with more than 14 bytes. The **card (`D:`) is the risk**, and its FS is runtime (T-223 U2: mount probes FAT → exFAT → RAM; which one claims the card depends on its format). On an **exFAT** card, any entry of **≥72 characters** in a directory the firmware enumerates (mount scan, `DCIM` listing for PTP, any open/stat) is copied into object 0. Our own `EnablePTPAP.txt` (15 chars) would copy 16 bytes on exFAT — 0x38 short of the code, which is why the round behaved. The camera's own names (`D:\DCIM\DSCF####.JPG`, 12 chars) never reach.
* **Window:** the exposure exists from P1 (code written) through P3 (payload pop): the P2 reseat remounts and re-enumerates the card with the code already installed, and any USB-attach/DCIM enumeration in that window also runs the ops.
* **Grade:** the path, the arithmetic and the exFAT fill are CONFIRMED; the *specific card* (FS type + a ≥72-char entry) is a runtime property (PROVISIONAL). That is exactly why a card-content rule is only a partial mitigation and a re-layout is the structural one.

---

## 6. Q5 — mitigation

### 6.1 The corrected safe spans

Subtracting **all** exact writer spans (now including the 0x200 long-name buffer) from the two 0x430 objects leaves exactly two mid-object spans (`Q5.1`):

| Span | Extent | Size | Status |
|---|---|---|---|
| object 0 middle | `[0x40E4EAC8, 0x40E4ECB8)` | 0x1F0 | safe from this function; contains the current **output** `[0x40E4EB00,0x40E4ECA0)` |
| object 1 middle | `[0x40E4EEF8, 0x40E4F0E8)` | 0x1F0 | safe from this function |
| T-252's "largest safe span" | `[0x40E4E8B9, 0x40E4EAB8)` | 0x1FF | **UNSAFE** — it is object 0's long-name buffer |
| T-252's Stage-1 code | `[0x40E4E900, 0x40E4EAB0)` | 0x1B0 | **UNSAFE** — inside object 0's long-name buffer |

The T-253 conclusion "no single span holds 584 B" is unchanged; only the 0x1FF candidate was wrongly classified.

### 6.2 The recommended layout (re-layout only, minimal change)

**Move the code; keep the output, the image bytes, the request/state/result offsets and the sentinel read exactly where they are.**

| Region | Extent | Window offset | Size | Proof |
|---|---|---|---|---|
| Code (27 blocks) | `[0x40E4EF10, 0x40E4F0C0)` | `0x100E` | 0x1B0 = 432 B | object 1 `+0x228..+0x3D8`; 0x18 B above the object-1 short-name field end (`0x40E4EEF8`), 0x28 B below the object-1 `+0x400` block (`0x40E4F0E8`) |
| Image (93 words) | same base | | 372 B | image bytes **unchanged** (no self-address; its literals are the tail `0x4005B90C` and `OUT = 0x40E4EB00`, `Q5.10b`) |
| Output (26 blocks) | `[0x40E4EB00, 0x40E4ECA0)` | `0x0BFE` | 0x1A0 = 416 B | unchanged: live-proven (F85) and outside every writer span |
| Sentinel | `0x40E4ECE8` | `0x0DE6` | 16 B | unchanged |

Alignment/geometry: `0x40E4EF10 % 4 = 0` (A32), window offset `0x100E % 4 = 2` (the 0x1027 phase), 27 blocks end at offset `0x11BE` (`0x40E4F0C0`, inside the 16-bit window and inside the censused gap `≤ 0x1216`). Margins: 0x18 above the object-1 short-name field end, 0x28 below the object-1 `+0x400` block, 0x28 above the object-1 long-name buffer end (`0x40E4EEE8`).

Census (`Q5.7/8/9`): the T-216 `WindowMap` over `[0x40E4EF10,0x40E4F0C0)` returns **0** constant-address accesses, **0** slot chases, **0** indirect targets, **0** call arguments and **0** computed entries (the old span had three `computed` record-table loads); the positive controls (`VFS+0x890` hook slot `0x40E4F130`, free head `0x40E4F11C`) are still seen. **The census is a constant-address census and cannot see pointer-argument writes — the very class of this writer** (and of any other writer of the same objects); that blind spot remains.

### 6.3 Stub proof (the real round body, a fake window)

The script drives `tools/h12/sidc-payload.py`'s real `_round_body_memread` against a fake device whose merged pop writes (i) the observed `"USBSTR.TXT\0"` at object 0 `+0x200` and (ii) a modelled long-name `strcpy` at object 0 `+0x0` (the exFAT-gate case), honouring byte offsets inside the protocol's 16-byte blocks:

| # | Layout | Modelled FS write | rc | Meaning |
|---|---|---|---|---|
| Q5.11 | A (`0x40E4E900`) | observed short name only | 0 | control: the live-observed case passes |
| Q5.12 | A | 71-char name (`L=0x48`) | 0 | boundary control: ends at the code's first byte |
| Q5.13 | A | **72-char name** (`L=0x49`) | **115** | the post-merged-pop code check sees the smash |
| Q5.14 | A | 200-char name | **115** | same, larger |
| Q5.15 | **B (`0x40E4EF10`)** | 200-char name | **0** | the code span is outside both name buffers |
| Q5.16 | B | observed short name | 0 | regression |
| Q5.17 | B→A (mutation) | 200-char name | **115** | the mitigation, not the stub, is what passes |

`rc 115 = RC_MR_MERGED_STATE` ("the code changed at the merged pop").

### 6.4 The tool mode (specified, **not applied** — permission)

`tools/h12/sidc-payload.py` is outside this agent's edit policy (`research/disassembly/*` and `scripts/disassembly/*` only); the `edit` call was refused (`Permission denied: edit`). The mode is fully specified and its output hashed here so it can be applied verbatim:

1. **Constants** (after `MR_RES_DONE`):
   ```python
   MR_LAYOUT = "A"                      # informational only; no output is added
   MR_B_A_OFF = 0x100E                  # VA 0x40E4EF10 = object 1 + 0x228
   MR_B_A_VA = REC_BASE + MR_B_A_OFF
   ```
2. **Switcher** (module level; called once from `main()` before dispatch):
   ```python
   def use_memread_layout_b() -> None:
       """T-255 layout B: install the same image outside both name buffers."""
       global MR_A_OFF, MR_A_VA
       MR_A_OFF, MR_A_VA = MR_B_A_OFF, MR_B_A_VA
   ```
3. **The one layout-dependent check** in `_check_image_memread` (line "the code install would overlap the output region") must become order-agnostic:
   ```python
   if MR_A_OFF < MR_OUT_OFF:
       need(MR_A_OFF + MR_CODE_SPAN <= MR_OUT_OFF, "the code install would overlap the output region")
   else:
       need(MR_OUT_OFF + MR_OUT_LEN <= MR_A_OFF, "the code install would overlap the output region")
   ```
   (For layout A the printed output is unchanged, so `--check-image` stays byte-identical.)
4. **CLI**: `--memread-b` (`store_true`, help "T-255 layout B …; implies --memread") and, after `parse_args`, `if args.memread_b: args.memread = True; use_memread_layout_b()`.

With that mode the plan body is the layout-A text with the new code numbers only (no new lines), and its SHA-256 is **`ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199`** (`Q5.19`). If a header line naming layout B is added instead, that hash must be re-pinned.

**The five pre-existing hashes are byte-identical** (checked in a fresh interpreter, `Q5.20`): `--plan` `649ba660…1300`, `--plan --merged` `b7cea08…1cfbc3a`, `--plan --readout` `48ed1b55…7074`, `--plan --memread` `57cd29a0…69408`, `--check-image` `a375d2e7…0157`; `--check-image --memread` still PASSes (`Q5.21`). Because the tool is unchanged, the committed suites were not re-run by this task (nothing in them can have moved); **no new `tests/t255-*` file was created** — `tests/` is outside the same edit policy. The script's own 68 checks are the test.

### 6.5 Operating rule (defense in depth, option (b))

Until the re-layout is installed, and as a belt-and-braces rule afterwards:

* **Restrict every card used for a round to 8.3 names (≤ 13 characters, no LFN).** On FAT that keeps the gate closed (only single-chunk LFNs pass) and on exFAT it caps every copied name at 14 bytes.
* **What it does not cover:** any other pointer-argument writer of the status objects that the census cannot see; a name the camera itself might create from a PTP host-supplied object name; and the fact that the layout is still structurally wrong (the code sits in a name buffer). It is a procedure, not an invariant — and it must be re-checked by the owner before every round.
* **Live guard (unchanged but now load-bearing):** the P0/P1 code + output stability double-reads, the pre-payload code check and the post-merged-pop code check already abort on a change of the code region. Any 72+ character name staged between P1 and the payload pop is caught **before execution**, at the cost of that round. Keep the double-reads with the new layout too (they catch an unforeseen writer, not just this one).

---

## 7. Residuals and scoped negatives

1. **The FAT leg's bound is a control-flow reading.** The stores are DIRECT (`1` at `0x40065DCC`, `2` at `0x40065E44` under `cmp sl,#1`), and the loop counter `sl` (`0x40065CF0 add sl,sl,#1; 0x40065CF4 cmp sl,r7; 0x40065CF8 blt`) reads as the LFN-chunk count; the conclusion "multi-chunk ⇒ `node+0x30 = 0x20` ⇒ the copy is skipped (≤14 B)" is therefore **PROVISIONAL** on the `sl` semantics. On exFAT the same slot is `(flags+1)<<5` and the fill at `node+0x9c` is DIRECT, so the exFAT reach does not depend on that reading.
2. **The gate values are runtime node data.** For exFAT the value follows from the 0x85 stream-extension entry's `GeneralSecondaryFlags`; an entry with `flags == 0` (no allocation) would skip the copy. Both the flags and the name length are per-entry runtime values.
3. **The 255-character FS limit is specification knowledge**, not slice-derived; the slice's own bound is the 0x200 field and the compare's `< 0x200`. The reach threshold (72) is below both.
4. **The card's FS type is runtime** (T-223 U2). The internal `A:` volume is FAT (T-041), so the reach requires an exFAT-mounted card. That is a property of the card, not of the code path.
5. **Other writers of the status objects** remain unmapped: the census found no constant-address access, but a pointer-argument writer other than `FUN_40034D48` cannot be excluded. The proposed span is safe against *this* function's exact spans.
6. **Object 1 selection.** The claim "object 0 is the default" rests on the init flags 3, the two *set*-only callers, the scoped indexed-function negative and the live observation. A clear of bit 0 in unindexed or computed code would make object 1 the selected buffer in some state; object 1's long buffer cannot reach the two protected regions anyway, but it would matter for the new code placement (0x18 B above its short-name field).
7. **Census blind spots** as in T-216/T-245: indirect dispatch, computed bases outside the recorded folds, Thumb, the 61.5 % unindexed bytes, other boot stages.
8. **No live round.** Everything here is static plus stub modelling; the exposure on a given card is exactly what the live double-reads would show.

---

## 8. Reproduction

```sh
python3 -I scripts/disassembly/t255_longname_reach.py          # full report, 68 checks
python3 -I scripts/disassembly/t255_longname_reach.py --check  # failures + summary
python3 -I tools/h12/sidc-payload.py --plan --memread | shasum -a 256   # 57cd29a0…69408
python3 -I tools/h12/sidc-payload.py --plan | shasum -a 256             # 649ba660…1300
python3 -I tools/h12/sidc-payload.py --check-image --memread            # PASS
```

The script imports `xhalf` (hash-pinned slice) and `t216_window_map` (the census) only; it loads `tools/h12/sidc-payload.py` read-only, calls its real round body and restores the globals it swaps. It fails closed on the slice hash/size. Two runs are byte-identical.

---

## 9. Single best next experiment

**Apply the §6.4 patch as `--memread-b` (three hunks), re-pin the new plan hash, and re-run the owner-approval package for a Stage-1 round with the code at `[0x40E4EF10, 0x40E4F0C0)` and the output unchanged** — with the card rule of §6.5 in force for that round. Rationale: the reach is a property of the *layout*, not of the trigger; the patch removes it structurally and costs one integer in the plan. The round then also re-measures the writer field and the code blocks around the new span, which is the cheapest live confirmation that no *other* pointer-argument writer touches the new address.

If the owner's card is exFAT and a static confirmation of the exposure is wanted first, the smallest read-only probe is **a node dump**: the existing read primitive pointed at a freshly-statted long-named card entry's `node+0x30` and `node+0x9c..+0xbc`. A value > 0x20 at `+0x30` and the name bytes at `+0x9c` would turn Q4 from PROVISIONAL to CONFIRMED. That probe is still a live round and needs the same owner approval.

---

## 10. Corrections this task asks the lead to record

1. **T-253 A3**: the long-name copy is **not** "outside every used extent, no layout impact". It writes object 0's long-name buffer `[0x40E4E8B8,0x40E4EAB8)`, which contains the whole T-252 code span; on an exFAT volume it runs for ordinary names, with a **72-character** reach threshold. The A3 wording should be replaced by that statement.
2. **T-252 §4.1**: the span `[0x40E4E8B9,0x40E4EAB8)` (0x1FF) is not writer-safe (it is the long-name buffer); the safe spans are `[0x40E4EAC8,0x40E4ECB8)` and `[0x40E4EEF8,0x40E4F0E8)` (0x1F0 each), plus the 4-byte `[0x40E4ECE4,0x40E4ECE8)`. The "no single span holds 584 B" conclusion is unchanged.
3. **Stage 1 is not re-proposable as-is**: the T-252 §8 round must use the new code address (or the card rule) before another owner approval.
4. **New fact worth recording** (not in T-252/T-253): the FS-type byte `record+0x29c` selects the dirent parser (4 = exFAT, 1/2/3 = FAT) and it also changes `node+0x30`'s value — the same `0x20` gate means different things on the two file systems.
