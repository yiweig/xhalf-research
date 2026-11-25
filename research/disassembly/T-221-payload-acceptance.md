# T-221 — Payload-address acceptance at the four F79 slot consumers

**Task:** T-221 (`disassembly-analyst`, Linear XHF-389). Static, read-only, offline, under the owner's blanket offline-analysis permission (XHF-13). No device, no firmware writes, no Linear/Notion writes. **Layout feasibility only — no payload is constructed or emitted.**
**Script:** `python3 -I scripts/disassembly/t221_payload_acceptance.py` → **66 PASS, 0 FAIL**, exit 0 (exit 1 = self-check failure, exit 2 = slice hash/size mismatch or missing dependency; two runs byte-identical). `--check` prints the checks only. The script imports T-216's `WindowMap` for the access census (3 s) and re-verifies its 1,458-tuple count.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (verified by `xhalf.load_slice("app")` on every run). `VA = 0x40000000 + file offset` (PROVISIONAL). Decoder: own field masks + Capstone 5.0.7 as class cross-check.
**Inputs used:** T-214/T-215, T-216 @ `0af57a8`, T-217, T-218 @ `741d4cb`, T-219 @ `f1742ed`.

Evidence labels: **DIRECT** = raw words / mechanical arithmetic; **EXTERNAL-RULE** = ARMv7-A architecture rule not held in this repository (needs an independent check against DDI0406C); **RUNTIME** = cannot be decided from held bytes.

## 1. Result

| Item | Grade |
|---|---|
| Acceptance of a window address at all four consumers | **PASS** — no range/magic/alignment check; only `slot != 0` (DIRECT) |
| (a) checks between slot load and `blx` | **PASS**, DIRECT |
| (b) interworking / alignment | **PASS** (DIRECT "no mask"; EXTERNAL-RULE semantics) |
| (c) 16-byte granularity / unaligned base | **PASS** for arithmetic; **CORRECTION to T-216** — the "empty tail" is a live VFS node pool; camera rewrites of pool bytes **UNKNOWN (runtime)** |
| (d) entry state | **PASS**, DIRECT (runtime values UNKNOWN) |
| (e) cache maintenance | absence on path **PASS (scoped)**; coherent-at-execution **INCONCLUSIVE, RUNTIME-only**; plus a **CORRECTION candidate to T-218 §4** (PRRR/NMRR vs TRE) |
| End-to-end "host bytes execute" | **INCONCLUSIVE** — deciding facts are runtime-only (§7) |

No check rejects any window address, so this is **not FAIL**. The acceptance question is PASS; the execution claim stays INCONCLUSIVE on the named runtime facts.

## 2. (a) Slot load → `blx`, raw words

All four sites verified word-for-word by the script (pinned words per consumer; `blx Rm` form `0x012FFF3x`, cond AL).

**C1 `0x4004EFC0`** (inside `0x4004E9DC`, which spans `0x4004E9DC..0x400502B0`; the index's 4080-byte extent is one of two Ghidra ranges):
```
4004EF8C E59F7A5C ldr r7,[pc,#0xa5c]   ; pool = 0x40E4E3E0
4004EF90 E5973014 ldr r3,[r7,#0x14]
4004EF94 E3530000 cmp r3,#0            ; the null test
4004EF98 0A00000A beq 0x4004EFC8
4004EF9C E5943084 ldr r3,[r4,#0x84]
4004EFA0 E3530000 cmp r3,#0
4004EFA4 AA000007 bge 0x4004EFC8       ; call only if [r4+0x84] < 0
4004EFA8 EB008195 bl  0x4006F604
4004EFAC E5D4006D ldrb r0,[r4,#0x6d]
4004EFB0 E5973014 ldr r3,[r7,#0x14]    ; slot RE-LOADED, not re-tested
4004EFB4 E284104C add r1,r4,#0x4c
4004EFB8 E3A02010 mov r2,#0x10
4004EFBC E3800CFF orr r0,r0,#0xff00
4004EFC0 E12FFF33 blx r3
```
**C2 `0x4004F948`:** `F908 E59FA0E0 ldr sl,=0x40E4E3E0 · F90C E59A3018 ldr r3,[sl,#0x18] · F910 E21320FF ands r2,r3,#0xff · F914 1A000005 bne F930 · F918 E59AC014 ldr ip,[sl,#0x14] · F91C E35C0000 cmp ip,#0 · F920 0A000025 beq F9BC · F924 E3130A02 tst r3,#0x2000 · F928 0A000002 beq F938 · … F938 E5D4006D ldrb r0,[r4,#0x6d] · F93C E284104C add r1,r4,#0x4c · F940 E1800407 orr r0,r0,r7,lsl #8 · F944 E3A02010 mov r2,#0x10 · F948 E12FFF3C blx ip`.
**C3 `0x4004FE54`:** `FE38 E5973014 ldr r3,[r7,#0x14] · FE3C E3530000 cmp r3,#0 · FE40 0A000016 beq FEA0 · FE44 E5D4006D ldrb r0,[r4,#0x6d] · FE48 E284104C add r1,r4,#0x4c · FE4C E180040A orr r0,r0,sl,lsl #8 · FE50 E3A02010 mov r2,#0x10 · FE54 E12FFF33 blx r3`.
**C4 `0x4005C6EC`** (`FUN_4005C5F4`): `C6A8 E59F20DC ldr r2,=0x40E4E8A0 · C6AC E0822286 add r2,r2,r6,lsl #5 · C6B0..B8 r3=r2+0x878; ldr r4,[r3,#4] · C6BC cmp r4,#0 · C6D0 E5941000 ldr r1,[r4] · C6D4 E5831004 str r1,[r3,#4] · C6D8 E592388C ldr r3,[r2,#0x88c] · C6DC E3530000 cmp r3,#0 · C6E0 0A00000A beq C710 · C6E4 E1A00005 mov r0,r5 · C6E8 E1A01004 mov r1,r4 · C6EC E12FFF33 blx r3`.

Script checks (per site): no instruction between load and `blx` writes the target register (capstone register-access, mapped to ARM numbers), and none tests/masks it other than `cmp Rm,#0`. **Result:** no range compare, no magic/tag check, no `bic`/`and` of low bits. Gates on whether the call is reached (state words, not target checks): C1 `[r4+0x84] < 0`; C2 `[desc+0x18] & 0xFF == 0` and `& 0x2000 == 0`; C4 `id != 0`, free-list node non-null, index `r6` caller-supplied. **Grade (a): PASS, DIRECT.**

## 3. (b) Interworking and alignment

Because (a) shows the value reaches `blx` unmasked at all four sites (EXTERNAL-RULE, `BLX` register → `BXWritePC`): bit 0 = 1 → Thumb at `target & ~1` (halfword aligned); bit 0 = 0 → A32 at `target`, which must satisfy `target[1:0] = 00` (`10` is UNPREDICTABLE). Callers are A32; `lr = blx + 4`. Identical for C1–C4.

`REC = 0x40E4DF02` has `REC mod 4 = 2`, so address `REC + off`:
* **A32 entry** needs `off mod 4 == 2` (e.g. `off = 0x2 → 0x40E4DF04`; mechanically checked for off 0..255). Slot value is the plain address.
* **T32 entry** needs an even address (`off` even); slot value = address `| 1`.
* An A32 slot value with address mod 4 = 2 is the UNPREDICTABLE case and must be avoided.
* ARMv7-A-only A32 instructions already in the image (`udiv`, `movw/movt`, `bfi`) show the T32 ISA exists; `SCTLR.EE = 0` (bit 25 of `0x20C5187D`).

**Grade (b): PASS** (DIRECT for "no mask", EXTERNAL-RULE for interworking semantics).

## 4. (c) 16-byte granularity, unaligned base, who owns the bytes

**Write arm** (T-214/T-216 words re-pinned): `0x405CAD34 cmp r4,#0x10000` (hi16 must be exactly `0x0001`), `uxth(P1)` at `0x405CACA0`, `dst = 0x40E4DF02 + off` (`0x405CAD4C`), `src = 0x413E3310` (= P2..P5), `len = 0x10`, `memcpy 0x40008B8C`. Any 16 bytes at any `off 0..0xFFFF`. memcpy takes the aligned LDM/STM path iff `off mod 4 == 2`, else byte/shift paths — same result.

**Granularity:** no constraint on contiguity. Writes start at any `off`, may overlap (last write per byte wins), and the final write can be shifted back to end exactly on the last payload byte; `ceil(N/16)` commands cover N bytes. The unaligned `REC` only changes which offsets are 4-aligned (§3).

**Small correction:** last byte written is `0x40E5DF10` (`REC+0xFFFF+15`), exclusive end `0x40E5DF11`; T-216's `0x40E5DF12`/`0x10010` is one byte long. No result changes.

**Slot-covering writes (neighbours are overwritten).** Full 4-byte cover needs `off ∈ [O-12, O]` (T-216's `[O-15,O]` includes partial covers that leave unknown old bytes in the slot). Camera constant-address accesses inside the union footprint (T-216 census; `R`/`W` = instruction counts):

| Slot | `O` | `off` range | Footprint | Live neighbours in footprint |
|---|---|---|---|---|
| SD `0x40E4E3F4` | `0x4F2` | `0x4E6..0x4F2` | `[0x40E4E3E8,0x40E4E404)` | `+0x08` "SD" ptr (W12), `+0x10` flag (R204), `+0x14` slot, `+0x18` flags (R125, tested by C2), `+0x1C` state (R2/W2), `+0x20` last result (R116/W19) |
| VFS k=0 `0x40E4F12C` | `0x122A` | `0x121E..0x122A` | `[0x40E4F120,0x40E4F13C)` | `+0x880/+0x884/+0x888` (pool head/size/count), `+0x890`, `+0x894` (second hook), `+0x898` |
| VFS k=1 `0x40E4F14C` | `0x124A` | `0x123E..0x124A` | `[0x40E4F140,0x40E4F15C)` | record 1 head/size/count words |

So a slot write needs a read-modify-write (`0x1027` Send at the same offset, then Write) for every neighbour the camera is using; the camera also rewrites some of those words concurrently (`+0x20` W19) — a race, runtime.

**New finding — the "empty tail" is a live VFS node pool (DIRECT).** `FUN_4005BC7C` initialises record 0 of the VFS object `0x40E4E8A0`:
```
4005BE18 E59F3098 ldr r3,=0x40E4F158 ; BE20 E5843878 str r3,[r4,#0x878]   base
4005BE24 E3A03E2A mov r3,#0x2a0      ; BE28 E5843884 str r3,[r4,#0x884]   stride 0x2A0
4005BE2C E3A03078 mov r3,#0x78       ; BE30 E5843888 str r3,[r4,#0x888]   count 0x78
4005BE50 mov r0,r5(=0) ; BE58 bl 0x4005B6D0                                free-list builder
```
`0x4005B6D0` sets head `[+0x87C] = base` (`B6E8`), writes `node[i].next = node[i]+stride` as the **first word of every node** (`B6FC add r4,r1,ip; B700 str r4,[r1]`) and terminates with 0 (`B714 mul r0,ip,r0; B71C str r2,[r3,r0]`). Pool 0 = `[0x40E4F158, 0x40E62C58)` = 80,640 B; it abuts record 1's pool `[0x40E62C58, 0x40E631F8)` (base/stride 0x18/count 0x3C, `BE5C..BE74`, call at `BE94`). Nodes 0..90 start inside the F79 window (0..89 lie fully inside); the T-216 "60,858 B with no constant reference" tail is therefore **census-free but not owner-free**. Record 0 installs the k=0 callback `0x4005B8E4` at `+0x88C` and record 1 `0x4005B8C4` at `+0x8AC`; `k ≥ 2` is not initialised by this function (slot 0 unless another writer exists — UNKNOWN; a zero slot is skipped by the null test).

Consequences for layout: a contiguous payload in the tail overlays node bodies and, if it spans a node boundary, the link word at `0x40E4F158 + 0x2A0·i` (`off = 0x1256 + 0x2A0·i`; initial value `node + 0x2A0`, readable with Send). Overwriting a link word corrupts the free list for `AllocNode` (C4 pops `[rec+0x87C]` and writes `node->next` into the head, `C6D0..C6D4`; success path zeroes `[r4]`, `C71C`). Whether the camera allocates/frees the nodes you occupy between writes is **RUNTIME** (free-list occupancy). The census cannot show it because the accesses are pointer-based. Allocation is LIFO from the head (low addresses first), so the high end of the window is the least-recently-used part of the pool — a heuristic, not proven.

**Grade (c): PASS** (arithmetic, DIRECT); camera-rewrite-between-writes: **NONE by constant address, UNKNOWN for the pool**.

## 5. (d) Entry state

`r4` in `0x4004E9DC` is written only at `0x4004EA20` (`= 0x40E4E3E0`), `0x4004EA2C` (`addeq +0x28`), `0x4004EA4C` (`add +0xC0`), plus `0x40050204 (ands r4,r1,#0x1000000)` on the exit tail; a forward CFG walk from `0x40050204` reaches the `pop` at `0x400502AC` and no consumer. `r5 ∈ {1,2}` (`0x4004E9E0..0x4004E9F0`). `r5 == 2`: `0x4004EA2C` then `beq 0x4004EA50` **skips** the `+0xC0` → `r4 = 0x40E4E408`; `r5 == 1`: `r4 = 0x40E4E4A0`.

| Consumer | r0 | r1 | r2 | r3/ip | lr | Return use |
|---|---|---|---|---|---|---|
| C1 `0x4004EFC0` | `0xFF00 \| byte[r4+0x6D]` | `r4+0x4C` = `0x40E4E4EC` (r5=1) / `0x40E4E454` (r5=2) — **a window address** | `0x10` | slot | `0x4004EFC4` | ignored here |
| C2 `0x4004F948` | `byte[r4+0x6D] \| (r7<<8)` (`r7` = `byte[r4+0x70]` if the conditional `ldrbne` ran) | same | `0x10` | `ip` | `0x4004F94C` | stored to `[desc+0x20]`; low nibble steers flow (`F954/F958`) |
| C3 `0x4004FE54` | `byte[r4+0x6D] \| (sl<<8)` | same | `0x10` | slot | `0x4004FE58` | `ands r3,r0,#0xF`, stored `[r7+0x20]`, `beq FE8C` on 0 |
| C4 `0x4005C6EC` | `r5` = id (non-zero) | `r4` = node popped from free list (pool 0: window address) | not set (stale) | slot | `0x4005C6F0` | `subs r7,r0,#0; bne C710` → return must be **non-zero** or the error/log path runs |

Frames: SD sites share `0x4004E9DC`: `push {r4-r11,lr}` (`E92D4FF0`) + `sub sp,#0x24` (`E24DD024`) = `0x48` B, `pop {r4-r11,pc}` at `0x400502AC` (`E8BD8FF0`) — a payload must preserve `r4-r11`, `sp` (8-byte aligned) and return via `bx lr`; `r0-r3,r12` are free except for the return-value meaning above. C4: `push {r3,r4,r5,r6,r7,lr}`, preserve `r4-r7` (node, id, index). The callback shape `fn(code, buf16, 16)` holds for the SD sites; at C4 it is `fn(id, node)`. Note the SD `buf16` pointer is itself inside the host-writable window. **Extra consumer found** in `FUN_4005C5F4`: `[rec+0x894]` `blx` at `0x4005C664` (slot `0x40E4F134`, installed `0x4005B72C`, reached when the free list is empty); not analysed further. **Grade (d): PASS, DIRECT**; runtime values of r4-derived bytes and the original callbacks' return values are UNKNOWN.

## 6. (e) Cache maintenance

* **Whole-slice census of `mcr p15,…,c7,…`:** 59 sites, all inside two blocks — boot/maintenance `0x400011B0..0x40002AE8` (45) and the relocation-template tail `0x40E380D0..` (14). Nothing in `0x4006F5xx` (C1's lock/unlock callees).
* **API:** range engine `0x400028C4`; wrappers `0x400029C0` (r2=0 → `c7,c6,1` DCIMVAC), `0x400029B8` (1 → `c7,c14,1`), `0x400029C8` (2 → `c7,c10,1` DCCMVAC), `0x400029D0` (3 → `c7,c11,1` DCCMVAU), `0x400029D8` (= clean-PoU then `b 0x40002924`), `0x40002924` (I-cache invalidate `c7,c5,1` + `c7,c5,7`). Callers: 271/153/76 direct for the first three, 3 for `0x40002924`; `0x400029D8` has 0 direct callers and one literal reference (`0x401EB404`).
* **Write path:** memcpy `0x40008B8C..0x40008CAC` has no CP15 and no barrier; the handler `[0x405CA67C,0x405CAD84)` has no cache-API call in its direct-BL closure to depth 4 (301 nodes). Depth 5–6 reaches `0x400029C8/B8` through shared services far from the reply path; not claimed.
* **Consumer function `0x4004E9DC`:** five direct calls, all `0x400029C0` (**invalidate**, SD DMA buffers) at `0x4004ED6C, F240, F324, F674, F6F4`; no clean, no I-cache op, none between slot load and `blx`.
* **Positive control:** where the firmware copies code/data for another agent it does it fully: `0x4004907C bl memcpy; 0x40049080 DMB; 0x4004908C bl 0x400029C8 (clean); 0x40049098 bl 0x40002924 (I-inval)`. Nothing equivalent is on the `0x1027` path.

**Is T-218's `C=0 B=1 TEX=101` statically decidable?** T-218 §4 says `TRE=0` with `TEX[2]=1` routes the type through PRRR/NMRR. By the ARMv7-A short-descriptor rules, PRRR/NMRR are consulted only when `SCTLR.TRE = 1`; with `TRE = 0` (`SCTLR = 0x20C5187D`, bit 28 clear, confirmed) and `TEX[2] = 1`, the type is read from the descriptor: **Normal, cacheable, outer = `TEX[1:0]`=01 Write-Back/Write-Allocate, inner = `{C,B}`=01 Write-Back/Write-Allocate**, shareable. (`AFE = 1`, bit 29: AP is the simplified model; PL1 RW unaffected.) **EXTERNAL-RULE, not repo-held — needs an independent check against DDI0406C B3.8** before T-218 §4 is amended. If it holds, the question is no longer "PRRR unknown" but "is the runtime section the in-image template?", which T-218 already says is Boot-ROM-built and unreadable.

**Consequence (conditional):** host bytes are CPU stores into Write-Back cacheable memory with no clean-to-PoU and no I-cache invalidate before the consumer runs; the L1 I-cache does not snoop the D-cache (EXTERNAL-RULE), so a first fetch may read stale memory unless the lines are evicted or the implementation treats shareable Normal as non-cacheable. Eviction timing and that implementation behaviour are runtime. **Grade (e):** absence of maintenance on the path **PASS (scoped; indirect calls via the 8 literal references to API entries not excluded)**; coherent-at-execution **INCONCLUSIVE, RUNTIME-only**.

## 7. Feasibility statement and remaining uncertainty

A host payload **can be laid out** so that every consumer accepts its address: A32 at an address with `off mod 4 == 2`, or T32 at an even address with bit 0 set; any 16-byte chunking works (overlap allowed); the payload must `bx lr`, preserve `r4-r11`/`sp`, and return a value matching the consumer (non-zero at C4; low-nibble semantics at C2/C3). Per-site constraints are in §2–§5.

Runtime-only deciders (none can be read from held bytes): (1) the runtime section descriptor and effective cache/shareability behaviour for `0x40E4Exxx`, which decide I/D coherency (and XN per T-218); (2) whether the callback path is reached after a write and what value/gating the SD descriptor holds (`[desc+0x14]`, `+0x18`, `[r4+0x84]`); (3) VFS pool occupancy and who writes `k ≥ 2`; (4) the original callbacks' return values.

Also noted for the lead: the T-216 limitation list is superseded for the tail — runtime-indexed accesses via the node pool should replace "empty" in any summary.

## 8. Single best next experiment

**Static, no device:** independently verify against DDI0406C that `SCTLR.TRE = 0` disables PRRR/NMRR remap (so `TEX=101 C=0 B=1` is Normal WB-WA), then amend T-218 §4 accordingly. This converts (e) from "type unknown" to "type known, runtime table unknown". **Live (separate approval, read-only):** one `0x1027` Send at `P1 = 0x4F0` returns `[0x40E4E3F0..0x40E4E3FF]` — flag, callback, `+0x18`, state — which fixes whether C1–C3 are reachable at all (T-216 §8).

## 9. Claims

| ID | Claim | Grade |
|---|---|---|
| T221-1 | The four consumers apply only a null test to the slot value; no range/magic/alignment check | **PASS**, DIRECT |
| T221-2 | A32 needs `off mod 4 == 2`; T32 needs even address with bit 0 set | **PASS** (EXTERNAL-RULE semantics) |
| T221-3 | Write granularity places no contiguity constraint; slot-covering writes clobber live neighbours | **PASS**, DIRECT |
| T221-4 | The T-216 tail `[0x40E4F158, …)` is VFS record-0 node pool (120 × 0x2A0) | **PASS**, DIRECT |
| T221-5 | SD sites pass `r1` = window address, `r2 = 0x10`, and consume the return value; C4 needs non-zero return | **PASS**, DIRECT |
| T221-6 | No cache maintenance on the write path or between load and `blx` | **PASS** (scoped) |
| T221-7 | `TRE=0` makes the section type descriptor-defined (Normal WB-WA) | **PROPOSED** (EXTERNAL-RULE, needs independent check) |
| T221-8 | Coherent execution of host-written bytes | **INCONCLUSIVE** (runtime-only) |
