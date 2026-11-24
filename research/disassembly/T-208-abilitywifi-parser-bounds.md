# T-208 — AbilityWiFi port-55740 receive path: are host-sent lengths bounded?

Static, read-only. Not exploit development: this grades bounds only.

* Binary: `usr/sbin/AbilityWiFi` (temp copy of the T-202 rootfs, **not** copied into the repo), 1,718,936 B,
  SHA-256 `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` (verified by the script, fail-closed).
* ELF32 ARM LE, `ET_EXEC`. VA = file offset + `0x10000` for `.text`/`.rodata` (first `PT_LOAD` vaddr `0x10000`, off 0). All
  addresses below are VAs (same convention as T-206). Tools: Apple `objdump -d` (ARM mode), Python/capstone word checks.
* Script: `scripts/disassembly/t208_abilitywifi_bounds.py <binary>`. **Run result: `OVERALL PASS (all assertions)`** (every
  listed instruction word and structural fact re-derived; a wrong-file run exits 2 on hash mismatch, verified).
  The script asserts facts (words, constants, absence of compares), not the grades themselves; grades are the report's inference.

## 1. Result in one table

Receive path (T-206): `Network_TCPServer` conn thread `0x84DC0` → `memset(buf,0,4096)` → `recv` (`0x84AFC`) →
`PTPIP_FujiFilm_RecvDataProcess` `0x72218` (callback at conn+0x34) → `len` = recv return, so `len <= 4096`.
`pkt` = heap block from `WirelessUtility_AllocMemCore(conn+0x24 = 4096)` (`0x84DE0`); all copy sources below are in it.

| # | Site (VA) | Host field | Destination (kind, size) | Check present? (instruction evidence) | Grade |
|---|---|---|---|---|---|
| 1 | recv `bl recv@plt` `0x84B28` | — (`len` arg = conn+0x24 = 4096, `mov r2,#0x1000` at `0x73EE8`) | `pkt` heap, 4096 B | The kernel bound `<= size` **is** the check; buffer is zeroed before every recv (`0x84EEC`). `len > 0x5B4` only logs (`0x72238 cmp r2,r3`; `0x7223C bls 0x72264` skips just the log). A negative return is rejected (`0x84F44 bge`). | **BOUNDED** |
| 2 | Init hostname `memcpy(rec+6, pkt+28, 54)` `0x723C8` | none: count is the **constant** `mov r2,#54` (`0x723C4`) | `rec` = `AllocCleanMemCore(60)` (`0x72344`) heap, 60 B; `rec+6..rec+60` = exactly 54 B | Nothing "enforces ≤54 B of hostname": the copy is always exactly 54 B whatever the name length, so rec cannot overflow (6+54=60) and the source (`pkt+28..pkt+82`) is inside the zeroed 4096-B buffer. The hostname is validated *afterwards* by `0x7213C` (`strpbrk`, non-empty, field compare) — read-only, no copy. Downstream `0x710D0` copies a fixed 60 B (`0x718FC mov r3,#60`). | **BOUNDED** |
| 3 | Command staging `memcpy(0x1D0E88, pkt, len)` — `0x1016` `0x72674`, `0x9040` `0x72784`, `0x9051` `0x726B8`, `0x9060` `0x726FC`, `0x9804` `0x72740` | `len` = whole-packet recv length (r2 = `[fp-0x44]`, `ldr` at `0x72670` etc.) | `.bss 0x1D0E88`, region up to the next referenced object `0x1D2EAC` = **8,228 B** (36-B header + 8192-B payload area) — extent inferred from adjacency, no symbol | `len <= 4096 < 8228` by site 1; no separate compare needed. **Address correction:** the code builds `0x1D0E88` (`movw #0xE88`/`movt #0x1D` at `0x72264`/`0x72268`, again at `0x72678`, `0x72788`), **not** `0x1D3E88` as T-206 §3 L7/§4.1 wrote (typo; the neighbouring state words `0x1D0E5C..0x1D0E84` and the `+0x20`/`+0x24` field layout confirm). | **BOUNDED** (extent inferred) |
| 4 | Data-container payload `memcpy(0x1D0EAC, pkt+12, n)` `0x72904` | **`n = u32@pkt+0 − 12`** (`0x728D4 sub r2,r3,#0xC`), stored to `0x1D0EA8` (`0x728E0`); tunnel length `n+36` stored to `[0x1D0E80]` (`0x72914`) | `.bss 0x1D0EAC`, **8,192 B** (up to the pointer variable `0x1D2EAC`; inferred) | **None.** `[0x728C4,0x72904)` has no compare/branch (script-asserted); `n` is compared neither to the recv length (4096), nor to 8192, nor to the packet. `n` is a full u32: `0..11` wraps to ~4 GiB. Reachable for any packet whose u16@+4 == 2 (`0x7438C`→`0x72568 cmp r3,#2`→`0x728A8`) when state `[0x1D0E60] != 3`; there is no staged-command precondition and no init gate seen in the branch (the init-deny path `0x724A0` writes only `[0x1D0E5C]`). | **UNBOUNDED** |
| 4b | Tunnel send of that buffer: `0x72E14/0x733C0/0x73688 → 0x7197C → 0x710D0`: `memcpy(dst+40, 0x1D0E88, [0x1D0E80])` `0x7123C`, then `0x5E5B8 memcpy(shm, buf, len)` | `len` = `n+36` (data) or recv len (commands) | `dst` = `0x5E3A4(table[ch])` = `DualosIpc_GetRequestShmBuffer` block (size = descriptor `+0xC`, **UNKNOWN**), or `.bss 0x1CD640` 12,288 B fallback (`0x71198`) | `0x71200`–`0x71214` test only `ptr!=0 && len_field!=0`; `0x5E47C` does `memset(shm,0,desc+0xC)` then `memcpy(shm,…,len)` (`0x5E5A8`/`0x5E5B8`) with **no compare of len to desc+0xC**; the only range test is the channel index `<=7` (`0x5E4C0`). Both source (8,228-B region) and destination are exceeded for large `n`. | **UNBOUNDED** (dst size UNKNOWN; downstream of #4, which already faults first on size) |
| 5a | Header copy `memcpy(0x1CD5FC, cursor, 20)` `0x71CD0` | none (constant `mov r2,#20`, `0x71CCC`) | `.bss 0x1CD5FC`..`0x1CD610` | Constant count. Source `cursor=[0x1CD5F8]` already holds `total > 32` bytes (gate `0x71CAC cmp r3,#32`, `0x71CB0 bls`). | **BOUNDED** |
| 5b | Header copy `memcpy(0x1CD610, cursor+0x14, 12)` `0x71CF4` | none (constant `mov r2,#12`, `0x71CF0`) | `.bss 0x1CD610`..`0x1CD61C` (next object `0x1CD620` flag byte) | Same. | **BOUNDED** |
| 6a | Reassembly append `memcpy([0x1CD5F8]+[0x1CD4F0], pkt, len)` `0x71C68` | `len` = recv length (`≤4096`) per packet; **cumulative** `total=[0x1CD4F0]` | heap block `[0x1CD5F8]` = `AllocCleanMemCore(0x400040)` = **4,194,368 B** (`0x7408C`/`0x74090`) | **No** compare of `total+len` (or `total`) to `0x400040` anywhere in `[0x71A74,0x72138)` (script: no `cmp #imm>32`, no `movt` of a ≥`0x40` constant). `total += len` unclamped (`0x71C88`). Offset `+0xC` is read **only** for the log (`0x71D1C`, sole `ldr …,#0xC` of the header) — it is never an index. TotalSize `+0x10` is only tested `!= 0` (`0x71D74`). ContainerLength `+0x14` (`0x1CD610`) is only the completion threshold `total >= containerLength−12` (`0x71F34 blo`), unsigned; a host value `< 12` wraps `−12` to ≈4 GiB, i.e. never completes. The only resets of `total` are completion (`0x72094`) and none on the cancel path (`0x71D7C`, `totalSize==0`, which returns without clearing). So a host that withholds completion can append > 4 MiB by repeated ≤4096-B packets. | **UNBOUNDED** (cumulative) |
| 6b | Payload shift `memcpy(buf, buf+32, total−32)` `0x71EE0` | derived from accumulated `total` | same 4 MiB heap block | Source/dest bounded **iff** `total ≤ 0x400040` (which 6a does not guarantee); overlapping-range `memcpy` (UB, not a bound issue). | **UNBOUNDED** (inherits 6a) |
| 6c | Write-out `fwrite(buf, total, 1, f)` `0x72030` | `total` | file, not memory; reads `total` B from the 4 MiB block | Over-read only if 6a already overflowed. | **UNKNOWN** (not a write into memory; scope-limited) |

Grades one-line: recv BOUNDED; init-hostname BOUNDED; 0x1016/9040/9051/9060/9804 staging BOUNDED; Data-container payload
**UNBOUNDED**; tunnel (`0x710D0`/`0x5E47C`) **UNBOUNDED** (dst size UNKNOWN); hdr copies 20 B and 12 B BOUNDED;
reassembly append **UNBOUNDED** (offset/totalSize unused for indexing, no compare to the 4 MiB buffer, no compare to
containerLength).

## 2. Other host-length copies on the same path (listed, not deep-traced)

| Site | Note |
|---|---|
| `0x74400` in `0x743D8` | `memcpy(tmp,pkt+4,4)` constant 4 — BOUNDED. |
| `0x718B4` memcmp(pkt+8, `0x164F44`, 16) | read-only compare, in-buffer. |
| `0x7213C` `strpbrk(pkt+28, …)` | read-only; terminates inside the zeroed 4096 buffer. |
| `0x72D40…0x73C4C` `memset(0x1D0E88,0,32)`, `memset([0x1D2EAC],0,41)` | constant sizes. |
| `0x71198` `memset(0x1CD640,0,12288)` | constant. |
| `0x7301C/0x73040/0x73068/0x731B8/0x73238/0x7329C/0x732FC/0x73434` (send callback `0x729DC`) | reply-building; lengths come from the ThreadX reply / container, not directly from host bytes. **Not traced** (UNKNOWN). |
| `0x74268`, `0x74328` + callers of `0x72218` at `0x7428C`/`0x7434C` | a second caller of the recv callback inside another function (not the TCP thread): not traced; the TCP path reaches `0x72218` only via the `0x1658E0` callback slot. UNKNOWN. |
| `snprintf(0x1CD4F8,256,"/media/diskh/%s",reply+4)` `0x71BC8` | size-capped (256); source is the ThreadX `0x5152` reply, not a host field. |
| `0x71C2C fopen`, `"mountdisk start diskh"` syscall `0x71B2C` | not copies; path is not host-supplied (T-206 §4.2). |

## 3. Hardening

**Fixed base `ET_EXEC` at `0x10000` (no PIE); `PT_GNU_STACK` flags `rw-` (non-executable stack requested); no `PT_GNU_RELRO`, no
`DT_BIND_NOW`/`DT_FLAGS` (lazy binding, writable `.got` `0x1B8780`..`0x1B8F48`); no `__stack_chk_fail` and no `*_chk` imports
(no stack protector, no FORTIFY); `memcpy`, `recv`, `fwrite` are plain libc imports (no `_chk` variants)**.

Where targets live: site 3/4 destinations `0x1D0E88`/`0x1D0EAC` and site 5 `0x1CD5FC`/`0x1CD610` and the fallback
`0x1CD640` are **`.bss`** (`0x1C3548..0x235FBC`, fixed addresses). Site 1's `pkt` (4096 B), site 2's record (60 B) and site 6's
reassembly buffer (`0x400040`) are **heap** blocks from `WirelessUtility_AllocMemCore`/`AllocCleanMemCore` (imported from
`libwlssut.so`; the underlying allocator, mmap threshold and neighbours were **not** analysed). No stack destination
on the host-length paths (the 224-B / 80-B frames hold only locals; the host-length copies never target them).
Caveats: ASLR state of the kernel/libs and heap, the libc (`libc.so.0`, likely uClibc) and whether the platform enforces NX
at runtime were not examined. NX would not stop data-only corruption of the `.bss` pointers noted below.

## 4. Controllability observations (relevant to severity, not exploit steps)

* Site 4: source bytes are `pkt+12 ..` and the packet buffer is only 4096 B, so only the first ≤ 4084 B of the copy are
  host-chosen; for `n > 4084` the remaining bytes come from whatever follows the 4 KiB heap block (not host-chosen via this
  packet), and `n` large enough to leave the mapped heap faults (a crash/DoS: `u32@+0 < 12` gives `n ≈ 4 GiB`).
* The first objects after the 8192-B payload area are `.bss` variables used by the same path: `[0x1D2EAC]` (container pointer,
  98 uses), `[0x1D2EB4]` (the `pkt` pointer handed to the tunnel, set `0x7292C`), `0x1D2EB8` (timeval). Whether the bytes that
  would land there are attacker-determined depends on the heap neighbour above — UNKNOWN. I did not model the effect.
* Site 6a: the written bytes are fully host-controlled (each packet ≤ 4096 B, from the TCP stream) but the cost is > 1024
  packets (> 4 MiB) with the 8 s `SO_RCVTIMEO` per read; the landing zone depends on the heap/mmap layout past the 4 MiB block —
  UNKNOWN (allocator not analysed).

## 5. Claims

| ID | Claim | Verdict |
|---|---|---|
| T208-C1 | The recv length is ≤ 4096 and never exceeds the 4096-B heap buffer; `len>0x5B4` only logs | **PASS** |
| T208-C2 | The init hostname copy is a constant 54 B into a 60-B record at +6: no overflow, whatever the name length; no code enforces ≤54 | **PASS** |
| T208-C3 | The five command-staging memcpys to `0x1D0E88` use the recv length (≤4096) into an ≈8,228-B `.bss` region | **PASS** (extent inferred by adjacency; address corrects T-206's `0x1D3E88`) |
| T208-C4 | The Data-container payload copy to `0x1D0EAC` uses `u32@pkt+0 − 12` with no bound against 8192 B, the 4096-B packet, or its own length | **PASS** (as a statement of an *unbounded copy*; actual memory effect on-device **INCONCLUSIVE** — no dynamic test) |
| T208-C5 | The header copies at `0x71CD0`/`0x71CF4` are constant 20/12 B into a 32-B `.bss` region | **PASS** |
| T208-C6 | The reassembly append has no check of `total+len` against its 4,194,368-B buffer, nor against totalSize/containerLength; offset is never an index | **PASS** (as a code statement; reachability in the field assumes the ordinary 0x9041/0x9042 → state 3 flow T-206 proved live) |
| T208-C7 | `AbilityWiFi` has fixed base, NX-flagged stack, no RELRO, no stack protector, no FORTIFY | **PASS** |
| T208-C8 | The `0x710D0`/`0x5E47C` tunnel copies have no length check against the shm buffer size | **PASS** (code); shm buffer size **UNKNOWN** |
| T208-C9 | Any of C4/C6 gives *controlled* code execution | **INCONCLUSIVE** — not tested, not asserted; see §4 |

## 6. Scoped negatives and blind spots

* "No compare in `[0x728C4,0x72904)`" and "no `cmp #imm>32`/size `movt` in `[0x71A74,0x72138)`" are scoped to those exact
  ranges and to immediate compares / `movt` constants. A **register-to-register compare against a size held in memory**
  (e.g. `ldr r2,[sizevar]; cmp r3,r2`) would not match my immediate scan; I read the whole of `0x71A74–0x72138` and `0x728A8–0x72938`
  by eye and found none, but this is not a mechanical proof for the register form.
* A bound enforced **elsewhere** (a wrapper before `0x72218`, the allocator's own behaviour, ThreadX side) is outside this scan;
  I saw none on the call chain `0x84DC0 → 0x84AFC → 0x72218`.
* Region extents (8,228 / 8,192 B) are inferred from the nearest *referenced* addresses in `.text` (movw/movt pairs and literal-pool
  words); a second unreferenced object, or padding, inside the span would shrink the true capacity, never enlarge it. `.bss`
  has no symbols (stripped), so the exact object sizes are UNKNOWN.
* State `[0x1D0E60]`'s value at connect time was not traced; "no init gate" means no gate in the data branch, not "no gate anywhere".
* `AllocMemCore`/`AllocCleanMemCore` are in `libwlssut.so` (not analysed); heap neighbours/mmap behaviour UNKNOWN.
* The send callback `0x729DC` and the second `0x72218` caller region (`0x74200–0x74380`) were not traced.

## 7. Best next experiment

Static, offline, ~1 task: analyse `libwlssut.so` `WirelessUtility_AllocCleanMemCore`/`AllocMemCore` plus the uClibc `malloc`
mmap threshold from the same rootfs to establish what immediately follows (a) the 4096-B `pkt` block and (b) the 4,194,368-B
reassembly block. That single result decides whether the two UNBOUNDED writes land on host-controllable bytes, an unmapped
page (crash only), or other live objects — i.e. it converts UNBOUNDED into a defined severity without any device contact.
