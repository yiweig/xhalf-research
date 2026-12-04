# T-308 (XHF-524), owner item 3: what does `0x4000F270` accept as a plain card file?

**Investigator 2 of 2. Static analysis only, DESCRIBE ONLY.** No file constructed, nothing written to any card or device, no live round, no Linear writes, no commits. Prior claims (T-297, T-293, T-302, the sealed T-304 audit) were treated as hypotheses and re-derived from the bytes.

## 0. Provenance

| Item | Value |
|---|---|
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B, SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` (checked fail-closed). VA = file offset + `0x40000000`. Image end `0x400A2A00` (exclusive). |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (checked). |
| Container (size and first bytes only, for E4) | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B; opened `rb`, first 0x210 bytes read; hash not re-checked here (T-304 pinned it as `3c1c6629…5d68`). |
| Tools | Capstone 5.0.7 (A32), the hand-written interpreter `scripts/disassembly/t308_a32.py`, the harness `scripts/disassembly/t308_f270_plainfile.py`. Ghidra not needed. `python3 -I -B`, deterministic (two runs byte-identical). |
| Script SHA-256 | `t308_a32.py` `618b1ad4b26bbd3c4186abfe85d4ba89a80c76f617ab6a0f8d17211faf2f70c2`; `t308_f270_plainfile.py` `f9bf33ac54d6a9406cf8487b3f55e998f3ce5c4f02fbfc80e81a291c6ae1330b`; run output (72 checks, 0 FAIL) `e505b85598641c0025a6a85a0f4ddafc4011bf4393bead9af15958dd9ac3ee52` |
| Reproduce | `python3 -I -B scripts/disassembly/t308_f270_plainfile.py` from the repo root. |

**What the script is.** 100 instruction/literal words on the path are pinned (`P0`). The interpreter executes the real `0x4000F270` bytes, the boot task `0x4000F1B0`, the handoff `0x4001219C` and the DMA stub copy `0x400123DC` (executed from its imem copy). It raises on any unmodelled instruction or unmapped read. Callees are replaced by named Python models (`strcmp`, `strncmp`, `strlen`, memcpy, `printf`, vfsOpen/Size/Seek/Read/Close, malloc/free, the two checksum helpers, the device-op table, the task/semaphore calls, the cache wrappers, `0x40068ED0` DMA copy). Those models state what I believe the callee does; each is a hypothesis about the callee, named in the script. Model assumptions that the bytes do not settle: fd = 3, heap window `0x40400000..0x7F000000` (default), malloc 64-byte alignment, bss is zero-initialised (`[0x400A2A00,0x40100000)`), all RTOS/IRQ helpers return benign values. `G1` cross-checks the interpreter's instruction class against Capstone on all 877 distinct executed words (0 disagreements). `G2` runs 8 flag edge-case self-tests.

## 1. Answers (graded)

Grades: CONFIRMED / PROVISIONAL / UNKNOWN, scoped. "Model" means the interpreter run over the real bytes with the named HLE assumptions.

### Q1. The plain-file branch: path versus token, load address, read length, caps

| # | Claim | Grade | Evidence (VA, word) |
|---|---|---|---|
| Q1.1 | **Path versus token is decided by string compares of `r0` (kept in `r7`, `0x4000F280`), in this order**: `strcmp(r7, ":RAWCBOOT0..5")` (`0x4000F29C` `EB01E420` and five more `bl 0x40088324`), then `":DEF_FW1"`, `":DEF_FW2"`, then **prefix** `strncmp(r7, ":DEF_RAWC", strlen)` (`0x4000F374..388`), `":MB_FW1"`, `":MB_FW2"`, **prefix** `":MB_RAWC"` (`0x4000F3D4..3E8`). Each hit sets `r4` to a descriptor (`0x10000000..0x60000000`, `0x1000000`, `0x2000000`, `0x8000000`, `0x81000000`, `0x82000000`, `0x88000000`). A name that matches none (`"D:\firmware.brn"` starts with `D`) falls to `0x4000F3FC`. | CONFIRMED (words pinned; model: path reaches the open) | |
| Q1.2 | **The file branch is `r4 = vfsOpen(path, flags 0, 0)`** (`0x4000F3FC E3A01000`, `0x4000F408 EB00C483` = `bl 0x4004061C`; `0x4000F40C E2504000` `subs r4,r0,#0`). `r4 == 0` prints `"%s file open error"` (`0x400902F1`) and goes to `0x4000F548` (error log, then `0x4000FBD8`, return 1). Otherwise `r5 = vfsFileSizeGet(r4)` (`0x4000F434 EB00C838`, `0x4000F438 E1A05000`). From here `r4` is the open handle used as the "descriptor". | CONFIRMED | `N1`, `M3`, `M4`, `M18`, `M19` |
| Q1.3 | **Which arm a handle takes depends on its bit pattern.** The file arm is taken only if `r4 & 0x70000000 == 0` (`0x4000F514 E214B207`, then `fp==0` at `0x4000F77C/80`), `r4 & 0xFF != 0` (`0x4000FA34 E21410FF`), and `r4 & 0x08000000 == 0`. This assumes the VFS hands out a small positive handle. The handle range is not decoded. | PROVISIONAL (fd range assumed small) | `M16` (mask change moves the run onto the token arm) |
| Q1.4 | **Load address is a constant default.** `0x4000F274 E3510000` `cmp r1,#0`; `0x4000F278 03A01101` `moveq r1,#0x40000000`; `0x4000F288 E58D101C` `str r1,[sp,#0x1c]`. For `r1 == 0` (caller `0x4000107C E3A01000`) the value is `0x40000000`. It is later stored at `[0x400A2CB8+0x18]` (`0x4000FB7C E5863018`). **No header field, global or file byte participates.** The monitor's `boot <file> [addr]` passes a nonzero `r1` that replaces it (`B10`). | CONFIRMED | `B2`, `B10`, `M1`, `M6`, `M10` |
| Q1.5 | **The read is one whole-file read into a malloc'd buffer, not directly into the load address.** `size = r5` (file size). Buffer `[0x400A2CB8+0x10]` is `malloc(align_up(size, 0x200))` (`0x4000F6F4..704`). Then `seek(fd, 0)` (`0x4000FA54 EB00C371`, `r3=fp=0`, 5th arg `0`) and `vfsRead(fd, [S+0x10], size)` at `0x4000FA68 EB00C333` (`r1` loaded at `0x4000FA64 E5961010`, `r2 = r5` at `0x4000FA5C`). Success needs `read == size` (`0x4000FA6C E050B005` `subs fp,r0,r5`, `0x4000FA70 13A0B001`). | CONFIRMED (model: one read of exactly `size`) | `B1`, `B3`, `N3`, `M7`, `M8`, `M20` |
| Q1.6 | **Size limits.** No constant cap. Before the read: (a) `size == 0` rejected (`0x4000F5F4 E3550000`, `0x4000F5F8 0AFFFFF1`); (b) a burn loop `malloc(0x10000)` until the returned address is `>= load + size` (`0x4000F61C E59D201C`, `0x4000F620 E0859002`, `0x4000F65C E1500009`, `0x4000F660 3AFFFFF0`), then `free`s the last chunk and allocates the 0x10000-byte `imem` buffer and the image buffer. Any `malloc == 0` prints `"Buffer create error"`/`"imem buffer create error"` and returns 1. The effective cap is the heap window above `0x40000000+size`; its bounds are **UNKNOWN**. The pool is `[0x400BB7C4+8]/+0xC` (`0x4007F6DC`), initialised at runtime. Evidence that APP-sized (14.2 MiB) images fit: the same buffer sequence runs for the normal `:DEF_FW2` boot. | CONFIRMED (arms); cap value UNKNOWN | `N4`, `N5`, `E5`, `M6` |

### Q2. Every check between the read and the jump

On the plain-file arm (`fp == 0`, `r4` small positive, `r4 & 0xFF != 0`) the code after the read is:

| Step | Site | What it reads | Pass / fail | Failure goes to |
|---|---|---|---|---|
| read count | `0x4000FA6C/70` | `vfsRead` return vs `r5` | equal passes | `0x4000FB0C → 0x4000FB14` `"%s read error"`, `0x4000FB20 → 0x4000FBDC` return `fp=1` |
| (no checksum) | | The checksum arms at `0x4000FAE0..FAFC` are **not on this arm**. `0x4000FA74 EA000024` jumps straight to `0x4000FB0C`. | | |
| `0x10004054` mask-write | `0x4000FB24..3C` | `r4 & 0x7000000` (0 here, so `r0=0x80`, `r1=0x82`) | none | `bl 0x4006B1A4`: `[0x10004054] = ([0x10004054] & ~0x82) \| 0x80` (halfword). Sets bit 7, clears bit 1. |
| op `0xA` header read | `0x4000FB48..54`, `0x4000FB58/5C` | device op 0xA(`[S+4]+0x800`, -1) | **return value only prints** `"Header read error"` (`0x4000FB60`), no branch | continues |
| handoff block | `0x4000FB74/78/7C` | | none | `[S+0]=r4`, `[S+0x14]=r5`, `[S+0x18]=0x40000000` |

Where `S = 0x400A2CB8`. **There is no magic, version, length-field, checksum, signature or entry-selecting header test on the file arm.** The model's verdict (return, prints, handoff size/base/DMA/jump) is identical for five different file contents, including a `SUNP BURN FILE` magic and a `NAND RSV` header (`B9`, CONFIRMED over the model's HLE; see Section 4 for why that invariance means something).

The checksum arms exist only on the token/record arms, re-derived for completeness (positive and negative controls run, `C2..C4`, `D2`, `D3`):

* `0x4000FAE0..FAFC` (**only `:DEF_FW1/:DEF_FW2`, `r4 & 0xFF == 0`, `[sp+0x18] == 0`**): `r0 = sum16([S+0x10], r5)` (`0x4006B108` = byte sum, `uxth`), compared with `[sp+0x10]`, which is device op 4 sub-code `0xE`/`0xF` (`0x4000F4F8..50C`). Mismatch prints `"FW%d checksum error, expect %xh, real %xh"` (`0x400937E3`) and returns 1 (`0x4000FB08 → 0x4000FBD8`). For `:RAWCBOOTn` `[sp+0x10]` is 0 and this arm is not reached (they go through `fp != 0`).
* `0x4000F984..9AC` (**record arms, `[rec+0x38] & 1`**): `0x4006B130` word sum over `r5` bytes of `[S+0x10]` vs `[rec+0x9C]`. **A mismatch does not continue to the handoff.** It prints `"chksum:%08x != %08x"` and sets `fp=1` (`0x4000F9AC E3A0B001`). At `0x4000FA18 E35B0000` / `0x4000FA1C 1A00003C` `fp != 0` branches to `0x4000FB14` (`"%s read error"`) and returns 1 (model `C4`). **This corrects the sealed T-304 audit §2/§3 wording ("non-fatal ... continues").** Only "Header read error" is print-only.
* The record buffer the caller consumes has the string at **`+0`** (`0x4000F56C mov r0,r6`; `0x4000F58C bl strcmp(r6,":NO_BOOT")`; `0x4000F784 ldrb r3,[r6,#1]`), not `+0x40`; the `+0x40` in T-297 §1.4 is the source offset inside `RawCBootGet`. Offsets `+0x20` (device offset, to `sl`), `+0x24` (size, `r5`), `+0x38` (flags), `+0x9C` (checksum) are as T-297 says. (PROVISIONAL, not on the plain-file path.)

### Q3. The handoff

| Edge | Evidence | Grade |
|---|---|---|
| F270 creates semaphore `"bootSem"` if `[S+0x1C]==0` (`0x4000FB84 ldr r0,=0x40093830`, `0x4000FB88 bl 0x4008281C`), then task `"boot"` (`0x4000FBA8 ldr r0,=0x400914F0`), `r2 = 0x4000F1B0` (`0x4000FBA0`), `r3 = 1`, stack arg `0x10000` (`0x4000FB98`): `0x4000FBAC EB01CA30 bl 0x40082474`. Then `0x4000FBC0 bl 0x40082868(sem, -1)`. | pinned words; model logs `task_create boot 0x4000F1B0` then the wait | CONFIRMED (names are string arguments; the RTOS semantics of `0x40082474/0x40082868` are inferred from them: PROVISIONAL) |
| **Commit point.** The wait is infinite and the task never posts it: `0x4000F1B0` calls `0x4001219C`, which ends `blx r6; b .` (`0x40012358 E12FFF36`, `0x40012368 EAFFFFFE`). So the dispatch never resumes after the task is created. | direct bytes | CONFIRMED (CFG), PROVISIONAL (RTOS blocking) |
| Task `0x4000F1B0` (`0x4000F1B0..F26C`): `0x4007DA98(0)`; `0x400874E8(0)` (DRAM-monitor config, §Q4); if `[S] < 0` two IRQ-mask calls; **`memcpy(0x3F000000, [S+4]+0x800, 0x4000)`** (`0x4000F1F4 E3A0043F`, `0x4000F200 EB01E3EB`: this copies the device header read by op `0xA`, i.e. the on-device NAND reserved header, as the next stage's `"NAND RSV"` header; it is device-side, not file-side); if `[S] & 0x8000000` writes `[0x3F0001F8..FC]`; then `0x4001219C(r0=[S+0x10] image buffer, r1=[S+4] imem, r2=[S+0x14] size, r3=[S+0x18] base, [sp]=3)`. | pinned; model | CONFIRMED |
| `0x4001219C` (`0x4001219C..2368`): prints `pispBuf/pimemBuf/pbaseBuf/size` and `"\| Boot 3 \|"`; `0x4007E8CC(imem,0x800)` + `0x4007E958` + **`0x40068ED0` DMA copies the 0x800-byte stub `0x400123DC` into `imem`** (`0x400122C4..FC`; T-045/T-072 identified this); `0x4008202C(imem,0x800)` (I-cache sync of the stub: T-161 C9); `0x400745E8(1)`; **`cpsid i`** (`0x4001231C F10C0080`); `0x4007F5A4`; stores the handoff block at `0x3F00D000 = {image buffer, size (rounded up to even), base, [0x400A2F20], [0x400A2F24]}` (`0x40012328..54`); **`blx r6`** (the imem stub). | pinned; model executes it | CONFIRMED |
| Stub `0x400123DC` (executed from its imem copy in the model): `r6 = 0x4007E840(image buffer, size)` (cache-clean wrapper, **mode 2 = DCCMVAC**, `0x4008201C E3A02002`; table `0x40081F50..64`, `0x40081E60 mcr c7,c10,1`); `r0 = 0x4007E8CC(base, size)` (**mode 0 = DCIMVAC invalidate** of the destination, `0x40082014 E3A02000`, `0x40081DC0 mcr c7,c6,1`; for sizes `> 0x60000` the code takes a set/way path: `0x40081F10`, not decoded further); `[0x10000064] \|= 0x40`; `[0x10003008] &= ~1`; DMA loop in chunks of at most `0x100000` using regs `0x10003048` (src), `0x1000304C` (dst), `0x10003050` (len-1), `0x10003000` start/status (poll `ldrb [0x10003000] & 1`); **dst phys = `(base & ~0x40000000)`, src phys = `(buffer & ~0x40000000)`** (the `bic r0,r4,#0x40000000` in `0x4007E8C0/E94C`). Then **`movw r3,#0xB34; blx r3`** with `r0 = base`, `r1 = size` (`0x4001249C E3003B34`, `0x400124A0 E12FFF33`). Then `mrs r3,apsr; and r3,r3,#0x7f; msr cpsr_c,r3` (`0x400124A4 E10F3000`, `0x400124A8 E203307F`, `0x400124AC E121F003`): **clears the I bit, so IRQs are enabled** (F bit untouched). Then **jump**: `cmp r4,#0x40000000` (`0x400124B0 E3540101`); if equal `blx 0x40000200` (literal `0x400124D8`, `0x400124B8/BC`); otherwise `blx r4` (`0x400124C0 E12FFF34`). | pinned; model `B4`: DMA `src = buf & ~0x40000000`, `dst = 0`, `len = size rounded to even`, final jump **`0x40000200`** | CONFIRMED (for the model's arithmetic) |
| **Jump target.** For `r1 == 0` the base is the constant `0x40000000` and the **entry is `0x40000200`**, i.e. **file offset `0x200`** (not `0x40000000`). For a nonzero `r1` (monitor `boot <file> addr`) the entry is `r1` itself (`B10`). No header field participates. Both stock slices carry a code stub at offset `0x200` (`mov r0,#0x10000000; orr r2,r0,#0x1000`, `E3A00201 E3802A01`, check `E2`) and zeros in `[0x1F0,0x200)` (check `E3`). | CONFIRMED | `B4`, `M11`, `M15`, `E2`, `E3` |
| CPU/MMU/cache state at the jump. **MMU**: no `SCTLR` (`mcr p15,0,Rt,c1,c0,0`) write in the task, `0x4001219C`, the stub or the cache wrappers (`C1`, scope: those spans only). The cached VA window `0x40000000` maps PA `0` (the `bic 0x40000000` for the DMA addresses). So the first-stage MMU/cache configuration is inherited. The only TTB write on this path is `0x400007C0` (called at `0x4000F778`, both arms): `[0x3F004000] = 0x0001D406` (section 0 = VA `0..1 MiB`, PA 0, privileged read-only, `0x400007C8..CC`, `0x400007EC/F0`, TLB/BP invalidate `0x400007D8/DC`). **D-cache**: source cleaned, destination invalidated (above). **I-cache of the loaded image**: not invalidated by any visible instruction; only the unresolved `blx 0xB34` (r0=base, r1=size) could do it. **Interrupts**: masked (`cpsid i`) during the copy, unmasked (I=0) just before the jump. **Which core**: no `MPIDR`/CPUID read anywhere in the chain (0 CP15 reads), so no core selection is visible. | | PROVISIONAL; `0xB34` target UNKNOWN (T-161 C6..C8: outside the slice, hypothesis cache maintenance); core UNKNOWN |

### Q4. Rejection

**Every return path of `0x4000F270` on the file branch returns `1`** (the only `pop {..,pc}` is `0x4000FBE4`, `A4`). Entering via `0x4000FBD8 E3A0B001 mov fp,#1`, or `0x4000FBDC` with `fp == 1` (read error). Success also falls to `fp=1` but is only reachable if the `bootSem` wait ever returned, which the CFG says it never does after a task create. Return value is therefore **not a success signal** (T-297 §2.1 stands).

| Rejection arm (plain file) | Site | Message | Model |
|---|---|---|---|
| open fails | `0x4000F410 1A000007`, `0x4000F418` | `"%s file open error"` | `N1` return 1 |
| size 0 | `0x4000F5F8`, `0x4000F5C4` | `"file Size is 0"` | `N2` |
| malloc fails (burn loop / imem / image buffer) | `0x4000F630`, `0x4000F718`, `0x4000F680` | `"Buffer create error"` / `"imem buffer create error"` | `N4`, `N5` |
| short/failed read | `0x4000FA6C..74 → 0x4000FB14` | `"%s read error"` | `N3` |
| everything else | | **accepted** | |

**After the return** (caller `0x4000107C..88`): `r1 = r0`, print `"FW boot error %x"` (`0x4008F0F3`), `0x40001090 bl printf`, then the block `0x40001094..0x400010C4`: `0x40075EA4` (IRQ mask via `0x400662B0(0x80200)`, `[0x10005021]=0x3F`), `[0x10005105]=0`, `[0x10000030]=8`, `[0x10000034]=8`, `[0x10005100]=2`, `bl 0x400874E8`, `bl 0x40069374`, `b 0x400010E4` → pop and **return from the dispatch** `0x400009C4` (`0x40001390 bl 0x400009C4`, `0x40001398 b 0x400007F4`). `0x400007F4` creates the monitor ("Cmd", `0x40009CA0`) and returns.

* **There is no reboot on this path.** `0x400874E8` → `0x4006A064` → `0x40069ECC` is a **DRAM write-monitor channel configuration** (strings `hal_dram/hal_dram_mon.c`, `low(0x%08x)>high(0x%08x)`, channel name `$unp_0.7.14_sysboot`, MMIO bank `0x10015000..0x10015880`). The "reboot block" name and T-297's "reset-shaped" description are not supported: PROVISIONAL (role from strings and the register bank; I did not trace `0x40069374`'s helpers `0x4006934C/0x400692B0/0x40069210`, which touch byte registers `0x10000833/0x10000980`). The real reboot sequence (`'reboot'` print, 3000 ms sleep, `[0x1000003C]=1`) is at `0x40001054..6C`, on the card-ISP path only (`F1`).
* What happens after `0x400007F4` returns (whether the unit idles in the monitor, whether a watchdog fires): **UNKNOWN**.

**Persistence verdict (scoped).** On the plain-file arm and the rejection arm I find **no write to NAND/SD/eMMC/SPI, RTC, `COLDDATA` or RawCBoot/RSV area**:

* `A1`: no direct `bl` in `[0x4000F270,0x4000FBE8)` to vfsWrite `0x40040798`, the card ISP `0x4000FC70` or its engine `0x400172AC`.
* `A2/A3`: the only `[r8+0x60]` device ops in `0x4000F270` are `{4, 5, 0xA, 0x17}`. In the NAND op table (`0x4001BB80`, dispatch `0x4001BBA0`) they are **query (`0x4002DEE0`), `nandFwRead` (`0x4002C88C`, error string names it), the reserved-block read (`0x4002CC34`) and `0x4002C0C0`**. The writers are `6 → 0x4002C9CC` (`nandFwWrite`), `1`, `3`, `7`. **On the file arm only op `0xA` is issued** (`B8`).
* `P1/P2`: the closure over direct BL, tail B and `ldr rX,=imm; blx rX` from the F270 body (234 functions), the boot task (267), `0x4001219C` (208) and the failure-block roots (186) hits none of {vfsWrite, ISP, `nandFwWrite`, NAND rsv build/op3/op7}. The control root (the monitor's `isp` handler `0x40009DE4`) does hit `0x4000FC70`, so the scan can see writers.
* The MMIO/RAM stores the arm does perform: heap buffers, `[0x400A2CB8..]`, `0x3F000000+0x4000`, `0x3F00D000` handoff block, TTB `[0x3F004000]`, DMA regs `0x10003xxx`, `[0x10000064]`, **`[0x10004054]` bit 7 set / bit 1 cleared** (the bit-7 register the dispatch reads at `0x400009DC`; the normal `:DEF_FW2` boot sets bits 7 and 1 the same way, so it is a boot-path marker; its reset domain is **UNKNOWN**), IRQ-controller `0x10401xxx`, and on failure `0x10005xxx`/`0x10000030..34`/`0x10015xxx`.
* **Blind spots (not decoded)**: (1) the FAT/FS driver behind `posix_open/read/close` (`0x4004A9C0` etc. dispatch through a function-pointer slot `[r3+0x38]`): `vfsOpen(path, 0)` maps to internal mode 3 (`0x40040628`) versus mode 1 for flags `0x10`; flags 0 is also what the card ISP's own read-open (`0x4000FD10`) uses (`A5`, census: 16 sites use 0), but whether open/close of mode 3 updates a directory entry (access time) is **UNKNOWN**; (2) device op `0xA` and op 5 tables of the SD/eMMC/SPI drivers (only the NAND table decoded); (3) the helpers modelled as no-ops (`0x4006A340`, `0x400662B0/C4/D8`, `0x4007F5A4`, `0x40066B34`, `0x40087568`, `0x4007AC44`, `0x4007AA54`, `0x40069374` internals); (4) `0xB34`; (5) function-pointer tables and the loaded image's own behaviour. **Effect of the loaded image after the jump is payload-defined and not covered by any of this.**

### Q5. Formats

* **Would the stock APP slice, as a raw file named `firmware.brn`, pass every check on this arm?** In the model: **yes, with no wrapper or header** (`E1`: size `0xE38400`, 166 burn-loop allocations from the assumed heap base, DMA in 15 contiguous chunks of at most 1 MiB totalling the size, jump `0x40000200`, which is the stock `0x200` stub). Grade **PROVISIONAL**: the heap bound, `0xB34`, the VFS read-size behaviour, the fd range and malloc alignment are UNKNOWN, and "passes F270" is not "boots"; what the APP does when started this way is not analysed. Supporting argument for feasibility: the identical imem/image-buffer sequence is used for every F270 boot, including the normal-boot `:DEF_FW2`.
* **Minimal wrapper/header (described only):** none required by F270. The only format conditions are: the file opens with flags 0, has nonzero size, is read in one `vfsRead` call, its **offset `0x200` holds code valid for the entry state (ARM, IRQ on, first-stage MMU config)**, and bytes `[0x1F0,0x200)` are conventionally padding.
* **Same format as `:DEF_FW2` / RawCBoot?** The **payload** convention is the same (flat memory image, base `0x40000000`, entry `+0x200`, same handoff block and stub). The surrounding records are not: `:DEF_FW2` reads size/checksum/offset from device ops 4/5 (16-bit byte sum), `:RAWCBOOTn` from the 0x2A0-byte `RawCBoot` record (sum32, `+0x38` flag bit 0). **T-293's `"NAND RSV"` header is a device-side header, read by op `0xA` from the medium and copied to `0x3F000000` by the boot task; it never comes from the file.** A plain file needs none of those fields. If the device is NAND, the next stage still receives the unit's real RSV header (`C6` shows the print-only failure case). Which medium the op `0xA` hits on this unit is UNKNOWN.
* **Would an `FPUPDATE.DAT` container pass?** The container starts with `"SUNP BURN FILE"` (`53554E50 20425552 4E204649 4C450000`). On the file arm that is irrelevant (no content test, `B9`). In the model the 2.00 container (165,795,434 B) **passes if the heap window permits its size** (`E4`) and **fails with `"Buffer create error"` if it does not** (`E5`, 192 MiB window); the real limit is UNKNOWN. The entry would be container offset `0x200`, which is the first-stage slice's own vector table (`EA0000CE EA00008F`, `b 0x340`), now running **0x200 bytes above its link address**; the slice's literal pools hold absolute `0x4000xxxx` addresses (106 in the first 8 KiB) and it writes `VBAR = 0x40000000` (T-304 §1) onto the container header. PROVISIONAL that such a boot would malfunction; the point for the standing rule is only that **F270's acceptance does not depend on the file being a valid BRN container**. (For a `.brn` extension with a strap name, the ISP route is different and is not examined here.)

### Q6. F107 lesson: mutants that change what is read

Every selecting compare/load on the path has a mutant that changes the offset, base register, displacement or literal, not the branch condition. The verdict is the tuple (return/status, prints, open args, read length/destination, handoff size/base/descriptor/buffer, DMA src/dst/len, jump target, malloc count, event set). `D0` (patch with the same word) leaves the verdict unchanged. Results (`PASS` = verdict changed, as required):

| ID | Site | Mutation (what is read) | Verdict change |
|---|---|---|---|
| M1 | `0x4000F274` | `cmp r1,#0` → `cmp r0,#0` | base 0, jump wild (changed) |
| M2 | pool word `0x4000FC04` | `":DEF_FW2"` literal := the path pointer | path takes the token arm (changed) |
| M3 | `0x4000F40C` | `subs r4,r0` → `subs r4,r1` (handle from the wrong register) | open appears failed |
| M4 | `0x4000F438` | `mov r5,r0` → `mov r5,r4` (size from the handle) | size = 3, read length changes |
| M5 | `0x4000F5F4` | `cmp r5,#0` → `cmp r4,#0` (empty file) | size-0 rejection vanishes |
| M6 | `0x4000F61C` | `[sp,#0x1c]` → `[sp,#0x18]` (loop bound reads 0) | malloc count changes (3 MiB file) |
| M7 | `0x4000FA6C` | `subs fp,r0,r5` → `subs fp,r0,r4` | good read rejected |
| M8 | `0x4000FA64` | `[r6,#0x10]` → `[r6,#4]` (read destination displacement) | read lands in imem, DMA src changes |
| M20 | `0x4000FA64` | `[r6,#0x10]` → `[r7,#0x10]` (base **register**) | read destination changes |
| M9 | `0x4000FB78` | `str r5,[r6,#0x14]` → `[r6,#0x10]` | size/buffer words corrupt |
| M10 | `0x4000FB7C` | `str base,[r6,#0x18]` → `[r6,#0x1c]` | base lost |
| M21 | `0x4000FB74` | `str r4,[r6]` → `str r4,[r7]` (base register) | descriptor word lost |
| M11 | pool word `0x400124D8` | entry literal `0x40000200` → `0x40000300` | jump moves |
| M12 | `0x400123E8` | stub `[r3,#8]` → `[r3,#0xc]` | dest slot wrong, cache assertion/halt |
| M13 | `0x400123E4` | stub `[r3,#4]` → `[r3,#0]` | length slot wrong |
| M14 | `0x4000F240` | task `[r4,#0x10]` → `[r4,#4]` | DMA source changes |
| M15 | `0x400124B0` | `cmp r4,#0x40000000` → `#0xC0000000` | `+0x200` redirect lost |
| M16 | `0x4000FA34` | `ands r1,r4,#0xff` → `#0xff00` | file arm replaced by op-5 arm |
| M18 | `0x4000F3FC` | open flags `0` → `0x10` | open args change |
| M19 | `0x4000F400` | open path `r7` → `r8` | open fails |
| M17 | `0x4000F298` | first token compare reads `r8` instead of the path | **control, expected unchanged: unchanged** (PASS) |

Checksum-arm mutants (token `:DEF_FW2`, odd-length image with nonzero padding so length mutants are visible; record arm for sum32): `D2.1` control accepts; `D2.2` (`mov r1,r5` → `mov r1,sb`, length read), `D2.3` (`ldr r0,[r6,#0x10]` → `[r6,#4]`, buffer base), `D2.4` (`ldr r2,[sp,#0x10]` → `[sp,#0x14]`, expected value) each turn a matching image into a rejection; `D2.5` (`cmp r0,r2` → `cmp r0,r3`) turns a wrong sum into an acceptance. `D3.1` (`[r6,#0x9c]` → `[r6,#0x98]`) rejects a matching record; `D3.3` (`[r6,#0x38]` → `[r6,#0x3c]`) accepts a wrong-checksum record. **Negative controls that bite:** missing file, empty file, short read (`read_cap`), exhausted heap, too-large file (`N1..N5`); `:DEF_FW2` with the expected sum off by one (`C3`); record checksum off by one (`C4`).

**Why the invariance (`B9`) is not an artefact:** the same model *does* separate contents on the token/record arms (`C3`, `C4`), and it reads the file bytes only through `vfsRead`/`sum16`/`sum32` calls that this arm never makes (`B5`). **Blind spot of the mutants:** they perturb the real bytes, but the callee semantics are my models; a wrong model of, say, `vfsRead`'s multi-call chunking would not be caught.

## 2. Checklist: what a plain card file must satisfy (described, not constructed)

Reaching F270's file arm (the F107 chain): name not routed to the card ISP (blank strap name, `.brn` test reads `buf[3..6]`), file exists (`0x40041728`), the dispatch reached the card path. Then:

1. Name does not start with `:RAWCBOOTn`, `:DEF_FW1/2`, `:DEF_RAWC*`, `:MB_FW1/2`, `:MB_RAWC*` (a drive path never does). **[CONFIRMED]**
2. `vfsOpen(path, 0, 0)` returns a nonzero small handle (assumed < `0x01000000`, low byte nonzero). **[PROVISIONAL: handle range]**
3. `vfsFileSizeGet` returns nonzero. (The VFS size routine returns `1` if its own `malloc(0x438)` fails, which would be read as a 1-byte size: edge case, not decoded.) **[CONFIRMED arm; edge UNKNOWN]**
4. Heap: burn loop reaches `0x40000000 + size`, then the 0x10000-byte `imem` and `align512(size)` image buffers allocate. **[cap UNKNOWN]**
5. One `vfsRead` of the full size returns exactly `size`. **[PROVISIONAL: per-call limits of the FS driver]**
6. **Nothing else about the content is tested**: no magic, version, length, checksum, signature, entry field, or header. **[CONFIRMED, model B9 + code]**
7. Handoff preconditions: image buffer 64-byte aligned inside `0x40000000..0x7FFFFFFF` (cache wrappers assert-and-`bkpt` otherwise: `0x4007E85C/68`, `0x40083FA0`); `imem` aligned. **[PROVISIONAL: malloc alignment]**
8. File offset `0x200` is the entry (`0x40000200`) when `r1 == 0`; the code there runs with IRQs enabled and the first stage's MMU/cache setup. **[CONFIRMED]**
9. Before the entry the first stage executes `blx 0xB34` (r0 = base, r1 = size): its target is unresolved and independent of the file if VA 0 is not the image (T-161). **[UNKNOWN]**

## 3. UNKNOWNs and falsifiable alternatives

| Item | Status | Alternative / falsifier |
|---|---|---|
| `blx 0xB34` target | UNKNOWN | If VA 0 aliased the loaded image, file bytes at `0xB34` would execute (T-161 argues against: stock `0xB34` bytes are data/mid-function). Falsifier: any evidence VA `0x0` is DRAM at that time (the `0x400007C0` section descriptor maps PA 0 read-only; PA 0 content unknown). |
| Heap/DRAM size bound | UNKNOWN | the cap on file size |
| FS driver write-on-open/close (mode 3) | UNKNOWN | the only plausibly persistent effect left on the arm |
| `0x10004054` reset domain | UNKNOWN | if it survives a reset, bit 7 forces the card path on the next dispatch |
| What the unit does after the failed boot returns | UNKNOWN | monitor idles; a watchdog may reset |
| Whether the normal boot actually goes through F270 (`:DEF_FW2`) | UNKNOWN (T-297 §1.4) | the feasibility argument for APP-size files depends on it |
| SD/eMMC/SPI device-op `0xA`/5 tables | not decoded | only NAND checked |

## 4. Corrections to prior statements (new evidence)

1. **T-304 audit §2/§3 ("record checksum mismatch ... sets fp=1 and continues")**: the mismatch rejects (`fp=1` at `0x4000F9AC`, tested at `0x4000FA18/1C`, returns 1 via `"%s read error"`). Only "Header read error" is print-only. Model `C4`.
2. **T-297 §2.2/§T297-8 "reset-shaped" `0x400874E8` and the "reboot block"**: no reset on this path; `0x400874E8` is DRAM-monitor channel configuration (PROVISIONAL, strings and MMIO bank); the dispatch returns and the monitor is created.
3. **T-297 §1.4 record layout**: in F270's copy of the record the string is at `+0x00`, not `+0x40`.
4. **Standing `.brn` rule wording** ("volatile boot whose effects are UNKNOWN"): confirmed and sharpened. The effects are **entirely payload-defined**: F270 performs no validation on this arm, so any file that opens, is non-empty and reads fully is DMA'd to `0x40000000` and entered at `0x40000200`. That is a stronger statement than "unknown", and it is the reason the rule must stay absolute.

## 5. Single best next step (no `.brn` on a card, no main-firmware risk, no live round)

**Statically decode the FS driver's open/close path behind `posix_open` (`0x4004A9C0 → [r3+0x38]`) and `vfsClose` (`0x4004B0C0`) for mode 3 versus mode 1**, to determine whether a mode-3 open or close of a card file performs any FAT/directory-entry write. It is the only plausibly persistent effect not yet excluded on the plain-file arm and on its first rejection arm; it needs no card, no device and no new extraction. (Second: resolve `0xB34` by searching the held slices for a function with the `(start,len)` cache-maintenance shape at low addresses, which the held bytes may not contain.)

## 6. Self-check

1. Bytes/ranges: 100 pinned words (`P0`); the F270 body is `[0x4000F270,0x4000FBE8)` end-exclusive (the pool starts at `0x4000FBE8`); stub `[0x400123DC,0x400124C8)`.
2. Branch targets and CFG: all arms enumerated by instruction scan (`A4`: one return; the branch census lists every edge into the error/return blocks) and executed by the interpreter.
3. Source-to-destination flow: file → `[S+0x10]` (length = size) → DMA src phys `buf & ~0x40000000` → dst phys `0` (length = size, even) → entry `0x40000200`; runtime pointer gaps listed (heap, fd, `0xB34`).
4. Alternative interpretation: "reboot block reboots" (rejected by `F1/F2/F3`); "record mismatch continues" (rejected by `C4`); "`0xB34` runs file bytes" (UNKNOWN).
5. Labels: PROVISIONAL wherever a callee is modelled but not decoded; no PASS/FAIL outcome is claimed for the task beyond the graded rows.
