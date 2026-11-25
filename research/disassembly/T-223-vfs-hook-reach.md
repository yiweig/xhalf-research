# T-223 — Is the VFS hook slot 0x40E4F12C reachable from a USB-PTP trigger? (vulnerability triage)

**Task:** T-223 (provisional ID; follow-up to T-222 V4). Static, read-only, offline, under the owner's offline-analysis permission. No device, no firmware writes, no network. **This is a triage finding. It constructs and emits no payload and gives no attack procedure.**
**Script:** `python3 -I scripts/disassembly/t223_vfs_reach.py` gives **150 PASS, 0 FAIL**, exit 0. Exit 1 = a self-check failed. Exit 2 = slice hash/size mismatch or missing dependency. Two runs are byte-identical. `--check` prints only the checks. Script SHA-256 `f886cea3daa380f267da32574d34b557c2fbb216df891fc057fb850060d20317`.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (verified by `xhalf.load_slice("app")` and re-pinned). `VA = 0x40000000 + file offset` (**PROVISIONAL**). The slice ends at 0x40E38400; BSS (including the slot itself) is runtime state and is never read.
**Inputs:** T-222 (esp. §6, V1-V4, §9), T-221, T-216, T-214.

**Grades:** DIRECT = raw words or a whole-slice B/BL census. DATA FLOW = a value traced through registers/memory/tables. INDIRECT TARGET RESOLVED = a `blx`/`ldr pc` whose target set is pinned through a table or registered struct. UNKNOWN = not decidable from the held bytes. RUNTIME = depends on device state, not graded PASS.

## 1. Result

**PASS (static, scoped).** A concrete chain exists from a USB-PTP command to the consumer `blx` at `0x4005C6EC` (C4) for the k=0 slot `0x40E4F12C`. The slot is armed once per boot and is never re-installed in between. The missing T-222 V4 edge is closed, but not through the file-I/O path T-222 looked at. The chain goes through the mount path:

`op 0x1025 (P1=1)` → `MountMedia(2)` → `0x400C671C` → SD driver `+0x3C = 0x4004B9DC` → `vfsUnmount(2)`, `vfsMount(2,0)` → `posix_umount`/`posix_mount` → FAT or exFAT `+0x68`/`+0x5C` → `FreeResource` / `FsMountFileSystem_S` or `ExFAT_MountFileSystem_S` → `AllocResource` → `AllocNode(rec, 0)` → **C4**.

Two further points:
* The 0x1027 write and the 0x1025 trigger are **sequential PTP commands**. Nothing re-installs the slot between them. `MountMedia` re-arms the *SD* slot `0x40E4E3F4` (T-222), but nothing in this chain touches the VFS slot.
* The PASS describes the code path. Several device-state gates sit on it. They are listed in §5 and none is graded PASS.

## 2. Link table

Words are `addr word`. All are pinned in the script, together with branch-target recomputation, whole-slice caller censuses and Capstone class checks.

| # | Link | Key raw words | Grade |
|---|---|---|---|
| T1 | `Ptp_Init` registers op 0x1025 with handler `0x405CA67C` (`REG(0x100,0x1025,1,h)`). One shared pool word `0x405CA5C4` is loaded by 7 `ldr` sites. | `405CA4A8 E3011025`, `405CA4B0 E59F310C`, `405CA4B8 EB0070EA`, `405CA5C4=405CA67C` | DIRECT |
| T2 | Handler dispatches `op-0x1021` through the table at `0x405CA7FC`. Entry 4 is `0x405CAB14`. | `405CA7E8 E2433A01`, `405CA7EC E2433021`, `405CA7F0 E3530006`, `405CA7F4 979FF103`, `405CA80C=405CAB14` | INDIRECT TARGET RESOLVED |
| T3 | USB-SIDC command → pima dispatcher `0x402E778C` → table → handler. The ops are live only when a non-empty `D:\EnablePTPAP.txt` existed at attach. | T-214 | DATA FLOW (T-214; **not re-derived here**), runtime gate |
| T4 | Case body: `ldr r4,[r4,#4]; cmp r4,#1; bne` (P1==1). No branch other than BL runs to the card test. The save is `bl 0x40125E4C` (COLDDATA.BIN side effect, recorded only). Then the card test `ldrb [0x10009000+0x4C] & 0x20`, DisMount(1), MountMedia(1) and, after a second card test, MountMedia(2). | `405CAB20 E5944004`, `405CAB24 E3540001`, `405CAB48 EBED6CBF`, `405CABAC 1A000003`, `405CABB4 EBFDAC8A`, `405CABBC EBFDACFE`, `405CABE0 E3A00002`, `405CABE4 EBFDACF4` | DIRECT |
| M1 | `MountMedia 0x40535FBC` ends in `mov r0,r4; bl 0x400BD1F8` (`b 0x400C671C`). It also zeroes `[0x40F129A2]` and re-arms the SD callback. | `40536054 E1A00004`, `40536058 EBEE1C66`, `400BD1F8 EA002547` | DIRECT |
| M2 | `0x400C671C(drive)`: `dev = map(drive)`; `r5 = driverStruct(dev)`; drive 0 and 7 are special. Otherwise, if the device is not active, activate it (`0x40021CA4` → `pdiskIns`). Then `ldr r3,[r5,#0x3C]; blx r3`. | `400C6728 EBFD6D47`, `400C6748 EBFE1278`, `400C67A0 EBFD6D85`, `400C67B0 EBFD6D3B`, `400C67CC E595303C`, `400C67F4 E12FFF33` | DIRECT (the `blx` target is M3) |
| M3 | Drive 2 → SD driver, whose `+0x3C = 0x4004B9DC`. The registrar copies the struct to the device table and calls `0x40021BD0(dev, [struct+0]=diskDrvId)`, which sets `map[2·drive+1] = dev`. SD struct: `diskDrvId = 2`, pool `0x400BC684 = 0x4004B9DC`, and that pool word is the only data copy. The drive-1 driver (`diskDrvId = 1`, `+0x3C = 0x400C8918`) also ends in `vfsUnmount(1)` + `b vfsMount`. | `4004AFA0 E5951000`, `4004AFA4 EBFF5B09`, `400BC5EC E3A03002`, `400BC684=4004B9DC`, `400BD614 E3A03001`, `400C89E0 EBFD1D6F`, `400C89F0 EAFD1D0B` | INDIRECT TARGET RESOLVED + DATA FLOW (map and device table are BSS) |
| S1 | `0x4004B9DC`: `r4 = [0x40E4E3E0+0x58]` (0 → error); `0x4002DE04(r4)` must be non-zero; then `vfsUnmount(r4)` and `vfsMount(r4,0)`. | `4004B9E4 E5934058`, `4004B9F4 EBFF8902`, `4004BA18 EBFF1161`, `4004BA20 E3A01000`, `4004BA24 EBFF10FE` | DIRECT |
| S2 | Gates hold after card init. `[0x40E4E3E0+0x58] = r5 (=2)` is set at `0x4004EA50` (`r4 = base+0x28`, `str r5,[r4,#0x30]`). The vfs device record `[0x40E4C864+0x28·dev+8]` is set by `0x4002DDEC(dev, 0x4004E8F0)` at `0x400501D0`. None of the 7 setter calls loads a constant 0. The SD remove routine `0x4004BA5C` clears `+0x58` (memset `0x40E4E408` len 0x98 spans `0x40E4E438`) but not `+8`. Card init re-runs inside `0x40021CA4` before the `+0x3C` call. | `4004EA50 E5845030`, `400501D0 EBFF7705`, `4002DE10 E5900008`, `4004BADC E3A02098` | DATA FLOW (other writers of `+0x58` not enumerated) |
| S3 | `DisMount(1)` → `0x400BD1FC(2 \| 0x10002)` → `vfsUnmount(uxth)`; the remove step runs only with bit 0x10000. Both flag values reach S1 (flagless: disk still active, M2 skips card init; flagged: card init re-runs). | `400BD20C EBFD4B64`, `400BD210 E3150801`, `40535E80 1A000006`, `40535EA0` lit `0x10002`, `40535E98 E3A00002` | DIRECT |
| V1 | vfs mount table `0x40D6418C` (13×8): the entry with id 2 is `D:` (entry 3). | `40D641A4=40D6421D` (`"D:"`), `40D641A8=2` | DIRECT (table in the slice) |
| V2 | `vfsUnmount 0x4000FFA4` scans the table, then `bl 0x400304E8` posix_umount. | `40010058 EB008122` | DIRECT |
| V3 | `vfsMount 0x4000FE24` scans the table, then `bl 0x4002FC68` posix_mount with `r2 = 0` (`mov r2,#0` at `0x4000FF18`). | `4000FF18 E3A02000`, `4000FF24 EB007F4F` | DIRECT |
| U1 | `posix_umount`: mount record `r4`; `ldr r3,[r4,#0x264]` (FS descriptor); `ldr r3,[r3,#0x68]`; `ldr r0,[r4,#0x260]`; `blx r3`. | `4003059C E5943264`, `400305A8 E5933068`, `400305C8 E5940260`, `400305CC E12FFF33` | DIRECT (target set U2) |
| U2 | FS descriptors: FAT `0x40D64F9C` (+0x5C `0x4005A6BC`, +0x68 `0x4005AEDC`), exFAT `0x40D65040` (+0x5C `0x4005EF64`, **+0x68 `0x4005F740`**). Both have prio `0x600000` and mask `0x3FFFFFF` (letter D is set). Registered by `0x4002CF74`. | `4005B60C` lit `40D64F9C`, `4005FD1C` lit `40D65040` | INDIRECT TARGET RESOLVED |
| U3 | FAT `+0x68` → `FsUnMountFileSystem_S 0x40032E68` → `FreeResource 0x4005D1C0`. exFAT `+0x68` → `0x4007CBDC` → `FreeResource`. | `4005AEE0 EBFF5FE0`, `40032ED8 EB00A8B8`, `4005F744 EB007524`, `4007CC5C EBFF8157` | DIRECT |
| U4 | **FreeResource clears the table slot.** It frees the record (`ldr r0,[(i+0x2900)·8+base+0x15C]`; `blx [base+0x1498C]`), then `str 0,[(i+0x292B)·8+base+4]`. Both offsets are 0x1495C, the same slot AllocResource scans. | `4005D34C E592015C`, `4005D378 E12FFF33`, `4005D38C E5853004` | DIRECT |
| U5 | AllocResource: a hit returns the existing record. A miss takes the first empty slot, calls `malloc(0x14C8)` and `memset(rec, 0, 0x14C8)`, so `+0x2A0 = 0`. After a completed unmount, the remount therefore gets a fresh zeroed record. | `4005D57C E12FFF34`, `4005D5B4 E30124C8`, `4005D5B8 EBFEBE0C` | DATA FLOW |
| P1 | `posix_mount` calls `posix_initialization` first (once-guarded; A2), then `0x4002D7A0` for the mount record, then `FindFsByName(0)` = list head `[0x40E4B3C4+0x5C8]`, stored at `[rec+0x264]`. | `4002FC78 EB000082`, `4002FD1C EBFFF69F`, `4002FD40 EBFFF4AB`, `4002FD48 E5840264` | DIRECT |
| P2 | Probe loop: skip a descriptor with `+0x5C == 0` or whose letter mask lacks the drive letter. Otherwise `blx [desc+0x5C]`. With `fsname == 0`, a negative or zero result advances via `+0xA0`; a positive result is success. Registration order is FAT, exFAT, RAM (`posix_initialization` `0x4002FECC`, `0x4002FEE8`, `0x4002FF00`). The RAM `+0x5C` is `0x40059634 = mov r0,#0; bx lr`. | `4002FD6C E593205C`, `4002FD98 EBFFF3E0`, `4002FDB8 E12FFF33`, `4002FDC0 BA000007`, `4002FDEC E5943264` | INDIRECT TARGET RESOLVED |
| P3 | FAT mount `0x4005A6BC` → partition checks → `bl 0x40032B30` at `0x4005A87C` (sole caller). exFAT mount `0x4005EF64` → `bl 0x4007C904` at `0x4005F0F8` (sole caller). | `4005A87C EBFF60AB`, `4005F0F8 EB007601` | DIRECT |
| P4 | Both do AllocResource, then if `[rec+0x2A0] == 0` do `mov r1,#0; bl AllocNode(rec,0)` and `str r0,[r4,#0x2A0]`. FAT: `0x40032BC8/BE0/BE8/C04/C10/C1C`. exFAT: `0x4007C99C/9B4/9BC/9D8/9E4/9F0`. | `40032C04 E3A01000`, `40032C10 EB00A677`, `4007C9D8 E3A01000`, `4007C9E4 EBFF7F02` | DIRECT |
| C4 | AllocNode `0x4005C5F4(rec,k)`: base `0x40E4E8A0+32k`. If `[base+0x87C]` is 0, call the grow fn `[base+0x894]` and `0x4005C490`. Pop the head. If `[base+0x88C] != 0`, then `blx [base+0x88C](rec,node)` (**C4**). A zero return is an error. | `4005C638 E594387C`, `4005C6B8 E5934004`, `4005C6D8 E592388C`, `4005C6EC E12FFF33` | DIRECT |
| A1 | Armed: `FUN_4005BC7C` stores `0x4005B8E4` at `[0x40E4E8A0+0x88C]` (`0x4005BE3C`). Sole caller is `0x4002FEE4` in `posix_initialization`; 0 data refs. Init sets `+0x87C = 0`, so the free list starts empty and the first allocation takes the grow path. Either way C4 follows the pop. | `4005BE34 E59F3080`, `4005BE38 E584587C`, `4005BE3C E584388C`, `4005BE54 E5843894` | DIRECT |
| A2 | Once-guard: `ldr [0x40E4CB38+0xA4]; cmp #1; beq`; `str 1` at `0x4002FEA8` is the only store (literal-load scan, 32 words). `posix_mount` calls it first and takes the `beq` after boot. | `4002FE90 E59530A4`, `4002FE98 0A000034`, `4002FEA8 E58530A4` | DIRECT (scoped) |
| A3 | Not re-installed. All 17 `str/strb [rY,#0x88C]` sites in the slice are listed; only `0x4005BE3C` has the VFS object `0x40E4E8A0` among its 40 preceding pool loads. | census | DIRECT (scoped, §4) |
| K1 | **Second trigger.** Card-IN arm: switch on `gsUI.uwMode` (`movw r4,#0x1008`; `sub #0x8000`; `cmp #8`; `ldrls pc`). Arms `0x404D6A58`/`0x404D6AB0` call `MountStoreMemory(1)` at `0x404D6A68` and `0x404D6ACC`. | `404D6A24 979FF103`, `404D6A68 EB017EE3`, `404D6ACC EB017ECA` | DIRECT (physical card-insert event) |
| K2 | `MountStoreMemory 0x405365FC(1)`, card present: `mov r0,#2; bl MountMedia` at `0x40536684`. Same M1→C4 chain. Its 26 direct callers include `0x404E8AA4`, the USB-attach path (T-222 §2). | `40536674 1A000003`, `40536680 E3A00002`, `40536684 EBFFFE4C` | DIRECT |

## 3. Answers to the open sub-questions

1. **Does FreeResource clear the slot so the remount gets a fresh entry?** Yes (U4/U5). `str 0` at `0x4005D38C` clears the table pointer after the record is freed, and AllocResource then mallocs and zero-fills. This holds only if the unmount reaches FreeResource. If posix_umount finds no mount record (it returns -2) or fails earlier, the old record keeps `+0x2A0 != 0` and AllocNode is skipped. That is runtime state (G5).
2. **Does the probe select FAT or exFAT for an SD card?** Both lead to AllocNode(k=0) (P3, P4), so the question does not matter for reachability. FAT is probed first (list order FAT, exFAT, RAM). A failing mount op falls through to the next descriptor. Which FS claims the card depends on its content (runtime).
3. **Does the `0x4002DE04` gate hold in the mounted state?** Yes (S2). The record is set during card init and no setter call clears it. The `+0x58` field is cleared only by the SD remove path, and card init sets it again. The writers of `+0x58` were not enumerated beyond card init (blind spot); the claim is DATA FLOW.
4. **Is AllocNode's free list non-empty at that point?** It does not need to be. An empty list takes the grow path, and C4 follows the pop in both cases. Only a failed grow (allocation failure) skips C4. That is runtime (G7).
5. **Does anything between the host write and C4 rewrite `0x40E4F12C`?** Within the stated scope, no (A1-A3). The mount path calls `posix_initialization`, but its guard returns early.

## 4. Negatives and blind spots (scoped)

* **N1 (A3).** Pattern: every aligned word `str/strb` with immediate offset 0x88C in the slice (17 sites). It would miss: `memset`/`memcpy`/`stm` over the VFS object; stores through a computed address or an offset built with `add`; Thumb; a different base register that aliases the object. Of the other 16 sites, 3 are `strb` to `0x1000xxxx` registers; `0x400D41E8` has base `0x40E6A254`; `0x407AA45C` is in `0x407AA3B4`, which memsets its own 0x88C-byte object; the rest load unrelated bases. A pool-load heuristic (40 words back) confirms only `0x4005BE3C` references `0x40E4E8A0..0x40E4F300`. The `0x400D41E8` base was not pinned beyond the function-start dump.
* **N2 (A2).** The once-guard store census is a literal-load scan over 32 words. It would miss a store through another base register or a memset of `0x40E4CB38`.
* **N3 (S2).** "No setter call loads a constant 0" checks the instruction before each of 7 BL sites for `mov r1,#0`, plus the unresolved `[r4+0x48]` loads at `0x400C85F4` and `0x400C8EDC` (driver-supplied pointers, nonzero by construction but not pinned).
* **N4.** T-214's activation gate and the pima dispatcher-to-handler lookup were not re-derived (T3).
* **N5.** Drive map, device table, FS list head and the mount records are BSS. "Drive 2 is the SD driver" and "device id 2 is the card that holds `EnablePTPAP.txt`" are DATA FLOW.
* **N6.** The ordinary file-I/O path (the COLDDATA save's own file create/open via `0x40125E4C`, GetObject) may reach AllocNode too (T-222 V4). It was **not** traced here and is not needed for the PASS.
* **N7.** The 16-byte write granularity of 0x1027 co-writes the adjacent record fields (`+0x890`, `+0x894` etc.). T-221 covers acceptance. This report does not analyse it.

## 5. Runtime-only gates (listed, not graded PASS)

| Gate | Where | What decides it |
|---|---|---|
| G1 | F79 activation | non-empty `D:\EnablePTPAP.txt` at USB attach (T-214) |
| G2 | card present | `[0x10009000+0x4C]` bit 5 == 0, tested twice in the handler (`0x405CABAC`, `0x405CABDC`) |
| G3 | card FS parses | Fat_mount partition/boot-sector checks (`0x4005A6BC..0x4005A87C`), exFAT equivalent, or one of them succeeds |
| G4 | MSDC lun flag | `[0x40E491B8+0x450] == 0` (or device 2 absent from the list at `0x40E49609`); only the MSDC code `0x4038EC78/0x4038ECDC` writes it, via `0x40011FC4` |
| G5 | unmount reached FreeResource | mount record exists, the FS `+0x68` ran, and the slot was freed |
| G6 | card init (flagged DisMount branch) | `0x4004E9DC(2)` succeeds; the branch depends on `0x405E915C(2,0xA,..)` and `[0x40F129A2]` |
| G7 | allocation | grow fn `0x4005B72C` / `0x4005C490` / `malloc` succeed when the free list is empty |

## 6. Corrections to T-222 (T-222's files are unchanged)

| # | T-222 statement | Finding |
|---|---|---|
| C1 | B8: "DisMount calls `0x400BD1FC(2)` **without** flag 0x10000 (`0x40535E80 bne → 0x40535E98 mov r0,#2`) … the disk stays active; `0x40021CA4` returns at its state test." | Wrong target. `40535E80 1A000006` is `bne 0x40535EA0`, the 0x10002 (remove) literal, taken when bit5 != 0 (no card). With the card present it falls through to `0x40535E84`: `r5 = 0x405E915C(2,0xA,..)` non-zero → flagless; `r5 == 0` and `[0x40F129A2] == 0` → 0x10002. The "card not re-initialised" claim is **conditional/UNKNOWN**, not DIRECT. The SD-slot conclusion (c = re-installed) stands, since the re-arm precedes any init. The VFS chain here reaches S1 on both branches. |
| C2 | L5/N6: "drive 2 = SD" is DATA FLOW from `MountMedia` special-casing. | Stronger evidence: the registrar `0x4004AF08` passes `[struct+0] = diskDrvId` to `0x40021BD0` (`4004AFA0/AFA4`), and the SD struct has `diskDrvId = 2`. Still DATA FLOW (BSS). |
| C3 | §6 V4 "edge into the FS op vector UNKNOWN". | Resolved by U1-P4: it is the `[mtab+0x264]` descriptor loaded by posix_umount/posix_mount, reached from `0x4004B9DC`. The remaining V4 item (ordinary file I/O) is N6. |
| C4 | §9 / lead brief: "exFAT descriptor `0x40D65040` +0x68 = `0x4005EA58`" (brief, unchecked). | `W(0x40D65040+0x68) = 0x4005F740` (→ `0x4007CBDC` → FreeResource). `0x4005EA58` is a different function. |
| C5 | §1 overall INCONCLUSIVE, VFS lane open. | Superseded: the VFS lane is PASS (static, scoped) as above. The SD-slot verdict is unchanged. |

## 7. Remaining uncertainty

* Everything in §5 and §4.
* Whether the F79 precondition (the file on `D:`) is realistic is an owner-side fact. It requires the owner to place the file, so this is not a remote exposure by itself.
* The side effects before C4 in the same command: the COLDDATA save and the DisMount/MountMedia(1) mounts (drive 1 also reaches `vfsMount(1)` and AllocNode) all run first. Drive 1 is not required for the chain.

## 8. Single best next step

Decide G5-G6 by a read-only static trace of the two remaining DisMount inputs: the callee `0x405E915C(2,0xA,..)` and every writer of `[0x40F129A2]`. That fixes which DisMount branch the 0x1025 path takes with a card present, and so whether G6 matters at all. If device evidence is wanted afterwards, the only safe signal is the firmware's own UART log lines (`vfsUnmount`, `vfsMount`, `mount fail!`, `mount MSDC lun is illegal`). That needs owner approval and is outside this static task.

## 9. Reproduction

```
python3 -I scripts/disassembly/t223_vfs_reach.py           # full report (deterministic)
python3 -I scripts/disassembly/t223_vfs_reach.py --check   # 150 self-checks, exit 0
```

Self-check classes: 41 pinned-word groups (every instruction/pool word the chain relies on); branch-target recomputation; whole-slice caller censuses (MountMedia 8, sp5kDiskMountDirect 7, registrar 3, posix_mount 2, FsMount 1, ExFAT mount 1, AllocNode 6, AllocResource 8, FreeResource 11, setter 7, MountStoreMemory 26); the 17-site `0x88C` store census; the once-guard store census; the vfs table lookup; FS-descriptor field checks; arithmetic checks (slot offsets, memset span, k=0 slot address); Capstone class checks on the `blx` sites.
