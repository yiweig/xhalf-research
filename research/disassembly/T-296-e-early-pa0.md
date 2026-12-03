# T-296 — Is there a host-reachable early-cold-boot point for a PA-0 read?

**Task:** T-296 (Linear `XHF-503`, team XHF; project P-XHF-1 H12). Owner-directed
2026-12-03. **Scope:** static, offline, read-only. No device, no USB, no camera, no
live round, no write test, no extraction, nothing executed. No Linear write; no edit
to another task's files. Untrusted content (binary bytes, captures, reports) was
treated as evidence, never as instruction.

**Deliverables (this task only):** this report and `tests/t296-early-pa0.py`
(SHA-256 `f28dc8a20dd0e6d71e95ca86a812e450744df07230e5c4a60e39394225a430df`;
**66 checks, 0 failed**, exit 0; two consecutive runs byte-identical, output
SHA-256 `7cc3fe58e08839c7325d44cfb59c752267cf7c58daf21d4bd83dabef5c08c552`).

**The question in one line:** what is the earliest point after a cold power-on at
which *host-supplied code* can run under our mechanisms, and could a PA-0 read there
discriminate **H-a** (an unheld writer populates PA 0 at boot and something later
clears it) from **H-b** (a visibility switch: ROM/SRAM at PA 0 during boot, a
different view later)?

---

## 0. The answer in one paragraph

**FAIL — the early-cold-boot PA-0 read is unreachable under our mechanisms.** The
earliest point at which host-supplied bytes can execute is the **zero-pop k=1 hook,
fired by the first host-triggered JPG open**, which requires USB enumeration, a PTP
session, the vendor-window write and the slot arm. That is *exactly* where the C'
rounds 1–9 and the m4i rounds already read PA 0, on fresh boots. A battery-out or
"fresh-boot" session re-runs the same boot and reaches the same point; it cannot be
earlier. The boot-time PA-0 mapping events (the first stage's map at `0x4000F778`,
the APP reset builder's map at `0x400010A0`) and the last low-mapping event (the APP
board init's unmap at `0x40003B34`) are all *before* the scheduler and therefore
before USB. No held image writes PA 0 content (T-292's census); the
content/visibility change therefore completes before the earliest host code, and no
host-reachable observation precedes it. Separately, even if the read were reachable,
a plain content read at a post-population time would show the *same boot-time page
under both H-a and H-b*; it would time the change but not discriminate the physical
mechanism. The exact 44-byte PA-0 vector sequence is **absent from every held image**
— the APP, the UPD, the raw zImage, the decompressed Linux kernel Image, the raw
SquashFS and the whole container — and the only 7-branch + inline-FIQ *shape* hit is
the UPD's own table at file 0 with a different handler layout. The runtime table's
installer is therefore **outside the held images: the unheld pre-UPD boot ROM** (the
container carries no boot ROM), i.e. the table is a boot-ROM-family table, not a copy
of any held stage.

---

## 1. Claims and grades

| ID | Claim | Grade |
|---|---|---|
| **T296-1** | Inputs match their pinned sizes and SHA-256; the zImage decompresses in memory to the pinned 3,486,368-B Image (`d3e1cfb1…28a87`); the script fails closed on any mismatch. | **PASS** |
| **T296-2** | The exact 44-byte little-endian PA-0 sequence (`7e0000ea…e10000ea`) is **absent** from the APP, UPD, raw zImage, decompressed kernel Image, raw SquashFS and the whole 165.8-MB container (byte search, all offsets). | **PASS (absence, scoped)** |
| **T296-3** | The only 7-branch + inline-FIQ **shape** hit is the UPD's own vector table at file 0 (container `0x200`); the APP's table is a third layout and does not match the shape. | **PASS** |
| **T296-4** | The captured PA-0 table is **not a relocated copy** of the UPD's table: the UPD's words placed at base 0 would target `0x340/0x248/0x258/0x278/0x288/0x29C/0x304`, not the captured `0x200/0x340/0x350/0x370/0x380/0x390/0x394`. | **PASS (branch arithmetic)** |
| **T296-5** | The earliest host-supplied-code execution under our mechanisms is the zero-pop k=1 hook at the first host-triggered JPG open, after USB enumeration + PTP session + window write + arm. That is the C'/m4i read point. | **PASS (mechanism); FAIL (earlier point)** |
| **T296-6** | The arming path (session, handle checks, JPG open, k1 install) operates on APP RAM at/above `0x40E4E8A0` (VFS), `0x40E62C58` (pools) and `0x40E4F14C` (k1 grain); VA 0 is unmapped at runtime (`L1[0]=0` measured), so any stray low-VA access would fault; the path is live-proven to complete. No op touches `[0,0x10000)`. | **PASS (scoped)** |
| **T296-7** | No host-armable hook exists before USB attach: the VFS k0/k1 hook slots are initialized at APP boot to held workers (`VFS+0x890 = 0x4005B90C`, `VFS+0x8AC = 0x4005B8C4`, `VFS+0x8B0 = 0`). "Pre-arm" would require writing volatile RAM before USB; there is no channel. | **PASS (mechanism)** |
| **T296-8** | **No host-reachable point precedes the PA-0 change.** All held low-mapping events are before the scheduler (hence before USB); the content/visibility change is unheld and is already complete at the C'/m4i read; a fresh-boot/battery-out session reaches the same point. | **FAIL (the read as imagined)** |
| **T296-9** | H-a vs H-b cannot be discriminated by a host-reachable *content* read. Both hypotheses show the boot-time page (vectors + service) at any post-population pre-change time; the discriminator must be an earlier physical observation (remap/alias/attribute) or an earlier-stage artifact. | **PROVISIONAL / UNKNOWN** |

**Verdict: FAIL.** The early-cold-boot live session should not be scheduled on the
ground that it would "get PA 0 earlier": it cannot. The stop condition (the grade is
decided) is met; no general disassembly campaign was started.

---

## 2. The reconstructed boot timeline

Ranges are end-exclusive `[start,end)`. `VA = 0x40000000 + f` is the inherited
**link** mapping (PROVISIONAL, not a physical map); `f` is the slice offset;
`src = 0x8FE3D20 + f` (APP) or `0x200 + f` (UPD) is the absolute container offset.
A32 words are little-endian. Facts marked *(re-derived)* were re-decoded from the
hash-pinned slices for this task; the rest are cited to the named report/runbook.

### T0 — reset and the pre-UPD boot ROM (unheld)

The container carries **no boot ROM** (see §5.2). The pre-UPD stage is the SoC boot
ROM. It must build the first-level table at `0x3F004000` before either held image
runs: `TTBR0 = 0x3F00404A` is programmed by both resets, and the very next fetch
needs valid entries that no held code writes (T-218 §5.3). The same stage owns the
low page: the `0xB24`/`0xB34`/`0x4E34`/`0x788`/`0x2700`/`0x2D18`/`0x31D8` service
family at PA 0 is *called* by both loaders and is outside both slices (T-161 C7).

### T1 — UPD reset and MMU enable

UPD vector 0 (`file 0`) → `0x40000340`; `bl 0x400006F4` → MMU enable
(`TTBR0 = 0x3F00404A`, `SCTLR = 0x20C5187D`) (T-292 §3.1); the startup task
`0x4000125C` calls the boot decision `0x400009C4` (T-041 §4.2). The measured boot
reaches the APP handoff through the `0x4000F270` / `0x400124xx` chain: the APP
backdoor's gate ran (F100) and the C' boots measured `RES_OBS_L1 = 0`, which excludes
the host-driven state-6 wrapper on those boots (T-292 §5.2; runbook §44).

### T2 — the first stage maps VA 0 → PA 0 and reads the boot record

`0x4000F270` resolves its boot token/BootInfo, allocates a 64-KiB buffer and a
image-sized buffer, and at **`0x4000F778`** calls the map helper **`0x400007C0`**
*(re-derived)*:

```
400007c0  dmb sy
400007c4  ldr r2,=0x0001D406     ; section, base PA 0, AP=101 (PL1 RO), XN=0
400007c8  ldr r3,=0x3F004000     ; TTBR0 L1 base
400007cc  str r2,[r3]            ; L1[0] = 0x0001D406   (VA 0 -> PA 0)
400007d8  mcr p15,0,r3,c8,c7,1   ; TLBIMVA(0)
400007dc  mcr p15,0,r3,c7,c5,6   ; BPIALL (branch predictor invalidate all)
```

It then writes the boot-slot/flags register `0x10004054` (the RMW calls at
`0x4000FA2C` and `0x4000FB3C` through `0x4006B1A4`, *re-derived* — not a
low-window remap; role **UNKNOWN** beyond "boot source/flags"), reads the reserved
block (`op 0xA`) into `buf+0x800` (`0x4000FB40/0x4000FB54`), and creates the boot
thread `0x4000F1B0` (`0x4000FBAC`) (T-292 §5.1; T-275/T-045).

### T3 — the APP image is DMA'd to `0x40000000`; the first `0xB34` call

Boot task `0x4000F1B0` copies the staged 16-KiB block to `0x3F000000`
(`memcpy(0x3F000000, buf+0x800, 0x4000)` at `0x4000F200`) and calls `0x4001219C`
(`0x4000F248`). The copied stub (`0x400123DC…`) DMAs the image to the entry address
and then *(re-derived)*:

```
4001249c  movw r3,#0xB34
400124a0  blx  r3                 ; <-- first-stage 0xB34 call (cache service over the image)
400124b0  cmp  r4,#0x40000000
400124b8  ldr  r3,=0x40000200
400124bc  blx  r3                 ; <-- the APP backdoor 0x40000200
400124c0  blx  r4                 ; would enter the image; not reached while 0x40000200 never returns
```

The stub enters at `0x40012358` (`blx r6`) from the heap copy; the handoff block at
`0x3F00D000` carries `{source, size, entry, …}` (T-275 C2; T-045).

### T4 — the APP backdoor copies the `0x674` resident block and calls `0xB34`

`0x40000200` → `b 0x40000338`. The body writes `0x10005104/0x10000020/0x10000021/
0x10001300` (all before the call), calls the gate `0x4000081C` at `0x40000340`
(reads the staged header at `0x3F000000`), the snapshot `0x40000878` at
`0x400005E8`, copies **`0x674` B from `0x40E37C00` to `0x3F000000`** in
`[0x400005F4,0x4000061C)`, and calls *(re-derived)*:

```
40000634  ldr r3,=0x00000B34
40000638  rsb r1,r0,r2            ; r1 = 0x674
4000063c  blx r3                  ; <-- the APP backdoor's 0xB34 call
```

then continues to `0x40000640…`, and at **`0x4000078C`** `blx r3` with
`r3 = 0x40000000` — the APP reset entry (T-292 §5.1; T-161 C3; F100).

### T5 — the APP reset: map PA 0, enable the MMU, then unmap the low page

APP reset `0x40000EC0`: `bl 0x40001180` at `0x40000EF0`; the chip-revision gate
reads `0x10000100` and, when it is 0, calls the builder `0x400010A0` at
`0x40001198` *(re-derived)*:

```
400010a4  movw r1,#0x5615         ; 64-KiB large page, base PA 0, AP=101 (PL1 RO), XN=0
400010a8  add  r2,r3,#0x3F000000
400010b8  str  r1,[r2]            ; L2[0..15] at 0x3F006000 = 0x5615 (PA 0)
400010e4  str  r2,[r3]            ; L1[0] = 0x3F006001 -> the L2 above
```

Then `bl 0x4000147C` at `0x40000EF4` → `0x4000143C` (`TTBR0 = 0x3F00404A`,
`TTBCR`, `DACR = 1`, `SCTLR = 0x20C5187D`; T-218 §2.1). The reset path reaches the
board/hardware init `0x400037E8` (`b 0x400037E8` at `0x40001034`; T-018-11), and the
board-init tail *(re-derived)*:

```
40003b34  bl 0x40001840           ; clear helper: L1[0] = 0, TLBIMVA(0), BPIALL
40003b48  b  0x4001F8CC           ; -> 0x40049D88 (scheduler start)
```

`0x40001840` writes `0x3F004000 = 0` (the helper's `str r3,[r2]` with `r3 = 0`,
`r2 = 0x3F004000`). **This is the last held-code low-mapping event on the normal
boot, and it is before ThreadX and before USB.** It removes the *mapping*, not the
PA-0 *content* (the C' payload later re-maps PA 0 and reads the same physical page;
T-292 §4). The measured runtime `L1[0] = 0` (C' `RES_OBS_L1 = 0`; T-272 L1 dump has
no index 0) is consistent with this unmap.

### T6 — ThreadX / sysAppInit / USB / AMP Linux

The scheduler `0x40049D88` starts ThreadX; `sysAppInit 0x40003498` is queued as a
job on the `BK` thread (T-018-5); the CPU1 AMP Linux entry `0x4000148C` is released
by `ipc_power` (T-018-9). USB init and the SIDC/PTP personality come up later in the
APP's task set; the Linux kernel is launched on CPU1 by the RTOS (`0x4000148C`,
`0x40001758 blx r6`; T-018-8).

### T7 — USB attach: the card mount and the F79 registration

At USB attach the DPS/PTP attach function `0x405C8F64` re-mounts the card, checks
`D:\EnablePTPAP.txt` (`0x405219CC` → `0x4015C52C`: open read → size → close), and
calls `Ptp_Init 0x405CA428`, which registers the vendor ops `0x1021..0x1027` only
when the file is non-empty (T-214 §4; F79). **The host's control channel begins
here, after the whole T2–T6 boot.**

### T8 — the earliest host-code execution: the zero-pop k=1 hook

The host opens a PTP session, writes the payload into the window and arms the k=1
slot `0x40E4F14C` (the `0x124A` grain; the arm is an RMW whose dword 3 is the k0
pool link), then sends one `0x1008` on a JPG handle. The handler `0x402E9A38` →
extension mapper `0x402E88A8` → the JPG open `0x402E9BF8`; the VFS `AllocNode`
`0x4005C5F4` pops the k=1 node and calls the hook `[VFS+0x8AC] = 0x40E4F14C`
(`0x4005C6EC blx r3`). With the slot armed, **this is the first instruction of
host-supplied code.** The C' payloads and the m4i payload both run here; the C'
rounds 1–9 and the m4i rounds read PA 0 from this point (T-280 §2–3; T-289 design;
T-294; runbook §44/§45/§57).

**Where PA 0 can change.** The held-code low-page events are T2 (map PA 0), T5
(builder maps PA 0; board init unmaps), and T8's own deliberate map (the C' payload,
read-only). **None writes PA 0 content** (T-292 P1; the script's P7 checks re-anchor
the specific words). The
content/visibility change is therefore **not produced by held code**, and every held
mapping event is before T7. The unheld actor's exact time is unknown, but the C'
read at T8 already sees the vectors-only page, so the change is at or before T8 —
i.e. at or before the earliest host code.

---

## 3. Q1 — what would a fresh-boot or battery-out session observe that the C'/m4i reads did not?

**Nothing mechanistically.** The C' rounds and the m4i rounds already ran on fresh
boots at the zero-pop point, which is the earliest point our mechanism can reach
(task premise; runbook §44/§45/§57; §57 records the m4i sweep changing nothing,
eliminating H-c). A battery-out or "fresh-boot" session only re-runs T0–T8; it
cannot move the host's first instruction earlier than T8, because:

1. **No host code exists in RAM before the host writes it.** RAM does not survive
   power-off. The only host-controlled persistent medium is the SD card, which is
   data; the boot/mount paths do not execute card files under our mechanism (see
   §4 for the one card-image/ISP path, which is a firmware-write path and not ours).
2. **The host has no channel before USB enumeration**, and the zero-pop trigger
   additionally needs a PTP session and the window write/arm. Those are the
   mechanism's own preconditions, not session overhead.
3. **The change is already complete at T8.** If it were a delayed unheld action
   after T8, the C' read would have seen the full page; it saw vectors-only. If it
   were earlier (before USB), no session can see it.

**Wall-clock caveat, stated plainly.** The logs pin the *mechanism* point (USB +
PTP + arm + open), not the host's wall-clock latency after power-on. Round 1 closed
at `20:27:59` with the camera up at `20:27` (log/runbook §44), i.e. within the boot
minute; the continuation rounds at `20:43–20:45` and the m4i rounds at `10:34` agree
word-for-word. So the change is already complete within the first boot minute. A
session that connects at power-on could at best shave host-side seconds; that is
not a new *reachable point*, and it would matter only under a delayed-actor
hypothesis for which there is no evidence. If the owner wants to rule that out, the
already-performed earliest-mechanism read is the test — repeating it is not a new
experiment.

**Can the arming path itself touch PA 0?** No plausible path, bounded as follows:

* The session / handle-check / JPG-open / arm path runs in the APP's thread context
  and operates on the VFS (`0x40E4E8A0`), the k0/k1 pools (`0x40E62C58…`), the
  object/dentry cache, the window (`0x40E4EF10…`, `0x40E4F14C`) and the request/
  result block (`0x40E4EB00…`) — all at or above `0x40E00000`. (T-280 §2; T-249
  layout B.)
* The runtime `L1[0] = 0` (measured): VA 0 is **unmapped** on the running core, so a
  direct access to `[0,0x10000)` from the arming path would translation-fault, not
  silently touch PA 0. The path is live-proven to complete and the camera stays
  healthy, so it does not fault.
* The path's card I/O lands in VFS/heap buffers; there is no evidence of a DMA
  destination at PA 0, and the JPEG is opened, not decoded/read (T-280 §2.2/§3).
* The payload's own PA-0 access is the deliberate C' map/read/restore — the
  measurement, not the arming.

A computed/indirect/DMA store outside this bound is always possible in principle
(the T-292 census's stated blind spots), but there is no positive evidence for one
and the live rounds' health argues against it.

---

## 4. Q2 — is any already-reachable hook earlier than USB attach? What could "pre-arm" mean?

**No.** The VFS hook slots that the zero-pop design uses are **initialized at APP
boot to held workers** by `FUN_4005BC7C` *(re-derived from the slice)*:

| Slot | VA | Installed at boot | Value |
|---|---|---|---|
| k0 AllocNode hook | `VFS+0x88C` = `0x40E4F12C` | `0x4005BE3C` | `0x4005B8E4` |
| k0 worker (`+0x890`) | `VFS+0x890` = `0x40E4F130` | `0x4005BE48` | `0x4005B90C` |
| k1 AllocNode hook | `VFS+0x8AC` = `0x40E4F14C` | `0x4005BE84` | `0x4005B8C4` |
| k1 FreeNode worker | `VFS+0x8B0` = `0x40E4F150` | `0x4005BE88` | `0` |

The boot-time / USB-attach card mount may call `AllocNode`/`FreeNode`, and those
calls invoke these **held** workers (memset-type routines), not host code. The host
cannot change the slots before USB: they are volatile RAM, re-initialized on every
boot, and the only write path to them is the PTP vendor-window write, which requires
USB enumeration and a PTP session. **"Pre-arm" therefore means nothing** — there is
no persistent host state that can arm a slot across power-off, and no early write
channel.

Two *named* earlier-stage alternatives exist and are **not** our mechanism:

* **The UPD's card image / ISP path** (`D:\firmware.brn`; `0x4000FC70` on the card
  path, fallback `0x4000F270`; the `:RAWCBOOT0..5`/`:DEF_*`/`:NO_BOOT` tokens and
  `0x10001300`/`0x10004054` gates). T-041-4 grades the raw-image boot mechanism
  present but its **entry edge UNKNOWN**, and the path is a firmware-update/ISP
  ("cardISP") write path, outside the approved gates. It is not a PA-0 read
  mechanism and must not be used to manufacture one.
* **The legacy calibration/debug mode** (the `.txt` + FLASH+MOVIE+PLAY combination)
  is a historical debug/loader mode in the quarantined research line; it is not
  established for 2.00 on this unit, and any live debug-interface use is prohibited
  by the project rules.

Neither is "already reachable" under our mechanisms.

---

## 5. Q3 — if no reachable point precedes the change, what *could* discriminate?

### 5.1 (a) Held-code search for a clearer or a remap writer — targeted only

T-292's census (the script's P7 checks re-anchor the specific words) leaves
this set:

| Held-code event | Site | What it does to PA 0 | Timing |
|---|---|---|---|
| First-stage map | `0x400007C0` via `0x4000F778` | installs `L1[0]=0x0001D406` (VA 0 → PA 0, PL1 RO) | before the APP is entered |
| APP reset builder | `0x400010A0` via `0x40001198` | installs `L1[0]=0x3F006001` → L2 `0x5615` → PA 0 (PL1 RO) | APP reset, before board init |
| APP board-init clear | `0x40001840` via `0x40003B34` | `L1[0]=0` (removes the mapping; no content write) | **before the scheduler / USB** |
| State-6 map helper | `0x4000186C` | `L1[0]=0x0001D406` (VA 0 → PA 0) | only on the host-driven state-6 path; not on the measured boot (`RES_OBS_L1=0`) |

No held image writes PA 0 **content**: T-292's nine in-APP low stores are cold/error
null writes; the UPD and the zImage's pre-gzip stub have none (the decompressed
kernel Image is the §7 census target, not yet censused); both held VA-0 descriptors
are PL1 read-only.
The nearest system-controller write in the boot path is `0x10004054` (the boot slot/
flags RMW at `0x4000FA2C`/`0x4000FB3C`), whose role is a boot-source/slot selector,
**not an identified low-window remap**. The true clearer/remap writer is not in the
held bytes.

**Remaining targeted hunts (not done here, to keep the budget):** a low-store and
vector-page-install census over the **decompressed Linux kernel Image** (CPU1 — the
second core's main held code, never censused for low stores), and a
classification of the **UPD boot/ISP path's** system-controller writes. These are
evidence-driven and bounded; they are *not* an untargeted disassembly campaign.

### 5.2 (b) The container's other stages (from the container records)

For 2.00 the container (`3c1c6629…`) carries (container-map §2; T-041 §3):

| Stage | Range | Note |
|---|---|---|
| header `"SUNP BURN FILE"` | `[0,0x200)` | metadata |
| boot/loader (UPD) | `[0x200,0xA2C00)` | **held executable** |
| HDR1 / HDR2 | `[0xA2C00,0xA3C00)` / `[0xA3C00,0xA3D20)` | medium geometry / opaque |
| FAT16 A / B | `[0xA3D20,0x78A3D20)` / `[0x78A3D20,0x82A3D20)` | resource volumes |
| `firstburn` + region | `[0x82A3D20,0x82C3D20)` | text/data |
| Linux zImage | `[0x82C3D20,0x84C0D90)` | **held** (compressed kernel) |
| SquashFS | `[0x86C3D20,0x8FD2820)` | **held** (compressed rootfs) |
| main APP | `[0x8FE3D20,0x9E1C120)` | **held executable** |
| HDR3 | `[0x9E1C120,0x9E1CA70)` | name list |
| DRAMPAR3V | `[0x9E1CA70,0x9E1D16A)` | DRAM parameters (T-295's object) |
| trailer | `[0x9E1D16A,0x9E1D66A)` | crypto meaning UNKNOWN |

**No boot ROM is in the container.** The pre-UPD first stage (the project's "boot
ROM"; T-041 §3) is not in the package. Other NAND-resident bootloader partitions
cannot be excluded from the held set, but none is named by the container records.
The SquashFS plaintext was **not** decompressed (separate approval; T-201 §7), so
its contents are a search blind spot; it is a Linux rootfs, not a
boot stage, and the PA-0 table is a boot-monitor shape (see 5.4), so this blind spot
does not plausibly hide the installer.

### 5.3 (c) Parked hardware observation

A **UART boot log** from power-on (the ATAG cmdline sets `console=ttyS0,115200`;
T-018-7) is the cheapest non-invasive observation of the pre-APP stage. It could
show the boot stage selection, the UPD's messages and any boot-ROM banner/remap
message. It would **not** read PA 0 content. **Named only: no live work is
authorized by this task.**

### 5.4 (d) The runtime vector table: who installs it? (the byte match)

The captured PA-0 words are (F102, runbook §44; capture `cprime-round1-capture-
2026-12-02.txt`, SHA `7ab1fc43…c87efd`):

```
0x00 EA00007E -> 0x200   0x04 EA0000CD -> 0x340   0x08 EA0000D0 -> 0x350
0x0C EA0000D7 -> 0x370   0x10 EA0000DA -> 0x380   0x14 EA0000DD -> 0x390
0x18 EA0000DD -> 0x394   0x1C E24EE004 (sub lr,lr,#4)
0x20 E88D4009 (stm)      0x24 E3A00007 (mov r0,#7)  0x28 EA0000E1 -> 0x3B4
```

**Result of the exact 44-byte search (T296-2):** absent in all six inputs — APP,
UPD, raw zImage, decompressed kernel Image, raw SquashFS and the whole container.
**Shape search (T296-3):** exactly one 7-branch + inline-FIQ hit, the UPD's own
vector table at file 0 (container `0x200`); the APP's table is a third layout. The
UPD's table targets are `0x40000340/0x40000248/0x40000258/0x40000278/0x40000288/
0x4000029C/0x40000304` (FIQ `0x400002A0`); the PA-0 table targets are
`0x200/0x340/0x350/0x370/0x380/0x390/0x394` (FIQ `0x3B4`). Because `B` is
PC-relative, placing the UPD's words at base 0 would target the UPD's own offsets
(`0x340/0x248/…`), **not** the captured ones (T296-4) — so the captured table is not
a relocated copy of the UPD's.

**Installer:** *not in any held image.* The table is a **boot-ROM-family** table
(same iCatch startup skeleton as the UPD/APP — same `sub lr,lr,#4; stm; mov r0,#7`
FIQ idiom — but a different build/placement). The only unheld stage named by the
records is the **pre-UPD SoC boot ROM**; the container has no boot ROM. So the
installer is the pre-UPD first stage (or a runtime construct by that unheld
stage/another core), not a held stage. No held copier to PA 0 exists (T-292 P1),
which is consistent.

---

## 6. What this means for H-a vs H-b

Both remain, and a host-reachable content read cannot choose between them:

* The boot-time `0xB34` calls require **code at PA 0** (the APP backdoor's call is
  unconditional and the boot continues; T-292 §5). So at T3/T4, at least the
  service at PA `0xB34` (and the vectors) were valid; the full page's extent is not
  directly measured.
* The runtime read shows **only the vector table** (vectors through `0x2C`, zeros
  through `0xC60`; the m4i sweep changed nothing, so H-c is eliminated). The boot
  page's handlers/services are **not** visible at runtime — so the runtime PA 0 is
  not the boot-time ROM page (a ROM still visible would show its handlers).
* Therefore a change of **content or visibility** occurred between T4 and T8, and
  the runtime vector table is a *residue* (a copy or a partial view), not the boot
  ROM itself. Both H-a (RAM populated, later cleared) and H-b (visibility switched
  to a different memory holding only the vectors) require an **unheld** actor; the
  held bytes cannot decide which.
* A content read at any *post-population, pre-change* time would show the **same
  full page** under both hypotheses. It would time the change but not discriminate
  the physical mechanism. Discrimination needs one of: a read at the **pre-
  population** instant (unreachable by construction), a read of the **remap/
  visibility control** (unidentified), a **second alias/core** view, or an
  **earlier-stage artifact** (boot ROM image / UART log).

---

## 7. Q4 — the single best next experiment

**Offline static:** a targeted **low-store + vector-page-install census over the
decompressed Linux kernel Image** (`d3e1cfb1…28a87`; decompress in memory as in
T-130/T-201), with the **UPD boot/ISP path's system-controller writes** classified
in the same pass. This is the second core's main held code and has never been
censused for low stores (the APP's small CPU1 boot stub `0x4000148C` is covered by
T-292's APP census, which found no low store there); it is fully within the current
permissions and bounded. It either finds a **held** writer/clearer (a real H-a actor, with a
timing relative to T6/T7) or closes the held set, leaving the unheld boot ROM as the
only actor.

**Risk class: offline static.**

If that census is negative, the next discriminator is **not** a live PA-0 read (the
mechanism cannot get earlier): it is the **parked UART boot log (hardware
observation)** to see the pre-APP stage, and, decisively, a **boot ROM image**
(hardware/firmware acquisition) if one can be lawfully obtained. Do not design a
write test: nothing here justifies writing PA 0 or touching MMIO.

---

## 8. Negative evidence, alternatives, blind spots

* **Scoped absences.** "Absent" means the exact 44-byte LE sequence / the 28-byte
  branch window / the 8-target table as a contiguous byte string, searched at every
  offset in the named inputs. The SquashFS **plaintext** is not searched (compressed;
  separate approval). The boot ROM is **not held**. A runtime-constructed table
  (assembled in registers, not stored contiguously) would evade the search.
* **The zImage search is now meaningful for the kernel.** The raw zImage contains
  only the decompressor stub in plaintext; the compressed kernel payload would not
  match a plaintext search. This task decompressed the member at `zImage+0x3193` in
  memory (T296-1) and searched the 3,486,368-B Image — still absent.
* **The table shape is not proof of a specific ROM version.** It proves a
  *family/skeleton*, not that the boot ROM is visible at runtime.
* **The `0x10004054` write is not claimed to be a remap.** It is the nearest
  system-controller write in the boot path; its role is a slot/flags selector and its
  possible relationship to a low-window control is **UNKNOWN**.
* **CPU1 / other masters.** The C' payload masks IRQ/FIQ on CPU0 only; CPU1's TTBR0
  is a runtime blob (T-289 §10). A CPU1 writer of PA 0 is not excluded by the APP
  census; the kernel census (§7) is the targeted check.
* **Timing of the unheld actor.** Unknown. The C' read bounds it to "at or before
  T8"; whether it is a boot-ROM timer, a post-handoff action, or a physical decode
  change cannot be decided from the held bytes.
* **Session timing.** The C' round took one second of USB time (§44); the limiting
  factor is the APP boot + USB enumeration + PTP/vendor steps, not the host script's
  delay. A "connect at power-on" session cannot beat the mechanism's preconditions.

---

## 9. Reproducibility

```sh
python3 -I tests/t296-early-pa0.py            # 66 checks, 0 failed, exit 0
python3 -I tests/t296-early-pa0.py --quiet    # SUMMARY checks=66 failed=0
```

* Script SHA-256: `f28dc8a20dd0e6d71e95ca86a812e450744df07230e5c4a60e39394225a430df`.
* Output SHA-256 (two consecutive runs byte-identical):
  `7cc3fe58e08839c7325d44cfb59c752267cf7c58daf21d4bd83dabef5c08c552`.
* Input gate: every input is size+SHA-256 pinned; a mismatch fails closed before any
  content check. The zImage is decompressed in memory only (no extraction).
* Controls: a planted 44-byte sequence is found; a one-byte mutation is not; a
  broken FIQ-prologue word removes the shape hit; the UPD's own table is the
  positive shape control; the eight-target table negative has a planted control.
* Check groups: P0 provenance; P1 zImage→Image; P2 exact 44 B; P3 7-word window;
  P4 shape; P5 relocation arithmetic; P6 target table; P7 timeline anchors (the
  exact map/builder/clear/hook words this report cites).

---

## 10. Handoff

* **Result/grade:** **FAIL** — no host-reachable point precedes the PA-0 change; the
  early-cold-boot read as imagined is unreachable under our mechanisms. The read
  already exists at the earliest point (the zero-pop k=1 hook), and the C'/m4i
  sessions already ran there on fresh boots.
* **New evidence:** the exact 44-byte table is absent from all held images including
  the decompressed kernel Image and the whole container; the only shape hit is the
  UPD's own table; the PA-0 table is not a relocated copy of the UPD's; the runtime
  table's installer is the unheld boot ROM (or a runtime construct by it).
* **What it means:** H-a vs H-b is not decidable by a host-reachable content read;
  the runtime page is a vectors-only residue (the boot ROM's handlers are absent),
  so the change is real but unheld.
* **Not done / not promoted:** no Linear write, no finding promotion, no live step,
  no write test, no new extraction, no `firmware/` write.
* **Single best next experiment:** offline static — the kernel-Image low-store/
  vector-install census (plus UPD boot/ISP system-controller classification), §7.
