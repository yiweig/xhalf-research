# H12 / H13 evidence state — authoritative edge map (2026-11-13)

**Task:** T-086 (documentation; Notion read-only). **Status:** planning document, consolidating already-validated reports. No new disassembly, no device work, no extraction, no Notion writes.
**Purpose:** separate what is *mechanically established* from what is *operationally reachable* and from what would constitute *independent recovery*, so that H12 and H13 are not advanced by adjacency or by prose.

## 0. How to read this document

Three claim classes are kept separate throughout:

| Class | Question it answers | What a PASS in this class does **not** imply |
|---|---|---|
| **A — static mechanism** | Do the supplied bytes contain an instruction-level chain that performs the named step? | That the chain runs on a camera, that its inputs are what the host intends, or that its destination is executable. |
| **B — operational reachability** | What must be true at runtime for that chain to execute on this device? | That the required stage is entered without the installed main application, or that it survives a broken main. |
| **C — recovery independence** | Is there an entry and a restore capability that work when the installed main is broken? | That a mechanism observed on a healthy boot is independent, persistent, or sufficient to restore. |

Grades are exactly **CONFIRMED / PROVISIONAL / UNKNOWN / FALSIFIED**. A string match is **DETECTED** only. `CONFIRMED (scoped)` means the named proposition is established only within the stated range, decoder and search class; it is not a universal negative.

**Address convention.** `VA = 0x40000000 + slice_offset` is the **PROVISIONAL** link mapping used by every source report (T-072, T-076, T-079, T-081 and their validators). For the updater slice, `file_offset = slice_offset + 0x200`; for the main-app slice, `file_offset = slice_offset + 0x8FE3D20`. Physical placement, MMU attributes and cacheability are **not** implied. All ranges are `[start, end)`, end-exclusive.

**Inputs consolidated.** `findings/confirmed.md` items 27–40 (frozen historical ledger; quoted, not edited; item 40 supplies the host-side USB serialization); `research/disassembly/T-072-sd-loader-trace.md`; `research/validation/T-073.md`; `research/disassembly/T-079-op-methods.md`; `research/validation/T-080.md`; `research/disassembly/T-070-op3-consumer.md`; `research/validation/T-071.md`; `research/disassembly/T-076-completion-ordering.md`; `research/validation/T-077.md`; `research/disassembly/T-081-usbtarget-index.md`; `research/validation/T-082.md`; `research/recovery/T-085-uart-hardware-evidence.md` (commit `b3e1f92`); `research/recovery/cold-recovery-surface.md`; `research/protocol/external-v50-family-boot-evidence.md`.

**Provenance for both executable slices.** 2.00 updater `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B, SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`. 2.00 main app `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`. Both are byte-identical to the container ranges in `findings/confirmed.md` items 12/16.

## 1. One-page answer

**H12 (replacement-byte RAM execution) remains UNKNOWN.** Two independent instruction-level execution mechanisms are established: an updater card-file path and a main-app USB path. Both have byte ingress and a `blx` into loaded/copied bytes. Neither has an end-to-end demonstration that (i) the device can be put into the required stage without a working main, (ii) the host's bytes are the bytes delivered, and (iii) the destination is executable under the actual MMU/cache state. The card path additionally has no demonstrated cold reachability; the USB path is **FALSIFIED as usable without the main application** in the exact route validated.

**H13 (independent cold recovery) remains UNKNOWN.** The first missing edge is still the **pre-main selector**: what chooses the updater (or any recovery stage) before the installed main application runs. The package does not contain it; the updater's gate state is read but not written by either supplied image (T-041). A sibling-family `SP-Boot` stage is **PROVISIONAL family-only**. Linux userspace recovery levers are **FALSIFIED as cold recovery** — they all presume a booted device.

**Static analysis is at diminishing returns for both hypotheses.** The residual static questions are named in §7. They are either peripheral or cannot decide the missing edge. The smallest decisive next evidence is not another function trace; it is an earlier-stage artifact, a grounded hardware observation, or a real host/device exchange (all separately gated).

## 2. SD-card chain — updater `boot <file>` (2.00 UPD)

### 2.1 Edge table

| # | Edge | Class | Grade | GitHub evidence | Independent validator | Runtime dependency | First missing evidence | More static help? |
|---|---|---|---|---|---|---|---|---|
| S0 | The updater slice is A32-LE code, not data | A | **CONFIRMED** | `research/disassembly/T-072-sd-loader-trace.md` §0.2 (four-hypothesis test: LE-A32 4,352 literal→string hits; BE 0; Thumb 0; A64 0); `findings/confirmed.md` item 13 | `research/validation/T-073.md` §0 (30,118/30,118 branch targets agree; 167 checks) | None | None for ISA; physical placement and MMU remain separate | No |
| S1 | `boot` is a registered command and its handler is reachable from the command dispatcher | A | **CONFIRMED** | T-072 §§2.1–2.3: node `0x4009D718` in array `0x4009D708` = `{0x400914F0,0x40009D84,0x40091D16}`; registration `0x40009E7C ← 0x40001150`; dispatcher `0x400099F0`; loop `0x40009B0C` | T-073 §1 (node/array/registration recomputed; exactly one command-node reference to the string) | Monitor task must be created (`0x40009CA0`); gate byte `0x4009D6B0 = 0x01` in `.data` (build-time default, runtime-mirrored to `0x10000A30`) | None for registration | No |
| S2 | A console delivers command lines to the monitor | B | **UNKNOWN** | T-072 §2.3: line reader `0x40009944` reads through a hook at `[ctx+0x290]` (`0x4007AAB0`); installer not traced; `PeriUART0/1/2Rx`, `cmd>`, `please enter command :` are DETECTED only | T-073 §1 (transport UNKNOWN agreed) | A physical/logical console must exist and be attached; hook must be installed | Installer of `[ctx+0x290]` and the UART/CDC instance behind it | **Yes, bounded** — same trace as the static pin-mux check in the companion observation plan |
| S3 | File open / size / read happens, with exact-size requirement | A | **CONFIRMED** | T-072 §3.1; T-079 §2: `vfsOpen 0x4004061C` at `0x4000F408`, `vfsFileSizeGet 0x4004151C` at `0x4000F434`, `vfsRead 0x4004073C` at `0x4000FA68`, short read aborts at `0x4000FA6C` | T-073 §2 (writers and short-read guard recomputed; `fd & 0xFF == 0` edge caveat at `0x4000FA78`) | A mounted filesystem must resolve the typed path; read must return exactly `size` | Drive-letter→device mapping and VFS mount state; `fd` low-byte edge | Marginal |
| S4 | Read starts at offset 0 | A | **UNKNOWN** | T-072 §5.4: `vfsLseek` at `0x4000FA54` goes through argument-rotating stub `0x40040820` | T-073 §2 (INCONCLUSIVE; rotation consistent with 0 but inner `0x4004B62C` prototype unresolved) | A wrong offset produces a short read, which aborts **before** the helper | `0x4004B62C` argument/return prototype | Low value — failure mode is "no execution" |
| S5 | File bytes are staged in a heap buffer and published in a descriptor | A | **CONFIRMED** | T-072 §3.2, §5.1: `bufB` → `[0x400A2CB8+0x10]`, len `+0x14`, entry `+0x18`; task `0x4000F1B0`; helper `0x4001219C`; descriptor `0x3F00D000` | T-073 §5 (value flow `bufB → struct+0x10 → desc+0 → stub r6`; `bufA+0x800` non-substitution explicitly checked) | `malloc` success; clock/DMA block; ThreadX task creation | None for the flow | No |
| S6 | A static 0x800-byte stub is copied into `bufA`, cache-maintained, and entered | A | **CONFIRMED** | T-072 §5.1: template `0x400123DC` (sole literal ref `0x400123B8`); DMA `{dst=PA(bufA), src=PA(template), len=0x800}`; `blx r6` at `0x40012358` | T-073 §4 (DMA direction proven via `desc+4→+0x48` source / `desc+0→+0x4C` destination; reversed-direction alternative tested and rejected) | The task must be scheduled; the DMA engine and clock gate must work | None for the copy/branch | No |
| S7 | The stub DMAs the file bytes to the requested address and executes them | A | **CONFIRMED** | T-072 §5.2: stub reads `{image,len,entry}` from `0x3F00D000`, programs DMA, `blx r4` at `0x400124C0`; special case `entry==0x40000000` calls `0x40000200` first | T-073 §5 (`blx r4` word `E12FFF34`; entry is the cached VA `[desc+8]`; DMA destination is `PA(entry)`) | DMA copy must complete; destination must be mapped executable; operator address is unvalidated | Destination executability (S11) | No for the branch itself |
| S8 | The unconditional device call `op 0xA` is a reserved/header **read**, not a write/erase/program | A | **CONFIRMED** | T-079 §§2–5: `(*(dev+0x60))(0xA, bufA+0x800, -1)` at `0x4000FB40–0x4000FB54`; four strap-selected dispatchers (`0x4001B810`, `0x4001BB80`, `0x4001D5A8`, `0x4001D8C8`); op 0xA → `0x40025F10` / `0x4002CC34` / `0x40033DB0→0x40033004` / `0x4003A884`, all reads ≤0x4000 into `bufA+0x800`; `bufB` never an argument | T-080 §§2–5 (137 raw checks; jump-table bases `loader+8`; SPI entry-0 vs entry-0xA near-miss resolved; read direction recomputed) | A valid media strap (`0x00/0x20/0x40/0x80/0xA0/0xC0`); registry initialized | None for the read semantics | No |
| S9 | T-072's "op 5 is write-shaped" gloss is wrong; op 5 is read-shaped in the same tables | A | **FALSIFIED** (gloss) | T-079 §5.1; T-080 §6: SD `0x4001B8EC→0x40025958` (`sdRead`), NAND `0x4001BC68→0x4002C88C` (`nandFwRead`), SPI `0x4001D9F4→0x4003A4FC` (`spiFwRead`), eMMC `0x4001D68C→0x400349A0` (read helper) | T-080 §6 (`PASS` on the correction) | None for the gloss; op 5 is off-path for plain files anyway | None | No |
| S10 | No **required** persistent write on the plain-file `boot` path | A/B | **CONFIRMED** (scoped; T-080 limitations below) | T-079 §§6–7; T-080 §9 promotable text: no direct `BL` to `vfsWrite` / ISP flash on the five boot ranges; op 0xA is a read; ops 4/5/0x17 unreachable for a plain fd; BootInfo/calibration writes not found in the bounded scan | T-080 §§5–9 (138 checks; L2/L6 narrowed) | Plain fd; valid strap; registry initialized; no pre-existing dirty FS cache | See the four T-080 limitations below | Limited — residual FS-layer survey only |
| S11 | The destination address is executable | A/B | **UNKNOWN** | T-072 §8; T-073 §8: zero MCR/MRC in the five boot ranges; only I-cache/predictor invalidation `0x400007C0`; no MMU/TTBR/attribute setup for the destination | T-073 §8 (UNKNOWN grading explicitly endorsed) | MMU/cache attributes, physical mapping, CPU0 PRRR/NMRR reset values, payload-range maintenance | Effective memory attributes of the target window; no static CP15 setup exists on this path | No — needs runtime/teardown or earlier-stage evidence |
| S12 | The updater is running and reaches `0x40001388` on a cold device | B | **UNKNOWN** | T-072 §7 precondition 1; `research/disassembly/T-041-cold-recovery-selection.md` §§2, 8; `findings/confirmed.md` item 31 | T-073 §9 (H13 unchanged); T-042 (item 31 validation) | Pre-main selector, `0x10001300`, board/media straps, predecessor-supplied path fragment | The selector edge itself (absent from the package) | No — absent artifact; static line exhausted |
| S13 | The card path provides recovery independent of a working main | C | **UNKNOWN** | T-041; `research/recovery/cold-recovery-surface.md` §§4–6 | None specific to H13 | A surviving stage, a restore dependency and a validated restore procedure | S12 plus persistent-stage/restore evidence | No |

### 2.2 What the card table establishes, and what it does not

The **static mechanism is complete** from command registration through `blx` into the file bytes. That is a real result: this is not a "maybe there is a loader" hypothesis. It is also not an execution demonstration. The `blx r4` at `0x400124C0` executes bytes at an operator-supplied address with **no range, alignment or overlap check**; the default address `0x40000000` is the running updater's own base (T-073 §7). That is a hazard statement, not a capability statement.

The two `blx` instructions are **DIRECT** branches in the instruction stream. The DMA copy is **DIRECT** plus **DATA FLOW**. The destination's executability is **UNKNOWN**. The stage's cold reachability is **UNKNOWN**. No claim of "RAM-only" or "reversible" follows.

### 2.3 T-080 limitations, in substance

The `CONFIRMED` grade for S10 is scoped exactly as T-080 §9 requires:

1. **`vfsClose` latent flush.** `0x400406FC → 0x4004B0C0 → [[file+0x264]+0x48]` at `0x4004B14C`. If a **pre-existing** dirty cache buffer exists from an earlier command, close could flush it. Nothing on the plain `boot` path dirties a buffer. This is a latent condition, not a write the boot path performs.
2. **NAND read inferred at one `BLX`.** `0x4002CC34` does `malloc(0x4000)` → `BLX r7`, where `r7 = [r5,#0x2c]` comes from `0x400301D8(1)`; the gadget is not statically resolved. The other three media handlers are read by command/tag and destination-buffer position. The "no write" scope is the direct `BL` subgraph.
3. **Registry bypass at `0x400009D8`.** If `[0x10001300] == 0`, an early exit bypasses both allocator sites; `0x4001A874(1)` returns 0 and `0x4000FB44` loads `[0x60]`. The consequence is **no write handler executes**; execution faults or branches into non-write garbage depending on the runtime low-memory map. T-080 explicitly rejects "clean crash" wording.
4. **Invalid strap class.** `[0x10000058] & 0xE0 ∈ {0x60, 0xE0}` registers no key-1 driver; same `dev == 0` consequence. A crash is not a persistent write, but it is a robustness caveat for any hardware experiment.

The unqualified reading — "exhaustively proved no persistent write anywhere downstream, including FS-layer flush and all indirect HAL" — is **rejected** by T-080. The promotable reading is the four-point scoped one above.

## 3. USB chain — main-app vendor `0xFD` loader (2.00 APP)

### 3.1 Edge table

| # | Edge | Class | Grade | GitHub evidence | Independent validator | Runtime dependency | First missing evidence | More static help? |
|---|---|---|---|---|---|---|---|---|
| U1 | Sibling host tool serializes a request the X half handlers can structurally consume | A (host artifact) | **CONFIRMED** (host side, sibling package) | `findings/confirmed.md` item 40; `research/validation/T-067-frm-host.md`: `FrmDnloadRunIspCore` packs three caller-supplied LE u32s at payload+0/+4/+8 and issues vendor request `0xFD`, index `0x04F7`, value 0, length `0x0C`; `ISP_Dnload` builds `{a,b,c,ceil(filesize/BULK_ISP_SIZE)}`; shipped `USB_CAM5000.ini` unit 256, code default 255 | T-067 (sealed host validation, 191 checks; A/B sealed before PR comparison) | The actual host package and its shipped INI; Windows IOCTL/WriteFile transport | That this host tool is Fujifilm's, or that its bytes reach an X half | No — host artifact exhausted |
| U2 | The device consumes the three LE u32s into the handoff fields; compatibility is conditional on unit 256 | A | **CONFIRMED** (structural) | Item 40; `research/disassembly/T-070-op3-consumer.md` §5: `+0x28 ← payload[0]`, `+0x2c ← payload[4]` (0x4F7) or `payload[12]<<8` (0x4F1); `0x401E1B44 ldr r5,[r5,#0x28]` | T-071 §5 (`0x401E1B44` recomputed; `+0x28` written once in the 0x4F1/0x4F7 flow) | Dispatcher state 3 armed from a state-2 header parse; `[0x40FD0D4C] ≠ 1` | That the host's `count×256` is what this device receives; with unit 255 the device expects `count` more bytes | No |
| U3 | Device-side receive into `pispBuf` is a real USB→DRAM copy | A | **CONFIRMED** (device-side, conditional) | T-070 §§2–4: `0x401E0EA0(op=3,pispBuf,size)` → type 9 → queue 0 → `USBCONTROL` (`0x401E0B98`, gated) → `0x401DF9CC` → `0x40056798 halusbBulkDataRx`; PIO `0x10005208 → [r6,r2]`; DMA buffer-address `+0x394`, len−1 `+0x398`, command `0x10` `+0x390` | T-071 §8a (device-side mechanism PASS; gate `[0x40FD0D4C]≠1`; 32-byte DMA alignment added) | USB controller initialized; USBCONTROL task; chunk unit/selector runtime values non-degenerate | Host-endpoint/device-endpoint identity; actual transport delivery | No — bounded |
| U4 | The receive completion orders the state-6 boot body (type-10 path) | A/B | **CONFIRMED** (scoped to the type-10-triggered path) | `research/disassembly/T-076-completion-ordering.md`: `0x401DF9CC` posts type 10 to queue 1 only on success; `USBTARGET 0x401BA2B8` is the sole wrapper consumer; `0x401BA030` type 10 → `0x401BA0AC`; idx slot → `0x401E1280`; state 6 → `0x401E1F40`; boot body has no gate | `research/validation/T-077.md` §§1–8 (169 checks; ordering edge reproduced; NARROWED PASS to type-10 path) | Active idx = 0; no type-7/12/second-type-10 event queued while state 6 before bulk completion; queue-1 consumer task scheduled | Host event-class race is not statically excluded; runtime idx source `[r5+8]` not resolved | Marginal |
| U5 | Active USB target index is 0 when the loader runs | A/B | **CONFIRMED** (entailed; T-082 narrowed) | `research/disassembly/T-081-usbtarget-index.md` §1: `idx = map[mode]`, map `FF 03 01 02 00 01 04` at `0x40B74837`; mode 4 alone → 0; `0x4038D6D0`; `0x401B9FCC` | `research/validation/T-082.md` §§1–4 (137 checks): **five** proven STRB writers (`0x401B9FFC`, `0x401B9364/9374/9398`, `0x401DF904`), **idx-4 dead** (`0x40234A88` no caller), init gated by `byte[0x40E38074]==0` at `0x40003608` | USB personality 4 (vendor boot / APITEST) selected; init entry ran (not bypassed by `0x40E38074`); no concurrent writer transient | Who selects the personality (`[r5+8]`) and whether it can change mid-session | Low — consequences are a stall, not an early copy |
| U6 | Host bytes are actually delivered to `pispBuf` on a real X half | B | **UNKNOWN** | T-070 §12.2; T-071 §8b (transport delivery INCONCLUSIVE) | T-071 §8b | Host OUT endpoint must be the one `halusbBulkDataRx` drains; USB core endpoint configuration must match | Host endpoint choice / device endpoint config / an actual exchange | No — needs protocol or device evidence |
| U7 | `pbaseBuf` (the copy destination) is executable at handoff | A/B | **UNKNOWN** | Item 36 (XN=0 large pages at VA 0 and `0x3F000000`; descriptor bits decoded), item 37 (I-cache invalidate `[base,base+0x800)`; no payload-range maintenance; cross-core visibility not established), item 38 (CPU1 PRRR/NMRR from runtime blob; CPU0 PRRR/NMRR reset values) | T-052 (152 checks); T-055 (281 checks) | CPU0 memory attributes; destination mapping; cache maintenance of the payload range; ABI state | Effective attributes/cacheability of `pbaseBuf`; no CPU0 PRRR/NMRR writer on this path | No — runtime/earlier-stage |
| U8 | This USB boot route is usable without a working installed main application | C | **FALSIFIED** (for this APP route) | T-070 §6; T-076 §1.1: the `USBCONTROL`/`USBTARGET`/`USBMSDC` tasks and queues are created by APP init `0x401E024C`; the state machine `0x401E1280` is APP code; T-041; `findings/hypotheses.md` H12 (T-043 update) (APP vs UPD peers; no pre-main selector) | T-071 §6/§8; T-077 §2a | The installed main application must be running and must have initialized USB | An independent pre-main USB entry (not demonstrated) | No |
| U9 | The vendor-0x76 disk-image class is storage-terminal; the volatile-only variant of that **named class** is contradicted | A | **FALSIFIED** (volatile-only variant); **CONFIRMED** storage-terminal | Item 30; T-042 §2: every traced continuation of `0x78`/`0x84` ends in a raw device write `0x40035DDC` or VFS write `0x40010330`; no control transfer into the payload | T-042 (167 checks) | A host write request; a mounted path/device | Whether the write succeeds/persists and the physical medium | No |
| U10 | Payload-range cache maintenance and cross-core visibility at handoff | A/B | **UNKNOWN** | Item 37; T-052 §5; T-055 §4 | T-052; T-055 | CPU0/CPU1 cache state; DSB/ISB placement; payload range | Runtime cache/coherency observation | No |

### 3.2 What the USB table establishes, and what it does not

The USB chain is the stronger **static** chain in one respect: the device-side receive is a direct USB→DRAM copy into a host-chosen address, and the completion message genuinely orders the state-6 body inside the queue-1 consumer. It is weaker in another: **the route lives in the main application**. It is therefore not a recovery route; it is an installed-app feature. The `0x76` storage class is a separate, storage-terminal class and must not be cited as "the USB family has no execution route" (item 30's scoped FAIL is about that class only).

**T-081 claims retired.** T-082 establishes that T-081's "only store / single writer" and "all five installs unconditional / slot 4 installed at boot" sentences are **not** citable. The surviving statement is: five proven STRB writers; mode-4 setter is the only path that writes 0; idx-4 registration is dead; the idx-0 registration chain is unconditional **given** init entry, and init entry is gated by `byte[0x40E38074]==0`. Boot-body execution entails `idx==0` at that dispatch, because slot 0 is the only installation of `0x401E1280` and the state byte is referenced only inside `[0x401E1234,0x401E1F1C)`.

**The ordering edge is not a per-transfer token.** The boot body ignores the message payload and re-reads `+0x28/+0x2C/+0x3C`. Types 7 and 12 also route to the same stub. A host that queues another such event while `state==6` and before bulk completion can run the copy early with an unpopulated `pispBuf`. That is a host-sequencing hazard, not a refutation of the edge.

## 4. Cold recovery (H13)

### 4.1 Edge table

| # | Edge | Class | Grade | GitHub evidence | Independent validator | Runtime dependency | First missing evidence | More static help? |
|---|---|---|---|---|---|---|---|---|
| C1 | A pre-main selector chooses the updater (or a recovery stage) before the installed main runs | C | **UNKNOWN** (the first missing edge) | `research/disassembly/T-041-cold-recovery-selection.md` §§2–8; `findings/confirmed.md` item 31: UPD and APP are peer reset-entry images at the same VA and cannot be co-resident; no package field names the updater; `0x10001300` is read twice in UPD and zero times in APP, with no writer in either; straps are read-only | T-042 §3 (item 31 narrowed/validated) | An external predecessor (BootROM/first stage/U-Boot) not present in `FPUPDATE.DAT` | The selector artifact or a primary behavioral selector edge | No — absent artifact |
| C2 | A stage survives a corrupt main and can restore it | C | **UNKNOWN** | T-041 §2/§8; `research/recovery/cold-recovery-surface.md` §§4–5 | None specific | Persistent stage inventory, restore dependencies, a validated restore procedure | mtd0–mtd3 contents (RSV header, U-Boot env, U-Boot) + BootROM behavior | No |
| C3 | A vendor `SP-Boot` fallback stage exists in the iCatch family and is entered on main-load failure | C (family) | **PROVISIONAL** (family-only; not X half) | `research/protocol/external-v50-family-boot-evidence.md` §4 (S2, iCatch V37M: `FW1 incomplete` / `FW2 size fail` / `loadFw fail` / `Entering SP-Boot` at 3.3 V 115200 8N1; `SPBoot>` commands incl. `uartld`, `usbld`, `j`) | None — external sibling source, DETECTED/PROVISIONAL | A V50A boot ROM that behaves like V37M's; a serial or USB entry | X-half primary evidence of the same stage | No |
| C4 | Any cold-recovery lever exists inside the shipping Linux subsystem | C | **FALSIFIED** | `research/recovery/cold-recovery-surface.md` §3: OpenWrt `sysupgrade` inactive (no `spca6500` case), iCatch kernel swap warm, `.RECOVERY` staging warm, reference BSP updater warm; no `fw_env.config`/`fw_printenv`/`fw_setenv`; `/boot` empty | T-075 (rootfs extraction/provenance); the cold-lever conclusion is a bounded filesystem inspection, not a separate validator PASS | A booted Linux | None — the negative is the finding | No |
| C5 | A verified full NAND readback could supply the earlier-stage artifact and a restore baseline | C | **UNKNOWN** | `research/recovery/nand-dump-plan.md` §§2–5: documented Linux mtd map is ~127.4 MiB of a 512 MiB chip; ~385 MiB outside it; full raw + OOB needed | None — plan only | A read-only acquisition method and a separately validated restore procedure | The dump itself; a restore procedure that works without intact main | No — acquisition, not analysis |
| C6 | A normal boot log can prove broken-main independence | C | **FALSIFIED** (as an inference) | `findings/hypotheses.md` H13: "an ordinary successful boot log alone would not demonstrate corrupt-main independence"; §8.1 below | None — logical scope | A failure-path experiment (prohibited) or earlier-stage artifact | — | — |

### 4.2 The first missing edge, stated precisely

The package contains **two peer reset-entry images linked at the same VA**. They cannot be co-resident at `0x40000000`. Neither contains a transfer into the other. The package names HDR1, HDR2, the main app, `firstburn`, HDR3 and DRAMPAR3V; **no slot names the updater**, and no field carries its load/entry address. The updater's boot decision reads `0x10001300` twice with opposite polarity, but **neither image writes it**. Straps and the path fragment are read-only. Therefore the artifacts **require an external predecessor** but do not contain it.

That is why C1 is the first missing edge, not "another function". A better decompilation of the updater cannot answer what selects the updater. A normal boot log can show a stage exists; it cannot show that the stage is entered when main validation fails.

### 4.3 Sibling evidence is a lead, not an X-half fact

`SP-Boot` is documented on an iCatch **V37M**, at **3.3 V / 115200 8N1**, with `uartld` loading to `0x3f000000`. The address coincidence with the X half's `0x3F000000` boot window is interesting but not probative. The V37M is a different SoC and board; the X half's `V50A` marking does not establish the same boot ROM, the same console, the same voltage, or the same recovery policy. The V55 secure-boot report is a further reason not to assume an unauthenticated load-and-jump path on V50A. Grade C3 remains **PROVISIONAL family-only**.

## 5. H12 assessment

**H12 — UNKNOWN.** Not FALSIFIED; not PROVISIONAL-upgraded.

What is established:

- Two independent **static** execution mechanisms exist: updater card file → heap → stub → DMA → `blx`; main-app USB receive → `pispBuf` → stub → DMA → `blx`.
- Both have **byte ingress**, not merely pointer-value ingress: the card path reads file bytes into `bufB`; the USB path copies controller bytes into a host-chosen `pispBuf`.
- The updater's plain-file side effects are read-only within the T-080 scope; the USB boot route has no persistent-write operation in its traced windows.
- The USB completion ordering is real for the type-10 path, and `idx==0` is entailed by the loader running.

What is missing, and why the answer is still UNKNOWN:

1. **Operational reachability of the card path.** The updater must be selected and the console must deliver a command. Both are UNKNOWN. This is a class-B gap, not a class-A gap.
2. **Delivery on the USB path.** The host's bytes reaching `pispBuf` on a real X half is UNKNOWN; only the device-side drain is proven.
3. **Executability.** No CP15 setup on the card path, and no CPU0 PRRR/NMRR writer on the USB path, means the effective attributes of the destination are not established. `XN=0` in a descriptor is not a proof of executable memory when TEX/PRRR/NMRR/cacheability are unresolved.
4. **Independence.** The USB route is **FALSIFIED** as usable without the main application. The card route's independence is **UNKNOWN** because the selector is absent.

A "RAM-only" claim requires all four to hold. None of the missing links is closed by more static reading of the same two slices; the T-056 STOP decision (after T-054/T-055) and the T-073/T-077/T-080/T-082 residual lists are consistent on this point.

## 6. H13 assessment

**H13 — UNKNOWN.** Not PROVISIONAL.

H13 requires three distinct things, often conflated:

1. **A recovery-capable stage exists** (a bootloader/ISP/recovery mode). Family evidence suggests `SP-Boot`; X-half evidence does not establish it.
2. **That stage is entered without a working installed main.** This is the pre-main selector edge. It is absent. The updater's own gate state is not written by either supplied image.
3. **A restore procedure exists and is validated.** A read-only NAND image is a candidate baseline, not a restore procedure. No write-back path has been validated, and deliberately corrupting main to test is prohibited.

Linux userspace offers modification surfaces (unsigned update paths) but no cold-recovery path. The `sysupgrade` path is inactive for `spca6500`; the other paths presume a booted device; there is no U-Boot-environment tooling in the rootfs. C4 is therefore **FALSIFIED** as cold recovery, not "unknown".

## 7. Static-analysis stop condition

The following residual static questions are real but do **not** decide H12 or H13:

| Residual | Why it is not decisive | Decision value |
|---|---|---|
| `vfsLseek` inner prototype `0x4004B62C` | Upgrades S4 only; a wrong offset already aborts before execution | Low |
| USB personality source `[r5+8]` / who calls `0x405234C8` | Narrows attribution; a mid-session change stalls, not early-copies | Low |
| `0x40E38074` init-gate lifecycle | Would upgrade "given init" to "at boot"; the loader already entails init ran | Low |
| `0x00000B34` target | Outside the image; called before `blx r4`, does not redirect the file-byte transfer | Low |
| rawc ops 4/5/0x17 semantics | Off-path for plain files; relevant only to the `:MB_RAWC`/`:DEF_RAWC` routes | Low–medium |
| HDR1 `+0x74..+0x80`, `firstburn` value 4, trailer | Metadata semantics; could bound partition/overlap hypotheses, not the selector | Low |
| NAND `BLX` gadget `[r5,#0x2c]` | A write inside a read-named primitive is a residual hazard; no positive write path found | Low–medium |

**Stop condition.** Do not delegate another function-level trace on these two slices for H12/H13 unless it is tied to a **specific** missing edge above and has a falsifiable outcome that changes a grade. The next evidence that can change the H12/H13 answer is an earlier-stage artifact, a grounded hardware observation, or a real host/device exchange — each separately approved.

## 8. Deliverable D — evidence-acquisition options compared

This is the comparison the T-086 brief asks for. It is planning only; none of these options is authorized by this document.

| Option | Information gain | Inconclusive risk | Physical risk | Dependencies | Could it establish **independent recovery**? |
|---|---|---|---|---|---|
| **A. Passive UART / early-boot observation** | **Medium**, if a target exists: stage order, boot banner, selector/failure text, possible prompt; the only option that observes *this* device's boot behavior without modifying it | **High**: no photograph-grounded pad assignment (T-085); logic level and baud UNKNOWN; boot stage may print nothing; a healthy boot may not exercise the failure path; "no output" is ambiguous between no UART, wrong pad, wrong level, wrong baud, and no boot output | **Medium–high**: opening the camera, attaching to unknown pads, ground-loop/short/ESD risk; a "passive" tap is not electrically invisible | T-085 hardware ID → static pin-mux target → electrical map → owner approval → equipment and a qualified operator | **No.** At best it shows a pre-main stage/prompt on a healthy boot. It cannot show survival of a corrupt main, persistence, or a restore procedure. |
| **B. Earlier-stage artifact acquisition** | **High** in principle: BootROM/first-stage/U-Boot/NAND partitions could contain the selector, recovery stage, partition table and persistent stages; the only category that can *directly* answer "what selects the updater" | **Medium**: the artifact may not exist publicly; it may be encrypted/unsigned-unavailable; a NAND dump may not include the boot ROM; analysis may still not yield a validated restore | **Low** if owner-supplied file (zero device risk); **high** if chip-off NAND (desoldering, pad damage, ESD) | Owner-supplied artifact or approved read-only NAND acquisition; extraction approval; static analysis; for chip-off, a professional | **Potentially yes**, but only if it contains the selector **and** a restore path that works without main, and only after independent validation. The artifact alone is not recovery. |
| **C. Read-only metadata analysis** | **Low–medium**: package-side boot/partition metadata, HDR1 fields, `firstburn`, trailer, block geometry; can bound whether 0x76 writes and boot reads can overlap, and can eliminate some partition hypotheses | **Low** for the facts; **high** for relevance — it cannot reveal the selector or a recovery stage | **None** (existing approved artifacts, offline) | Existing package and reports only; no new extraction, no device | **No.** It can bound/eliminate hypotheses and inform a later artifact request, but it cannot establish an entry or a restore path. |

### 8.1 Why a normal boot log cannot prove broken-main independence

This is the central skepticism, and it should be stated before any capture is planned:

- A log from a **healthy** camera observes the **success path**. It can show that a stage exists and prints before the main application. It cannot show that the same stage is entered when main validation fails.
- A prompt printed during a healthy boot may be **main-application code**, a **pre-main stage**, or a **stage entered after main handoff**. Print order alone does not distinguish these.
- A normal log cannot show that a stage **survives** a corrupt main, that it can **restore** anything, or that its command interface is safe to use.
- The only direct tests available to this project are (i) a controlled failure-path experiment — **prohibited**, because it risks an unrecoverable device — or (ii) an earlier-stage artifact that contains the selector and the recovery logic.
- Therefore a capture can **raise or lower** the plausibility of a pre-main stage; it cannot promote H13. Any wording that treats "we saw `SP-Boot`-like text on a healthy boot" as "cold recovery exists" is an over-read.

## 9. Bottom line (H12 / H13)

**H12 — UNKNOWN.** The static mechanisms are real and, in places, instruction-complete. The end-to-end claim is not: card-path reachability, USB byte delivery, destination executability and independence from the installed main each remain unresolved, and the USB route is FALSIFIED as usable without main. No static trace of the same two slices closes those gaps.

**H13 — UNKNOWN.** The first missing edge is the pre-main selector. The package requires an external predecessor but does not contain it; the updater's gate state is not written by either image. A sibling `SP-Boot` is PROVISIONAL family-only; Linux userspace levers are FALSIFIED as cold recovery. No stage is demonstrated to survive a corrupt main, and no restore procedure is validated.

**Static analysis is at diminishing returns.** The Deliverable-D comparison does not change either grade: Option A (passive UART) can at most inform the boot-stage picture on a healthy device; Option B (earlier-stage artifact) is the only option that could directly contain the selector logic; Option C (read-only metadata) can only bound or eliminate hypotheses. None is authorized by this document.

## 10. Provenance and reproduction

- The two slice hashes above were re-verified by the source tasks and their validators; this document did not re-open the binaries.
- Every address is a VA on the **PROVISIONAL** `VA = 0x40000000 + slice_offset` mapping; no physical address is claimed.
- The validators named in the tables are the independent reports, not the original investigators: T-073 (T-072), T-080 (T-079), T-071 (T-070), T-077 (T-076), T-082 (T-081). T-067 is a sealed host-side validation of the sibling FRM package; it is not an X-half device validation.
- No Notion record, `findings/*`, task board, prior report, or T-085 was edited by this task.
