# RAM-execution route selection — USB vs SD (X half 2.00)

**Task:** T-097 (documentation only). **Date:** 2026-11-14.
**Status:** decision memo. No new disassembly, no emulation, no device or USB interaction, no payload
design, no extraction, no REA, no legacy playground, no `findings/*`, task-board or Notion writes.
Every instruction fact below is quoted from a source report inside that report's own scope; nothing
was re-disassembled for this document, and the one composition that goes beyond quotation is marked
as derived where it appears (§A8, §B.1). Where reports disagree, the validator **T-095** governs.

**Approval boundary.** Nothing in this document authorizes physical interaction with a camera, a USB
exchange, a card write for on-device use, an extraction, or a firmware/media/NAND write. Section D
describes *future* stages; none of Gates 2–4 is authorized here, and Gate 5 is out of scope.

## 0. Sources, with scopes retained exactly

| Tag | Path | Commit / state |
|---|---|---|
| T-092 | `research/protocol/T-092-usb-reachability.md` | `f3687e0` |
| T-093 | `research/recovery/T-093-sd-entry-feasibility.md` | `5e525ae` |
| T-094 | `research/protocol/T-094-runtime-execution-requirements.md` | `a807948` |
| **T-095** | `research/validation/T-095.md` — independent validator, **governs all narrowings/corrections** | working tree at T-097 time (untracked); lead to link the commit |
| T-086 | `research/decisions/h12-h13-evidence-state-2026-11-13.md` | `d0a05ef` |
| T-091 | `research/decisions/console-and-boot-observation-decision.md` | `4e7563c` |
| lineage | USB receive/completion T-070/T-071, T-076/T-077, T-081/T-082; host FRM T-067/T-068; SD chain T-072/T-073, T-079/T-080; calibration write hazard Finding #39 lineage (T-061/T-062), cited here via T-092/T-095 | as cited there |

**Grades.** CONFIRMED / PROVISIONAL / UNKNOWN / FALSIFIED, per `AGENTS.md`. T-092's own grades map as
VXB (validated from X half bytes, instruction level, this slice) → CONFIRMED (scoped); VHA (validated
from a host artifact only) → CONFIRMED-as-host-artifact; SC (structurally compatible) → PROVISIONAL;
CONTRA → FALSIFIED. "CONFIRMED (scoped)" never means a universal negative.

**Address convention.** `VA = 0x40000000 + slice_offset` is the **PROVISIONAL** link mapping used by
every source report. UPD container absolute = `0x200 + offset`; APP = `0x8FE3D20 + offset`. Slices:
UPD 666,112 B `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`; APP 14,910,464 B
`80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`. All ranges `[start, end)`,
end-exclusive. No physical, MMU or cacheability claim is implied by a VA.

**Validator corrections applied throughout** (T-092/T-093 text is *not* cited where T-095 corrects it):

1. `0x40517B1C` has **0** direct `B`/`BL` callers and 0 data words; `0x404D5C54` targets `0x405173E4`.
   It is a 36-entry `ldrls pc` dispatcher whose invoker is indirect/unresolved. T-092 §7's "1
   (`0x404D5C54`)" is retired.
2. `0x10001300` *is* written in-image, by both images, after stub execution: APP `0x40000228 :=
   0x12345678`, UPD `0x40000240 := 0x88888888` (conditional), both via `MOV+ORR` base synthesis.
   "Written by neither image" is FALSIFIED. The cold-boot value remains UNKNOWN.
3. T-093's suite prints 32 assertions, not 33.
4. Every "only/never" inherited from T-092/T-093 carries its scope: depth-1 direct-call census
   (T-092; depth-2 over-approximation for four sites) and direct `B`/`BL`/`BLX`-imm in one slice
   (T-093).

**One structural point that governs the whole memo.** "SD" is not one route. It splits into
**SD-console** (operator types `boot <file>`, read-only-scoped, console-dependent) and **SD-auto**
(the updater's own reset-reachable caller of the same implementation, console-free, strap- and
gate-dependent, default branch = flash). They share every edge after the call site but have opposite
profiles on access, mandatory writes and destination choice. Graded separately below.

---

## A. Side-by-side

| # | Dimension | **USB** — APP vendor `0xFD` loader | **SD-auto** — UPD automatic card file | **SD-console** — UPD typed `boot <file>` |
|---|---|---|---|---|
| A1 | Externally accessible interface | **Live protocol interface.** The camera's external USB-C port plus a host; enumeration, control and bulk transfers are available in principle. Provenance: a **product-level** feature (CONFIRMED as an external interface of the device), **not** documented in-repo — `hardware/fcc-notes.md` annotates only an "SD card interface board" among interfaces and no port. That the port is bound to the APP's device stack is **PROVISIONAL** (no board/wiring evidence in-repo). | **File-drop interface only.** SD slot, card written on a PC beforehand; no conversation with the device. SD interface board is a CONFIRMED assembly (`hardware/fcc-notes.md` §4). The route's real interface is *the updater being resident*, which is not an interface. | **None accessible.** Console is UART stream channel 0 at `0x100009xx` (CONFIRMED, T-087/T-089). No pad identified (T-085); console pin-mux **absent** from both images (scoped absence, T-089 Claim 6). `UNKNOWN` pad = no route. |
| A2 | Required firmware stage | **Installed main application, running, USB initialised.** `0x401E024C` creates the USBCONTROL/USBTARGET/USBMSDC tasks and queues; the state machine `0x401E1280` is APP code. **FALSIFIED** as usable without the main application (T-086 U8, validated T-071/T-077). | **Updater executing at `0x40000000`**, as one of two peer reset-entry images. Requires the pre-main selector. **UNKNOWN** (T-086 C1). | Updater + console attachment. **UNKNOWN** twice over (C1 and pad). |
| A3 | Host / file byte ingress | **CONFIRMED device-side, INCONCLUSIVE host-side.** 12-byte control-OUT `{dst,len,bootAddr}` stored via the EP0 drain `0x40056048` (`+0x410` count, `+0x200` bytes) — VXB. Host envelope `0xFD/0x04F7/len 0x0C`, three LE u32s, `ceil(size/256)` — CONFIRMED on a **sibling** host artifact (T-067, sealed; T-068). Host transport placement INCONCLUSIVE. | **CONFIRMED.** `vfsOpen 0x4004061C` / `vfsFileSizeGet 0x4004151C` / `vfsRead 0x4004073C`; exact size required, short read aborts **before** the helper (T-072 §3.1, T-079 §2; T-073 §2). `vfsLseek` offset UNKNOWN but its failure mode is "no execution". Filename is built from read-only straps: `D:\<8>.<3>`. | Same chain, operator-typed path. **CONFIRMED** (T-072/T-079, validated T-073/T-080). |
| A4 | Loading into DRAM | **CONFIRMED device-side, conditional.** `halusbBulkDataRx(dst,len)` `0x40056798`: PIO `0x10005208→[r6,r2]`, or DMA `+0x394`/`+0x398`/`+0x390`; destination = `payload[0]`, **host-chosen**. Conditional on endpoint binding and on receive-vs-state-6 ordering. | **CONFIRMED.** `bufB → [0x400A2CB8+0x10]`, len `+0x14`, descriptor `0x3F00D000+0`, into the stub's `r6`; DMA direction proven with the reversed direction tested and rejected (T-073 §4/§5). Destination = caller argument, **fixed `0x40000000`** on this path (`r1=0` → `0x4000F278 moveq`). | Same chain; destination is the **operator-supplied** address (T-072 §3/§5.2, T-094 §2). |
| A5 | Executable branch mechanism | **CONFIRMED instructions.** state 6 `0x401E1F40` → wrapper `0x401EB1EC` (D-invalidate `[buf,buf+0x800)`, DMA-install the stub, I-invalidate **the stub buffer**) → stub `0x401ED070` → `blx r3` at `0x401ED134` (`0xB34`) → special case `blx 0x40000200` at `0x401ED150` iff `dst==0x40000000` → **`blx r4` at `0x401ED154`** → `b .` (`0x401ED158`). | **CONFIRMED instructions**, same stub semantics at `0x400123DC`: installed by `0x40012358 blx r6`, then **`blx r4` at `0x400124C0`**, special case before it. Both images call the same low-VA `0xB34`. | Identical mechanism to SD-auto; the only difference is the call site that supplies `{file, addr}`. |
| A6 | Memory execution constraints | **D-cache: covered. I-cache: not covered in-image.** Per-line D-invalidate by MVA (`c7,c6,1`) over `[align64(dst), align64(dst+size))` for `size ≤ 0x60000` (CONFIRMED; sweep above that unestablished). **Zero CP15 in the stub and wrapper** (T-095 §4.2) — destination I-coherency is the unresolved `0xB34` call (UNKNOWN, shared). Destination VM attributes UNKNOWN (CPU0 PRRR/NMRR; runtime L1 table written only for entries 0 and `0x3F0`). DMA address = `VA & ~0x40000000`; 32-byte alignment in the receive routine and 64-byte in the translate helper, both only **assert-shaped** (`bkpt`, then the same epilogue). Entry: Thumb/ARM from `dst[0]`; **no argument registers survive** the `0xB34` call; IRQ re-enabled; **no return** (`b .`). | Same constraints, plus: **no MMU/attribute setup anywhere on the boot ranges** (zero MCR/MRC; only the stub-buffer I-invalidate `0x400007C0`, T-073 §8). Destination is the running image itself, so the copy overwrites vectors, handlers and the special-case callee before the branch. | Same constraints; operator address unvalidated (H8-class MMIO destination is accepted). |
| A7 | Mandatory persistent writes | **None demonstrated** on the `0x4F1`/`0x4F7` chain (bounded, T-070 §9 / T-071 §7). Personality selection is **not** a write on the non-calibration paths: `usbt`, `usbms`, UI `0x7000` (`0x405C88C4`) and `UIMode_CameraStart`'s mode-4 block have **0** save-helper calls at depth-1 and **0** at depth-2 (T-095 §2.2 PASS). `clbt`, the `Deb_System` sibling case and calibration **do** write COLDDATA (Finding #39 lineage; calibration's save is depth ≥ 3 via `0x405DAA2C→0x40518C10→0x40125E4C`, T-095 §2.2) — avoidable by path choice, not mandatory. | **NOT SAFE BY DEFAULT.** With `byte[0x100040C1]==0` the built extension is `brn` and the automatic fork takes **ISP flash** (`0x40001048 → 0x4000FC70 → 0x400172AC → update engine`, persistence PROVISIONAL / attempt certain). A non-`brn` strap extension diverts to the read-only boot branch. The media/registry init block (`0x4001AAAC`, `0x4001B4E4`, `0x4001B744` at `0x40000C70`) has **UNKNOWN** write semantics. | **None required** — CONFIRMED (scoped) per T-080 §9's four limitations (latent `vfsClose` flush, one unresolved NAND `BLX`, registry-bypass `dev==0`, invalid strap class). The cleanest mandatory-write profile of the three. |
| A8 | Residual persistent-state risk | **Non-zero, partly bounded.** (i) `0x10001300 := 0x12345678` (APP `0x40000228`) fires on the special case **only if stock bytes execute at `0x40000200`** — mechanically that means a loaded image shorter than `0x204` bytes, and, for a longer image, only if destination I-cache coherency fails (see the note under B.1; derived). Survival across reset UNKNOWN; T-095 §7 confirms it *strengthens* the later `.brn` hazard rather than enabling anything. (ii) DMA into an MMIO aperture is **accepted** by the assert-shaped check (H8) — no evidence the engine can reach one. (iii) Same block writes `0x10005104 := 0x30`, `0x10000020/21 := 0x1F` (SoC regs, survival UNKNOWN). (iv) image/vector overwrite at `dst` (volatile but fatal). (v) stub self-overwrite if `dst` aliases the 0x10000 stub buffer (H2; buffer address UNKNOWN — allocator config outside the slice). (vi) the D-invalidate discards dirty lines at `dst` **before** the DMA even starts. | **Highest.** (i) the same gate write, and here the special case is **unavoidable** because the caller fixes `dst=0x40000000` → UPD `0x40000240 := 0x88888888` under the same "stock bytes at `0x200`" condition; (ii) `.brn` ISP flash attempt by default; (iii) init block UNKNOWN; (iv) whole-image destructive by construction; (v) H2/H4/H6 collateral for a mis-sized file. | **Lowest of the three.** Gate write avoidable by choosing an address ≠ `0x40000000`; no flash op on the boot path; the same volatile collateral catalogue remains, plus the unvalidated operator address. |
| A9 | Runtime preconditions | APP running; USB init entry not gated by `byte[0x40E38074]` (T-082: gated → lifecycle UNKNOWN); **personality index 0** (mode 4) selected by a **non-writing** path — only `0x405C88C4` has a verified single direct caller (`0x404D5C78`, mode word `&0xF000 == 0x7000`); `UIMode_CameraStart`'s condition is PROV (bit identity UNK, invoker now unresolved, T-095 §2.2); state byte 2 at arming; `bRequest 0x70` ran so `+0x20` is non-NULL; busy byte `[0x40FD0D4C] ≠ 1`; controller initialised; host's endpoint == the drained channel. | Updater at `0x40000000`; `[0x10001300] ≠ 0`; strap extension ≠ `brn`; a file matching `D:\<8>.<3>` exists; media strap valid and registry initialised (T-080 limitations 3–4: invalid strap ⇒ `dev==0` ⇒ fault/garbage, not a clean crash). | Updater at `0x40000000`; a working console on an identified pad; operator present. |
| A10 | Recovery dependency | **None available.** Needs a working main; **FALSIFIED** as independent of it. No cold-recovery value at all. | Needs the pre-main selector the package does not contain; nothing here survives a corrupt main by itself. | Same, plus console access. |
| A11 | First unresolved edge | **Bulk-OUT endpoint binding** (T-092 §5; T-095 §2.4 PASS on "no endpoint is programmed"). Second: receive-vs-state-6 **ordering**. Third: destination **I-coherency** (`0xB34`) and executability. | **Pre-main selection + `[0x10001300]` value + strap bytes** — three inputs, none in the package. | **Console pad** (hardware), then the same pre-main selection. |
| A12 | Smallest decisive next experiment | **Offline, zero device risk:** resolve the personality-4 endpoint set from `0x401E06CC` (callback registration) + `0x401DFE4C`/`0x401DFE88` (core init) + the descriptor blobs `USBUVC15.BIN`/`USBHIDE.TXT`, and state which endpoint number/direction `0x40056798` drains (T-092 §9's named step; untouched by T-095). | **One runtime read** of `[0x10001300]`, `[0x100040B9,0x100040C1)` and `[0x100040C1,0x100040C4)` at updater entry (T-093 §7) — but no observation channel exists (A1). Offline proxy: the invoker of the `[0x400A3A6C+0xC]` boot-record callback (`0x40000888`), the only console-free ingress **not** gated by `0x10001300`. | None without physical console access. |

### A.1 The rows that carry the decision

**A3 + A11 — the USB route's weakness is at its outer edge, not inside the device.** Everything from
the setup packet to `blx` is instruction-complete; the single link with no in-slice evidence is the
attribution of the host's bulk bytes to the channel that `0x40056798` drains. T-095 verified the
negative form (Rx takes only `(r0=dst, r1=len)`, stores only `0x10`/counts/addresses/`len−1`, programs
no endpoint number) and left the positive form (which endpoint *is* bound) open. That distinction is
what makes A12's offline item worth a task: it was never attempted, only bounded.

**A2 + A10 — the USB route's structural weakness.** It lives in the installed application. It is not a
recovery route and it cannot be one: the tasks that carry the state machine are created by APP init.

**A5 + A8 — the destinations are not symmetric.** USB's destination is host-chosen, so the special-case
gate write and the self-overwrite are **avoidable by address selection**. SD-auto's destination is
fixed at `0x40000000` by its caller, so both are **unavoidable**, and its default branch is a flash
attempt. This asymmetry is independent of which route is easier to reach, and it is the strongest
argument that any first execution demonstration should not be attempted on SD-auto.

**A6 — one shared edge.** Destination instruction-cache coherency is the unresolved `0xB34(dst,size)`
call, invoked identically by both images, resolving to a **data** word under the in-slice legacy
descriptor. It is therefore not a tie-breaker between routes; it is a precondition both inherit.

**A9 — a reachability edge that T-095 quietly weakened.** After the `0x40517B1C` xref correction, the
only non-calibration mode-4 site with a **verified direct caller** is `0x405C88C4` (UI mode `0x7000`).
"Cable attach selects mode 4" rests on `UIMode_CameraStart`, whose condition bit is UNK and whose
invoker is now unresolved. USB reachability by *passive* means is therefore PROVISIONAL-hopeful, not
established — and that is testable by observation (Section D, Gate 2), which is why that gate is worth
proposing.

---

## B. Critical path to a **first demonstrated non-persistent execution**

Markers: **[C]** instruction-level in the named slice, scoped · **[P]** structurally consistent, not
demonstrated · **[U]** named link with no evidence in the supplied artifacts · **[F]** positively
contradicted. "Non-persistent" here means *no storage write is required by the chain*; it does not mean
"harmless" (A8).

### B.1 USB (APP vendor loader)

| # | Link | Marker | Evidence / gap |
|---|---|---|---|
| U-P1 | Stock camera boots and the APP runs | **[C]** | Normal operation; not a research step. |
| U-P2 | USB init runs (tasks/queues created, idx-0 slot registered) | **[C]** given entry; **[U]** entry gate | `0x401E024C`; slot-0 registration unconditional *given* init (T-082); init entry gated by `byte[0x40E38074]`. |
| U-P3 | Personality 4 (index 0) selected by a **non-writing** path | **[P]** | Only `0x405C88C4` has a verified caller; cable-conditional `0x40517B1C` is UNK-bit and unresolved-invoker (T-095 §2.2). |
| U-P4 | Host enumerates and the device parses 8-byte setup packets | **[C]** device side | state-2 parser `0x401E12C0–0x401E1374`; arming `bit7==0 && wLength!=0 → state 3`. |
| U-P5 | `bRequest 0x70` allocates `+0x20` (0x10000) and returns the buffer address | **[C]** device; **[U]** that the host uses it | `0x401E1548` handler; IN-direction plumbing of the op=1 descriptor untraced. |
| U-P6 | `0xFD`/`0x4F7` control-OUT delivers `{dst,len,bootAddr}` | **[C]** device drain; **[U]** host control-data placement | `0x40056048` (`+0x410`/`+0x200`); T-067 placement INCONCLUSIVE. |
| U-P7 | Host bulk-OUT `len` bytes reach `pispBuf` | **[U]** — **first missing link** | `halusbBulkDataRx` programs no endpoint number; host endpoint choice unproven (T-092 §5, T-095 §2.4). |
| U-P8 | Receive completes and the type-10 event runs state 6 | **[C]** for the type-10 path; **[P]** against a host that races | `0x401DF9CC` posts type 10 only on success; no per-transfer token; `op=3` timeout 0 then state←6 immediately. |
| U-P9 | Wrapper installs the stub and I-invalidates **the stub buffer** | **[C]** | `0x401EB1EC`; `c7,c5,1`/`c7,c5,7` over `[base,base+0x800)` only. |
| U-P10 | Stub prepares the destination: D-clean src, D-invalidate dst, DMA chunked ≤1 MiB | **[C]** | `0x4002A7BC`, `0x4002A890`, DMA at `0x401ED0DC–0x401ED118`. |
| U-P11 | Destination instruction-cache coherency before the branch | **[U]** — shared with SD | `blx 0x00000B34(dst,size)` at `0x401ED134`; zero CP15 in the stub; `0xB34` resolves to a data word in-slice (T-095 §4.2). |
| U-P12 | Destination executes | **[C]** the `blx r4`; **[U]** the mapping/`XN`/cacheability | `0x401ED154`; Thumb from `dst[0]`; no args; no return; IRQ enabled. |

**Cheapest honest first demonstration.** Because U-P11/U-P12 are unresolved, a demonstration must
choose a destination that has **never been executed since boot** (no stale lines) and **≠
`0x40000000`** (skip the special case, the gate write and the self-overwrite). That is a property of
the address and the boot history, not a proof of coherency; it converts an unknown into an accepted
risk with a stated reason. **Derived from the record, not a new claim:** whether the special case
writes the gate depends on which bytes sit at `0x40000200` when it is called — for a payload shorter
than `0x204` bytes the stock block (with its `0x40000228` writer) is what executes there; for a longer
payload, the payload's own bytes should, *if* U-P11 holds. That coupling is the reason the special-case
path should be excluded from any first experiment rather than reasoned about.

### B.2 SD-auto (updater automatic card file)

| # | Link | Marker | Evidence / gap |
|---|---|---|---|
| S-P1 | Earlier stage loads the updater at `0x40000000` | **[U]** — C1, absent artifact | Two peer images, same VA; no package field names the updater. |
| S-P2 | Reset chain reaches the boot decision | **[C]** given S-P1 | `0x400003C0` (`MRC p15,0,r0,c0,c0,5` = MPIDR) → `0x400003CC` → `0x40000434` → task `0x4000125C` → `0x40001388–0x40001390 bl 0x400009C4`. |
| S-P3 | `[0x10001300] ≠ 0` at entry | **[U]** | Read twice with opposite polarity; T-095 §3.4 supplies only *post-stub* writers. |
| S-P4 | Strap bytes yield a filename with a non-`brn` extension | **[U]** | `[0x100040B9,0x100040C1)` (8 base chars) + `[0x100040C1,0x100040C4)` (3 extension chars), read-only in both images; default `brn`. |
| S-P5 | Media/registry init does not itself write persistently | **[U]** | `0x4001AAAC`/`0x4001B4E4`/`0x4001B744` unaudited. |
| S-P6 | Existence test passes and the non-`brn` fork calls `0x4000F270(name, 0)` | **[C]** instruction; **[U]** input | `0x40000FEC bl 0x40041728`; `0x4000107C–0x40001084`. |
| S-P7 | Card boot reads the file exactly and stages it | **[C]** | `vfsOpen`/`Size`/`Read`; short read aborts; `bufB → +0x10`; descriptor `0x3F00D000`. |
| S-P8 | Stub DMAs to `0x40000000` and takes the special case | **[C]** — and unavoidable | `r1=0` → `moveq 0x40000000`; overwrite precedes the special case. |
| S-P9 | Destination executes | **[C]** the `blx`; **[U]** coherency/attributes; **plus** the flash-branch risk if the strap extension is `brn` | `0x400124C0`; shared `0xB34`; default branch is ISP. |

### B.3 SD-console

S-P1 + a console on an identified pad + operator input, then S-P6'–S-P9 with an operator-chosen
address. The chain behind the call site is the best-supported execution chain in the record; the
**entry** is the least supported, because the interface itself does not exist in any identified form.

### B.4 The edge both routes inherit

Destination I-coherence (`0xB34`) and destination VM attributes. Neither is a branch, a table or a
string — both are runtime state supplied outside the two slices. **No route reaches a defensible
first execution without either resolving them or explicitly accepting them for a chosen address.**

---

## C. The ten questions

**C1. Which route is closest to operational RAM-only execution?**
**USB**, on chain completeness plus interface reality: it is the only route whose external interface
is a live, host-drivable protocol, its device-side chain is instruction-complete from setup packet to
`blx`, a host-side serializer for the exact envelope already exists in a sibling artifact, and its
destination is host-chosen. "Closest" is not "reachable": U-P7 and U-P11 are open, and U-P3 is weaker
after the T-095 xref correction than T-092's summary implied.

**C2. Which route has the strongest executable-byte provenance?**
**SD**, and this is the reason the SD track is not simply inferior. Its in-image provenance is
validated in both directions: exact-size read with a short-read abort *before* the helper, a traced
value flow `bufB → +0x10 → desc+0 → stub r6`, and a DMA direction proven against a tested-and-rejected
reversed alternative (T-073 §4/§5). USB's *command* provenance is strong (a sealed sibling host
artifact issues exactly `0xFD/0x04F7/0x0C` with three u32s), but a command is not a byte payload, and
the payload's attribution is exactly the unproven link. Stated precisely: **SD can say "the bytes
executed are the bytes in the file"; USB cannot yet say "the bytes executed are the bytes the host
wrote".**

**C3. Which route needs fewest assumptions given existing external interfaces?**
**USB.** It needs a cable, a host and an OS USB stack — no board knowledge, no strap knowledge, no
media write, no card format, no filename the owner cannot compute. SD-auto needs four independent
runtime unknowns (S-P1, S-P3, S-P4, S-P5) before a file is even looked for. The honest qualifier: USB
minimizes **access** assumptions while adding one **stage** assumption (the installed main must be
running); SD minimizes nothing.

**C4. Which route has the lowest identified persistent-state risk?**
By route, **SD-console** (no required write, operator-chosen destination, gate write avoidable). Among
routes with an accessible interface, **USB**: no storage primitive on the path, and the one identified
gate writer is conditional on a destination value and on which bytes occupy `0x40000200`.
**SD-auto is the highest** and is the only route whose *default* behaviour is a firmware flash
attempt. If the question is restricted to "a route we could actually attempt today", the answer is USB
by default, not by merit.

**C5. First missing evidence per route.**
USB: (1) bulk-OUT endpoint binding; (2) receive-vs-state-6 ordering; (3) destination I-coherency and
attributes. SD-auto: (1) pre-main selection; (2) `[0x10001300]` value; (3) strap bytes. SD-console:
(1) a console pad.

**C6. The specific observation or test that closes each.**
USB (1): static resolution from `0x401E06CC` + `0x401DFE4C`/`0x401DFE88` + the descriptor blobs; a
falsifiable assertion of the form "endpoint N, direction OUT is bound to the channel `0x40056798`
drains", or the decisive negative "the binding is set outside the slice". USB (2): static trace of the
type-10 post against the bulk completion plus the sibling tool's own sequencing (does it wait?). USB
(3): a container-evidence search for a component below `0x10000` containing a `c7,c5,*` sequence
taking `(r0=start, r1=len)`; if absent, that absence is itself decisive and the precondition must be
accepted, not claimed. SD (1)(2): one read of the gate and strap words at updater entry, through an
already-permitted observation channel; offline proxy = the `0x40000888` callback invoker.

**C7. Risk of that test.**
Endpoint resolution: **zero device risk**; the risk is analytical (false attribution), mitigated by a
falsifiable assertion and independent re-derivation. Container search for `0xB34`: zero device risk;
risk is a false negative if the component is loaded by an earlier stage. Gate/strap read: zero device
risk **only** if it comes from an artifact; via a console it needs a pad that does not exist, and via
NAND it is a physical procedure with its own plan and approval. Passive USB capture: real, non-zero
device-side risk — a cable supplies power and a data peer, and see D/Gate 2.

**C8. Which route gets the next budget?**
**USB**, and only for Gate 1 (offline endpoint resolution) plus a separately approvable Gate 2
proposal. No new investigative budget to SD in this round; one named SD static item is retained,
unpursued, behind a trigger (C9).

**C9. Abandonment / switch trigger.**
Abandon the USB-first track if **any** of the following is established:
1. the personality-4 bulk-OUT channel is bound to a consumer that has an in-image gate, or to an
   endpoint class that mode 4 does not configure — i.e. the host cannot reach the drained channel on
   this personality;
2. no endpoint binding exists anywhere in the supplied artifacts (descriptor blobs absent, tables set
   by an earlier stage) — the static line is then exhausted and only live evidence can answer it;
3. a passive capture shows the device never presents a vendor-class interface on attach **and** no
   non-writing path to personality 4 survives re-reading — then USB reachability, not just ingress,
   is the blocker;
4. the `0xB34`/attribute gap is shown to make every available destination non-executable, or to make
   the outcome indistinguishable from a stale-code run.
On any of these, **switch** to (a) earlier-stage artifact acquisition (the only class that can answer
both C1 and S-P3/S-P4) and/or (b) the retained SD static item. Do **not** switch to a live SD-auto
attempt: its default is a flash write.

**C10. Is H13 actually required before future H12 experiments?**
**No — but accepting that carries a specific, non-trivial residual risk.** Reasoning:
1. H13 asks whether an *independent* recovery capability exists (a pre-main selector that survives a
   broken main, plus a validated restore). H12 experiments need **reversibility of their own effects**,
   which is a weaker and different property: no storage write, a known volatile footprint, and a
   reset that returns the device to stock.
2. H13's central unknown is, by construction, not answerable from the artifacts that H12 work uses.
   Making H13 a prerequisite creates a deadlock: the selector is absent from the package, and the
   observation channels that could find it are themselves gated.
3. The USB route is **FALSIFIED** as independent of the main application anyway, so no H12 experiment
   on it can produce H13 evidence. Requiring H13 first would forbid the only route with an accessible
   interface in exchange for evidence that route cannot supply.
**The residual risk being accepted:** "a reset returns the device to stock firmware" is an
**assumption about an earlier stage we do not hold**, not an evidenced property (T-094 §7; T-086 C6).
Within that assumption, a RAM-only run can still leave a device whose next reset re-enters overwritten
DRAM (vectors, handlers, page tables, exception stacks) — no cold recovery is demonstrated. And the
identified non-storage side effects (`0x10001300`, `0x10005104`, `0x10000020/21`, a possible MMIO DMA
destination) have **unknown** survival across reset; the gate word in particular is the input to the
updater's DRAM-restore decision. So: H12-before-H13 is permissible **only** with the residual-risk list
in A8 stated to the owner as accepted risk, an experiment that avoids the special-case path, and STOP
conditions that treat any unexplained persistence as a stop, not as an anomaly to retry.

---

## D. Staged future gates

**None of Gates 2–4 is authorized by this memo.** Gate 1 is offline and read-only; Gate 5 is out of
scope entirely.

**Gate 1 — offline model (zero device risk).**
1. Resolve the personality-4 endpoint set (`0x401E06CC` registration, `0x401DFE4C`/`0x401DFE88`, the
   `USBUVC15.BIN`/`USBHIDE.TXT` blobs); assert which endpoint (`n`, direction) the `0x40056798` channel
   drains, or return the decisive negative.
2. Search the already-validated container map for a component below `0x10000` and, if found, test it
   for an I-cache/BPI maintenance sequence taking `(start,len)`; if not found, record that as the
   decisive negative for `0xB34`.
3. Reconcile the enumerated endpoint set against the host artifact's expected endpoint, and write the
   result as a graded, falsifiable claim.
Exit: PASS (binding named) / FALSIFIED (binding impossible on this personality) / INCONCLUSIVE
(binding set outside the package) → C9 trigger 2.

**Gate 2 — passive observation proposals (separately approvable).** USB descriptor/connection capture
only; **no vendor commands**, no Fujifilm application on the capture host, no filesystem automount.
Full scope, hazards and STOP conditions: `research/decisions/future-usb-experiment-approval-proposal.md`.
Purpose is narrow and honest: enumerate which personality the device presents on attach and which
endpoints exist, thereby testing the PROV/UNK reachability claims in A9 — not to reach the loader.

**Gate 3 — non-mutating communication validation: NOT AVAILABLE for this family.** Assessed rather
than assumed: every in-family vendor request mutates something. Arming sets the state byte 2→3 for any
`bit7==0 && wLength≠0` request, and nothing resets it (9× `#2`, 1× `#3`, 1× `#6`, no reset after 6);
`0x70` allocates and zero-fills; `0x4F3` zero-fills 0x3E00 bytes at `0x3F000200`; `0x4F1`/`0x4F7`
program the handoff and set state 6. An out-of-range index is not a safe probe either, because it still
passes through arming. Therefore the only genuinely non-mutating communication is **standard USB
enumeration**, which is Gate 2 and does not exercise the loader at all. Consequence: there is no
"harmless probe" step; the next step after Gate 2 is Gate 4 or nothing.

**Gate 4 — RAM-execution PoC (would require its own owner approval and a written procedure).** Must
satisfy all eight criteria, each with evidence, before any transmission:
1. **Byte provenance** — how the bytes left the host and how they are attributed to the drained
   channel (Gate 1 result + a capture that shows the transfer);
2. **Bounded destination** — an explicit address, never executed since boot, ≠ `0x40000000`, sized to
   the known-free region, with the allocator/heap question (H2/H7) answered rather than assumed;
3. **No required flash writes** — path selection that avoids `clbt`/`Deb_System`/calibration, and an
   explicit statement that no storage primitive exists on the chosen chain;
4. **Processor and cache state** — IRQ status at entry, mode, ARM/Thumb, the `0xB34` acceptance, and
   what "coherent enough" is being assumed and why;
5. **Observable result** — a host-visible or camera-visible effect that distinguishes "payload ran"
   from "device hung" from "nothing arrived" (the three must not be confusable);
6. **Failure detection** — what a stall, a re-enumeration, an error response or silence each mean;
7. **Reset expectations** — stated as assumption + expected behaviour + what would falsify it;
8. **Residual risks** — the A8 list, item by item, marked accepted or mitigated.

**Gate 5 — replacement firmware.** Out of scope. Nothing in this memo, and nothing in the validated
record, supports a persistent-replacement step.

---

## E. Opportunistic recovery assessment (brief)

- **Any independent-recovery reveal? No.** Neither route introduces a pre-main selector. The USB route
  is FALSIFIED as usable without the main application (A2/A10). SD-auto lives *inside* the updater,
  which itself needs the absent selector. Nothing here changes H13's grade.
- **A protected first stage? No.** No in-package artifact demonstrates an immutable or verified stage;
  the two images are peers at one VA and neither transfers into the other.
- **Restore-after-failed-volatile-run evidence? None.** T-094 §7: the image carries its own reset and
  vector table, and a CPU-only reset re-enters DRAM bytes a run may have overwritten; "power-on
  reloads stock from flash" is an assumption about an earlier stage. T-086 C6 already falsified the
  inference "a normal boot log proves broken-main independence".
- **Permanent-damage vectors from supposedly non-persistent experiments** (T-094 class iv, with the
  T-095 correction applied): vector-table and image overwrite (H1) — the shipped IRQ slot is inside the
  window for `size ≥ 0x20`; page table (H4), exception stacks (H6), handoff block (H5), staging (H3);
  **stub self-overwrite mid-copy** (H2); **DMA into an MMIO aperture** (H8, accepted by an
  assert-shaped check, engine capability unevidenced); **the computed gate writers** — APP `0x40000228
  := 0x12345678` and UPD `0x40000240 := 0x88888888` — which T-095 showed exist in **both** images, so
  the gate is not a hypothetical host-chosen MMIO write but ordinary code that runs on the
  special-case path; unbounded `size` with 32-bit wraparound (H10); and the pre-DMA D-invalidate
  discarding dirty data of an aliased destination. Repeated caveat: the assert path logs and `bkpt`s
  and then performs the same translation, and `bkpt` routing is UNKNOWN, so these are hazards, not
  demonstrated rejections.

---

## F. Recommendation

**`DUAL-TRACK`, USB-primary — with exactly one bounded offline item funded now, one retained SD static
item, and one separately approvable passive-observation proposal.**

Not `USB-FIRST` alone, because the SD track owns the strongest byte-provenance chain (C2) and, in its
console variant, the cleanest mandatory-write profile (A7), and discarding it would discard the only part of the record that
says "these exact bytes, at a known address". Not `NEW EVIDENCE REQUIRED`, because the two tracks'
blockers are of different kinds: USB's first edge is a **positive question about artifacts we hold**
(three named tables/blobs, never searched for this), whereas SD's first edge is a **missing artifact**
(BootROM/first stage). A blocker that can be attacked with existing bytes deserves one task; a blocker
that cannot deserves no task until the artifact arrives. That asymmetry, not preference, decides it.

**Funded now (Gate 1, zero device risk):** static resolution of the personality-4 bulk endpoint
binding — `0x401E06CC` callback registration, `0x401DFE4C`/`0x401DFE88` core init, descriptor blobs —
plus the container search that would identify `0x00000B34`. Deliverable: a graded, falsifiable
statement of endpoint number/direction, or a decisive negative that fires C9 trigger 1 or 2.

**Retained, not funded, behind the trigger:** the invoker of the `0x40000888` boot-record callback —
the only console-free SD ingress not gated by `[0x10001300]`. It becomes the SD track's first task iff
C9 fires.

**Separately approvable, not authorized here:** the Gate-2 passive USB observation in
`future-usb-experiment-approval-proposal.md`. Its value is to test A9's reachability claim; its risk is
that a cable is not passive.

**Explicitly not recommended:** any attempt at SD-auto (default = flash write, fixed destination), any
console-dependent plan (no pad), any "harmless vendor probe" (Gate 3 does not exist), and any
experiment whose reversibility rests on the unproven assumption that reset reloads stock firmware —
unless the owner accepts that residual risk in writing.

---

## G. Self-check, limitations, reproduction

**Pre-handoff checks.** (1) Bytes/operands and ranges: every address above is quoted from a source
report that asserted it as a raw LE word; no word was re-decoded for this memo. (2) Branch targets and
CFG: the two `blx` entry sites (`0x401ED154`, `0x400124C0`) and both `0xB34` call sites are quoted with
the validator's recomputation; the special-case ordering (overwrite **then** check) is T-094 §4.1/T-072
§5.2. (3) Source→destination flow: `payload[0]`/`+0x2C` (USB) and `bufB → +0x10 → desc+0 → r6` (SD) are
taken from validated value-flow proofs; the runtime pointer gaps (host endpoint, `pbaseBuf` runtime
attributes, allocator address) are marked UNKNOWN, not filled. (4) Credible alternative interpretation:
the strongest one is "the drained bulk window is fed by EP0 or an internal producer, and the host's
bulk OUT lands in a *different* FIFO than the one `0x40056798` drains" — it is not excluded by any
byte in the record, and it is precisely what Gate 1 tests. (5) Labels: every "no/only"
above carries its search scope; nothing here is a universal negative, and no PASS is claimed for any
end-to-end chain.

**Alternative interpretation considered and not excluded (route level).** "The mode-4 UI entries 6–12
are calibration-tree code, and the only real UI path is `0x7000`." If so, USB reachability requires a
specific UI mode that may need a card or a service action, and the passive capture will show a
non-vendor personality — which is a *useful* result (C9 trigger 3), not a failed experiment.

**Limitations.** No physical, MMU or cacheability claim; the `0x40000000` link mapping is PROVISIONAL.
Function windows are `push{..,lr}`-bounded heuristics in the sources. Indirect dispatch, Thumb,
register-computed targets and out-of-slice stages are blind spots in every census quoted here. The
"special case depends on which bytes are at `0x40000200`" composition in A8/B.1 is derived for risk
statement only; it has not been validated as a claim and should not be promoted.

**Provenance / reproduction.** Slice hashes as in §0. Source harnesses: `t092_verify.py` (204),
`t093_tests.py` (32 printed), `t094_runtime.py` (222), `tests/t095-validate.py` (350). This memo added
no code and ran no analysis; it is a consolidation of those reports.

**Single best next experiment.** Gate 1, item 1 — the endpoint binding. It is the only open link that
(a) is on the externally accessible route, (b) can be answered with bytes already in the repository,
and (c) has a pre-declared falsifier.
