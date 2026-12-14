# T-415 — the `0x4000FCAC` caller trace: a scoped negative

**Task:** T-415 (Linear `XHF-656`). **Role:** `disassembly-analyst` (continuing session).
**Date:** 2026-12-13. **Mode:** offline, read-only; descriptive mapping only — no design,
no build, no live work. No firmware bytes were committed.

**Question.** T-412's census found one held engine entry with no direct caller: the
first-stage in-memory/IPC engine entry `0x4000FCAC` (and the APP memory wrapper
`0x405ADE98`). Trace the caller through the held function-pointer/IPC tables — a
computed/indirect/IPC-mediated caller in the held bytes, or a scoped negative (no held
caller — dead code / externally driven)?

**Verdict in one line.** **Scoped negative.** In the held UPD and APP slices there is
**no** `B`/`BL`/`BLX(imm)`, aligned literal, `MOVW/MOVT`, `ADR`/PC-relative, absolute
function-pointer table entry, relative table entry, or IPC/mailbox table entry that reaches
`0x4000FCAC` (or `0x405ADE98`). The only direct edges around the wrappers are the expected
internal/card/monitor ones, none of which is a caller of the in-memory entry. The caller is
**outside the held bytes** (boot-ROM code past the held 64 KB page, an unheld loader, or a
runtime-built table). If that negative holds, the decisive remaining C1a fact is the
**unheld strap-name writer** — owner-gated options only, not this task's.

---

## 1. Provenance and tooling

| Item | Value |
|---|---|
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B, SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`; `VA = 0x40000000 + offset` |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`; same VA model |
| T-412 map | `research/disassembly/T-412-isp-reachability-map.md` (commit `6efc421`) |
| Script | `scripts/disassembly/t415_fcac_caller.py`, SHA-256 `a2707081b8f979d65e89da97a0638f819cf8b74233a9c3373d7da021f68729ac`; **15/15 checks PASS**, **10/10 byte mutants caught**; two runs byte-identical |
| Tooling | `xhalf` (hash-pinned slices); the script's own raw-word decoders (**no Capstone dependency** for any assertion) |

```sh
.venv/bin/python3 scripts/disassembly/t415_fcac_caller.py            # 15 checks, exit 0
.venv/bin/python3 scripts/disassembly/t415_fcac_caller.py --self-test # 10 mutants, exit 0
```

Ranges are end-exclusive. The UPD wrapper is `0x4000FCAC`; its callees are `0x40016C4C`,
`0x40016C68`, and the tail path `0x4000FCE8 → 0x40016E20 → 0x40016ED4 → 0x40016CAC`.

---

## 2. The censuses (UPD, unless stated)

### 2.1 Direct references — all zero

| Census | Result | Evidence |
|---|---|---|
| `B` / `BL` / `BLX(imm)` to `0x4000FCAC` / `0x4000FCAD` | **0** | whole-slice word scan; branch arithmetic recomputed |
| Aligned literal word equal to `0x4000FCAC` / `0x4000FCAD` | **0** | whole-slice aligned-word scan |
| `MOVW`/`MOVT` pair forming `0x4000FCAC` / `0x4000FCAD` | **0** | same-`Rd`, ≤32-instruction pair scan |
| `ADR`/`ADD`/`SUB` `Rn=PC` resolving to `0x4000FCAC` / `0x4000FCAD` | **0** | `ADD/SUB Rn=PC` scan |
| APP aligned literal / `B`/`BL`/`BLX(imm)` to `0x405ADE98` | **0** | whole-APP scan |

T-412's `R4` statement is confirmed: the entry itself has no held direct reference.

### 2.2 The known direct edges are exactly the expected ones — none is a caller of the entry

The only direct edges to the wrapper **path** are the expected internal/card/monitor ones:

| Target | Sites | Meaning |
|---|---|---|
| `0x4000FC70` (card-file wrapper) | `0x40001048` (BL), `0x40009E64` (B) | the card path and the UART monitor's `isp` handler (T-412 R1/R3) |
| `0x40016E20` | `0x4000FCE8` (B) | inside the in-memory wrapper itself |
| `0x40016CAC` | `0x40016ED4` (BL) | inside `0x40016E20` |
| `0x40016C4C` / `0x40016C68` | inside `0x4000FC70` / `0x4000FCAC` | the two wrappers' own context helpers |

**No edge points to `0x4000FCAC`.** The 8 branch hits are exactly these expected edges;
the check `D1b` asserts the exact site lists and fails on any extra site.

### 2.3 Function-pointer / relative-table inventory

| Unit | Result |
|---|---|
| UPD aligned words pointing into the UPD code range | 1,565 contiguous runs / 6,470 pointer words |
| Runs containing `0x4000FCAC` / `0x4000FCAD` | **0** |
| Relative / PC-indexed tables (`ldr pc,[pc,rX,lsl#2]`, `add pc,pc,...`) | **0** (no such dispatcher in the UPD) |
| `TBH`/`TBB`-style relative tables | not present in the UPD (ARM image; no Thumb table dispatcher found) |

The UPD's pointer runs are ordinary data/string/parameter tables (error strings, monitor
rows, boot parameters); none is a function-pointer table with the in-memory entry.

### 2.4 The `0x400124D8`-style block

The block at `0x400124C8..0x400124D8` is a **boot parameter/literal block**, not a
function-pointer table:

```
0x400124C8  0x3F00D000
0x400124CC  0x4007E840
0x400124D0  0x4007E8CC
0x400124D4  0x10003000
0x400124D8  0x40000200
```

`0x4007E840`/`0x4007E8CC` are code addresses of two helper functions; `0x3F00D000` and
`0x10003000` are MMIO/parameter constants; `0x40000200` is a constant, **not** a pointer to
the wrapper. The block is the literal pool for the boot setup code at `0x40012480`, not a
dispatch table.

### 2.5 IPC / mailbox tables

| Unit | Result |
|---|---|
| UPD IPC/mailbox vocabulary (`ipc`, `IPC`, `Dualos`, `mailbox`) | **none** |
| UPD mailbox/sharemem dispatch code (0xF100xxxx/0x7FC00000 call sites) | none as an IPC dispatcher; the 0xF1000000 word is a `map_desc` MMIO base (T-321/T-201), not an IPC table |
| APP PTP command table `0x40C0DE48` (16 entries) | no `0x405ADE98` reference |
| APP aligned literal / direct branch to `0x405ADE98` | **0** |

The first stage is bare-metal; it has no IPC/mailbox dispatch in the held bytes. The APP's
IPC tables are the ThreadX↔Linux/PTP paths, and they do not reference the APP memory
wrapper `0x405ADE98`.

### 2.6 The tooling-index false lead

The task warns that the index is BL-only. It is also **APP-only**: `locate.py func
0x4000FCAC` reports the APP function `0x4000FC5C..0x4000FCC4` (six APP callers). That
function is a **bitfield unpacker** (`lsr`/`ubfx`/`str` of fields into a struct at `r1`), not
the UPD's ISP wrapper:

| VA | Word | Instruction |
|---|---|---|
| `0x4000FC5C` | `E92D4008` | `push {r3,lr}` |
| `0x4000FC60` | `E1A03CA0` | `lsr r3,r0,#0x19` |
| `0x4000FC64` | `E2833050` | `add r3,r3,#0x50` |
| `0x4000FC68` | `E5813014` | `str r3,[r1,#0x14]` |
| `0x4000FCAC` | `E1A03FA1` | `lsr r3,r1,#0x1f` (inside the bitfield helper) |

The 6 callers are APP callers of this bitfield helper; they are **not** callers of the UPD
`0x4000FCAC`. The UPD wrapper's VA has no caller. This is a VA-collision artifact of the
two images sharing the `0x40000000` link base, not a route.

---

## 3. What the negative means

**No held caller.** The held UPD/APP direct references, absolute/relative tables and
IPC/mailbox tables contain no path to `0x4000FCAC` (UPD) or `0x405ADE98` (APP). The entry
is either:

* **externally driven** — called by the boot ROM's code past the held 64 KB page or by an
  unheld loader (the boot ROM's code is not in the held readback; the 64 KB page at runtime
  is a 44-byte vector table then zeros, T-319), or
* **dead code** in the held images, if no unheld actor calls it.

The T-412 `R4` caller is therefore a **scoped negative**, not a held table/IPC route. If the
negative holds, the **decisive remaining C1a fact is the unheld strap-name writer** — the
one state that enables the automatic `.brn` ISP route (T-412 R1/T412-2). That writer is
outside the held bytes; resolving it needs a boot-ROM image past the held 64 KB page or a
read-only strap read in a different boot state, both owner-gated (Tier 3).

Grade: **PASS (scoped negative)** for the caller question. The entry's **existence** and
its **in-memory engine path** are CONFIRMED (T-412); the **caller** is UNKNOWN/outside the
held bytes. The C1a decision rests on the unheld strap-name writer, not on this entry.

---

## 4. Claims

| ID | Claim | Verdict |
|---|---|---|
| T415-C1 | Provenance: UPD/APP hashes; T-412 report present | **PASS** |
| T415-C2 | No `B`/`BL`/`BLX(imm)`, literal, `MOVW/MOVT`, or `ADR`/PC-relative to `0x4000FCAC`/`AD` in the UPD | **PASS** (scoped census) |
| T415-C3 | The known direct edges are exactly `0x4000FC70<-0x40001048/0x40009E64`, `0x40016E20<-0x4000FCE8`, `0x40016CAC<-0x40016ED4`; none is a caller of `0x4000FCAC` | **PASS** |
| T415-C4 | No UPD function-pointer/relative table entry equals `0x4000FCAC`/`AD` (1,565 runs / 6,470 entries checked) | **PASS** (scoped) |
| T415-C5 | `0x400124C8..0x400124D8` is a boot parameter/literal block, not a function-pointer table; `0x400124D8 = 0x40000200`, not the wrapper | **PASS** |
| T415-C6 | The UPD has no IPC/mailbox dispatch vocabulary; the first stage is bare-metal | **PASS** (scoped) |
| T415-C7 | The APP has no literal/direct/table reference to `0x405ADE98`; the PTP command table `0x40C0DE48` does not reference it | **PASS** (scoped) |
| T415-C8 | The APP `0x4000FC5C` (index hit) is a bitfield unpacker, not the UPD wrapper; the index's 6 callers are APP-only | **PASS** (false-lead control) |
| T415-C9 | The caller is outside the held UPD/APP (boot ROM past the held 64 KB page, an unheld loader, or a runtime-built table) | **PASS** (scoped negative); the unheld caller is **UNKNOWN** |

---

## 5. Mutants (byte-level; Failure X116)

10 mutants, each makes its named check fail; no arithmetic tautology.

| # | Target | Mutation | Check |
|---|---|---|---|
| M1 | UPD `0x4008A000` | plant literal `0x4000FCAC` | D2 |
| M2 | UPD `0x4000F800` | `BL 0x4000FCAC` (`EB000129`) | D1 |
| M3 | UPD `0x4008A100` | `movw/movt r0,#0x4000FCAC` | D3 |
| M4 | UPD `0x400124D8` | block word → `0x4000FCAC` | T3 |
| M5 | APP `0x40C20000` | plant literal `0x405ADE98` | D5 |
| M6 | APP `0x4000FC60` | alter the bitfield helper | T6 |
| M7 | UPD `0x4009D6C0` | monitor table entry → `0x4000FCAC` | T2 |
| M8 | UPD `0x4008A200` | plant `"ipc"` | T4 |
| M9 | APP `0x40C0DE48` | PTP table entry → `0x405ADE98` | T5 |
| M10 | UPD `0x4000FCAC` | wrapper prologue byte | C1 |

Result: **10/10 caught**; default **15/15 checks PASS**.

---

## 6. Scoped negatives and blind spots

1. **Direct references** are scoped to aligned A32 `B`/`BL`/`BLX(imm)`, aligned literal
   words, `MOVW/MOVT` pairs (same `Rd`, ≤32 instructions), and `ADD/SUB Rn=PC` ADR-shaped
   words. They cannot see computed targets, `LDR pc`/`MOV pc`, register-indirect
   `BX`/`BLX`, function-pointer tables, relative tables built at runtime, other instruction
   modes, other cores, DMA/bus masters, or code outside the two slices.
2. **Absolute table entries** are scoped to aligned 32-bit words in the two slices; a table
   of **relative offsets** or a **runtime-built RAM table** would not be found. No
   PC-indexed dispatcher was found in the UPD, but a `BLX Rn` to a RAM-built pointer is not
   covered.
3. **The tooling index is APP-only.** Its `0x4000FCAC` function is the APP bitfield helper,
   not the UPD wrapper; do not use the index's callers as evidence for the UPD entry.
4. **The caller may be in the boot ROM past the held 64 KB page.** The runtime 64 KB page is
   a 44-byte vector table then zeros (T-319); the ROM code that could call the UPD wrapper
   is not held. A boot-ROM image or a read-only boot-state strap read would settle it
   (owner-gated).
5. **The UPD is bare-metal in the held bytes.** No IPC/mailbox vocabulary or dispatch was
   found; an external loader/IPC actor is not in the held slices.

---

## 7. Single best next experiment

**Offline, if a boot-ROM image past the held 64 KB page becomes available:** disassemble the
boot-ROM service family (`0x0B34`, `0x788`, `0x2700`, `0x2D18`, `0x31D8`, `0x4E34`) and
check for a call/pointer to `0x4000FCAC` or a loader table. That is the one held-adjacent
place a caller could be. Otherwise the decisive C1a fact is the **unheld strap-name
writer**, which needs the boot ROM image or a read-only strap read in a different boot
state — both owner-gated (Tier 3), not this task's.

---

## 8. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-415-fcac-caller-trace.md` |
| Assertions (15 checks, 10 mutants) | `scripts/disassembly/t415_fcac_caller.py` (SHA-256 `a2707081…`) |

No firmware bytes were committed; nothing was executed; no Linear/Notion writes. The lead
owns canonical grades and the Linear record.
