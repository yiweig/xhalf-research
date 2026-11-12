# T-044 — Device identity: boot source vs USB vendor-0x76 storage destination

**Task:** T-044 (fresh investigator; no prior T-044 output existed at start).
**Firmware:** Fujifilm X half (X-HF1), version 2.00.
**Mode:** offline, read-only static analysis. No extraction, no execution/emulation, no
device/USB/SD interaction, no payload construction, no writes under `firmware/`.
**Writes:** this report and `scripts/disassembly/t044_dis.py`, `scripts/disassembly/t044_verify.py`.
**Sibling task:** T-045 (boot-buffer provenance) runs concurrently; its in-progress work was
**not** read. The overlap is acknowledged: this report stops at the device/registry interface
and makes no claim about the provenance of the `0x800`-byte executed stub.

---

## 0. Inputs, provenance, tools

| Item | Value | Check |
|---|---|---|
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed, matches |
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | matches `findings/confirmed.md` item 12 (not re-opened for this task) |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | recomputed, matches; **not needed** — the tables examined here are all in APP |

Conventions: `f = VA − 0x40000000` (slice offset), `orig = 0x8FE3D20 + f` (absolute offset in
`FPUPDATE.DAT` 2.00). `VA = 0x40000000 + f` is the **PROVISIONAL** link address (confirmed
item 13); physical placement is UNKNOWN and no claim here depends on it. All ranges are
end-exclusive `[start, end)`.

**Tools.** Python 3 stdlib (`hashlib`, `struct`) and Capstone 5.0.7 (A32, little-endian).
`t044_dis.py` additionally contains an independent word-level decoder for `B`/`BL`/`BLX(imm)`
and the script cross-checks its targets against Capstone where it matters (`t044_verify.py`
assertions A7, B5, B6, D8, D11, E6, F5 compare both decoders).

**REA.** Connectivity was verified and one isolated ephemeral target was opened on the APP slice
(`format=raw-binary`, `architecture=arm`, `entry_point=0x40000000`; REA echoed the correct
SHA-256 and architecture). **No provider is configured for headerless raw binaries** in this
environment: Ghidra reports `not_configured` (`GHIDRA_INSTALL_DIR` unset), Hopper/IDA/Kuna report
`target_format_unsupported` for `raw-binary`, so `address_name` / `inspect_native_instruction`
return `provider_unavailable`. The target was closed immediately (no snapshot). Consequence:
there is **no decompiler cross-check** for this report; every claim below rests on words and
hand-decoded A32, which is the same standard the T-042 validator used.

**Known tooling gaps (inherited, not re-litigated).** Ghidra 12.1.4 cannot decode the four banked
`msr sp_irq/sp_fiq/sp_abt/sp_und` startup words (confirmed item 16); the vendor dispatcher body
`[0x401E1280,0x401E2000)` has no Ghidra function entry (confirmed item 32). All consequential
claims below are therefore word-level.

---

## 1. Bottom line

The two paths are **not independent**: they share one 16-entry numeric device-id space, and the
disk-record registry contains an explicit, statically verifiable **alias that binds the two drive
ids used by the 0x76 class (`A:`→0, `B:`→7) to the same disk record as device #1** — the device
the boot path reads. That alias is the strongest positive evidence found, and it is new relative
to T-042 §8.

It is **not sufficient** to close the T-042 item-32 link. The alias operates one layer *below*
the write: the 0x76 path executes a block write through a **different runtime object**
(`table28[id]` + per-id instance), and no instruction or static value flow connects that write
to the fixed `0x4000`-byte raw read the boot path performs. The per-id instance getter maps
ids 0, 1 and 7 to **three distinct objects**, and one table field (`table28[1]+0x18`) holds a
data pointer where the block layer expects code, which leaves the read leg of that table
unresolved.

**Per-level verdicts** (details in §4):

| Level | Verdict |
|---|---|
| L1 common numerical device ID (same value) | **FAIL** (boot 1 vs `A:` 0 / `B:` 7) — but **PASS** that both live in one namespace, and the 0/7→1 disk-record alias is **CONFIRMED** |
| L2 common runtime device object | **FAIL (scoped)** — different structures and different instances; no instruction loads both |
| L3 common physical storage medium | **INCONCLUSIVE** (positive alias clue; write→instance-1 linkage unproven) |
| L4 reachability/persistence (write via one path, read via the other) | **UNKNOWN** |
| **Identity question as a whole** | **INCONCLUSIVE** — not independent, but same-medium/same-object not demonstrated |

The T-042 item-32 open link ("whether device #1 is the same `A:`/`B:` device the 0x76 class
writes") therefore remains **open**, now narrowed to a specific field and a specific function
pointer (§7).

---

## 2. Evidence graph

Nodes are numbered; edges carry the exact instruction evidence and one of the labels
**DIRECT** (a control transfer with a statically resolved target), **DATA FLOW** (a value is
carried between structures/registers by inspected instructions), **INDIRECT TARGET RESOLVED**
(a branch through a register whose value is statically known), or **UNKNOWN**.

```
                         (boot, APP state 6)
 0x401E1F5C mov r0,#1 ──┐
                         ▼
 N2 0x40021C7C ──DIRECT──► N2a 0x40021C4C ──DATA FLOW──► N3 0x40E4AF18[id]  (BSS, 16×2 B)
      id→record              {state,slot}                   state==1 ? slot : 0xFFFF
                         │                                        │ DATA FLOW
                         ▼                                        ▼
                    N2b 0x4004B130  base = *(0x40D64D84)  ──►  N4 0x64-byte disk record[slot]
                         (stride 0x64, file value 0xFFFFFFFF at 0x40D64D84: runtime init)
                         │
                         ▼ DATA FLOW
                    N4+0x60 = 0x400BD434 (key-1 descriptor)  ──DIRECT(dispatch)──►
                    0x400BD560 → 0x400C72A4(dst, unit)  ──DIRECT──► N9 instance(1)=0x40E696C0
                                                                  [inst+0x2C] = read fn
                                                                  unit = u16[0x10004054]&1

  (0x76 open)                                                     (0x76 upload)
 name "A:\"/"B:\"                                     subcmd 0x84 → FUN_401EC5F4
    │                                                  RX into r5 (FUN_40056798)
    ▼ DIRECT 0x40011478 (vfsDevIdGetByName)                          │ DATA FLOW
 N5 name table 0x40D6418C: A:→0, B:→7                               ▼
    │ DATA FLOW                                              0x40035DDC(id, off, nsec, buf)
    ▼                                                               │ DIRECT
 N6 [0x40FD0FF8] = id                                               ▼
    │ DATA FLOW                                              N8 table28 = 0x40E4C864
    ▼                                                        +0x00 handle = N9 instance(id)
 N7 FUN_401EC1C4 mode 1: ldmib r4,{r0,r1,r2}                  +0x0C write = [inst+0x4C]
    r0 = id → 0x40035DDC                                      +0x18 read  (see §5 anomaly)
```

### 2.0 Coordinate ranges for the inspected windows

All end-exclusive. `orig = 0x8FE3D20 + f`.

| Window | VA `[start,end)` | f `[start,end)` | orig `[start,end)` |
|---|---|---|---|
| APP state-6 boot body | `[0x401E1F40,0x401E1FE0)` | `[0x1E1F40,0x1E1FE0)` | `[0x91C5C60,0x91C5D00)` |
| id→record getter | `[0x40021C4C,0x40021CA4)` | `[0x21C4C,0x21CA4)` | `[0x900596C,0x90059C4)` |
| disk allocator | `[0x4004AF08,0x4004AFB4)` | `[0x4AF08,0x4AFB4)` | `[0x902EC28,0x902ECD4)` |
| record-array index | `[0x4004B130,0x4004B148)` | `[0x4B130,0x4B148)` | `[0x902EE50,0x902EE68)` |
| name→id lookup | `[0x40011478,0x4001151C)` | `[0x11478,0x1151C)` | `[0x8FF5198,0x8FF523C)` |
| 0x76 gate/mode 0/1 | `[0x401EC1C4,0x401EC404)` | `[0x1EC1C4,0x1EC404)` | `[0x91CFEE4,0x91D0124)` |
| block layer | `[0x40035DDC,0x40036300)` | `[0x35DDC,0x36300)` | `[0x9019AFC,0x9019E20)` |
| 0x28-table accessors | `[0x4002DD60,0x4002DEF4)` | `[0x2DD60,0x2DEF4)` | `[0x9011A80,0x9011C14)` |
| instance dispatch | `[0x400CBF18,0x400CBF88)` | `[0xCBF18,0xCBF88)` | `[0x90AFC38,0x90AFCA8)` |
| key-1 disk raw op | `[0x400BD434,0x400BD5B4)` | `[0xBD434,0xBD5B4)` | `[0x90A1154,0x90A12D4)` |
| op-0xa raw read | `[0x400C72A4,0x400C7350)` | `[0xC72A4,0xC7350)` | `[0x90AAFC4,0x90AB070)` |
| mount / table28 fill | `[0x400C84BC,0x400C8630)` | `[0xC84BC,0xC8630)` | `[0x90AC1DC,0x90AC350)` |

### 2.1 Node/edge table

| # | Node | Evidence (VA, f, orig) | Words |
|---|---|---|---|
| N1 | boot device id = **1** | `0x401E1F5C` f=`0x1E1F5C` orig=`0x91C5C7C` | `E3A00001` `mov r0,#1` |
| N2 | id → disk record getter | `0x40021C7C` f=`0x21C7C` orig=`0x900599C`; `bl 0x40021C4C` at `0x40021C84`; `bl 0x4004B130` at `0x40021C98` | `E92D4007`, `EBFFFFF0`, `EB00A524` |
| N2a | 2-byte-entry id table read | `0x40021C4C` f=`0x21C4C` orig=`0x900596C` | `E59F3024`→slot `0x40021C78`=`0x40E4AF18`; `E7D32080` `ldrb r2,[r3,r0,lsl#1]`; `E3520001`; `E5D03001` `ldrb…[r0,#1]` |
| N2b | 0x64-byte record array | `0x4004B130` f=`0x4B130` orig=`0x902EE50` | `E59F300C`→slot `0x4004B144`=`0x40D64D84`; `E3A02064`; `E0203092` `mla r0,r2,r0,r3` |
| N3 | disk registry + alias | `0x4004AF08` f=`0x4AF08` orig=`0x902EC28` (name string `diskDevAlloc` at `0x40AE454D`, referenced by pool `0x4004AEF4`); alias in `0x40021BD0` f=`0x21BD0` orig=`0x90058F0` | `E59F30A4`→slot `0x4004AFB4`=`0x40E4E3CC`; `E7C32081` `strb r2,[r3,r1]`; `E5C20001`; alias `0x40021BEC..0x40021BF8` = `05C3000F 05C30001 05C3100E 05C31000` (cond EQ) |
| N4 | key-1 disk record, method `+0x60` | descriptor `0x400BD608` f=`0xBD608` orig=`0x90A1328`; `+0x60` literal `0x400BD6C8`=`0x400BD434` | `E3A03001` + `E58D3004` (desc word 0 = 1); `E59F20A0`… |
| N5 | name → id table | `0x40D6418C` f=`0xD6418C` orig=`0x9D47EAC`, 13 × 8 B; users `0x40011520`/`0x40011574` | `{A:,0} {B:,7} {C:,1} … {M:,14}`; `E7920183` `ldr r0,[r2,r3,lsl#3]` at `0x400114D8` |
| N6 | vfs id out-param | `0x401EC24C`/`0x401EC250` → slot `0x401EC424` = `0x40FD0FF4`; out-param `r4+4` = `0x40FD0FF8`; store `E5863000` at `0x40011518` | — |
| N7 | 0x76 mode-1 write call | `0x401EC2D0` f=`0x1EC2D0` orig=`0x91CFFF0`; `0x401EC330` `E9940007` `ldmib r4,{r0,r1,r2}`; `0x401EC33C` `E12FFF3C` via slot `0x401EC43C`=`0x40035DDC` | — |
| N8 | 0x28-byte block table | `0x40E4C864` f=`0xE4C864` (**beyond slice end `0xE38400` → BSS**); `+0x00` setter/getter `0x4002DD60`/`0x4002DDA4`; `+0x0C` setter `0x4002DE1C`, getter `0x4002DE34`; `+0x18` setter `0x4002DEAC`, getter `0x4002DEC4` | `E3A03028`; `E0203092`; `E590000C` / `E5900018` etc. |
| N9 | per-id instance dispatch | `0x400CBF18` f=`0xCBF18` orig=`0x90AFC38` | `E3500001`, `E3500007`, `E3500063`; pool `0x400CBF8C..98` = `0x40E696C0` (id1), `0x40E697E8` (id7), `0x40E69868` (0x63), `0x40E69768` (id0) |
| N10 | mount/reinit fills table28[id] | `0x400C84BC` f=`0xC84BC` orig=`0x90AC1DC`; `0x400C8624` `bl 0x4002DEAC` with `r1`←slot `0x400C8778` | `E59F1154`; `E59F20A0`… |

### 2.2 Edges (labels)

| Edge | Label | Evidence |
|---|---|---|
| boot body → N2 with id 1 | **INDIRECT TARGET RESOLVED** (`blx r3`; `r3` from literal slot) | `0x401E1F70` `E59F3164` → `0x401E20DC`=`0x40021C7C`; `0x401E1F74` `E12FFF33` |
| N2 → N2a / N2a → N2b | **DIRECT** / **DATA FLOW** | `bl 0x40021C4C`, then `ldr r0,[sp,#4]; bl 0x4004B130` |
| N2b → N4 → N4+0x60 | **DATA FLOW** | `ldr r3,[r0,#0x60]` at `0x401E1F7C` `E5903060`; call `f(0xa, buf, −1)` (`E3A0000A`, `E3E02000`) |
| N4 (key 1) → op 0xa handler | **INDIRECT TARGET RESOLVED** (jump table, static) | `0x400BD44C` `979FF103` `ldrls pc,[pc,r3,lsl#2]`, table `0x400BD454`, entry 0xA = `0x400BD47C`=`0x400BD560` |
| op 0xa handler → raw read | **DIRECT** | `0x400BD568` `EB00274D` → `0x400C72A4` (Capstone and word decoder agree) |
| N5 → id (0x76) | **DATA FLOW** | `0x40011478` writes `*(r6)` = entry[+4] at `0x40011518` |
| 0x76 mode 0 → `[0x40FD0FF8]` | **DATA FLOW** | `add r1,r4,#4` with `r4`=`0x40FD0FF4`; call `0x40011478` via slot `0x401EC428` |
| 0x76 mode 1 → N8 | **INDIRECT TARGET RESOLVED** + **DATA FLOW** | `E9940007` picks `r0=[0x40FD0FF8]`; `blx ip` with `ip` from slot `0x401EC43C`=`0x40035DDC` |
| mount copies `[inst+0x4C]` into `table28[id]+0x0C` | **DATA FLOW** | `0x400C8600`/`0x400C8EE8` `ldr r1,[r4,#0x4c]; bl 0x4002DE1C`; the block layer later calls that slot at `0x40036020` with `(handle, off, count, buf)` |
| N4/N8 → N9 | **DATA FLOW** at runtime; **no static value flow between the two instances** | `0x400C72C0` `bl 0x400CBF18` with `r0=1`; mount code `0x400C84D8` with `r0=id` |
| N9(id 0/7) → N4(id 1 carrier) | **UNKNOWN** (this is the decisive missing edge) | no instruction inspected loads both |

---

## 3. Claim table

Grades: **CONFIRMED** = directly grounded in the primary bytes with exact references;
**PROVISIONAL** = plausible with a named alternative and a falsifiable next check;
**UNKNOWN** = insufficient evidence; **DETECTED** = observation only.

| ID | Claim | Grade | Evidence (VA, f, orig, words) |
|---|---|---|---|
| T044-1 | The APP state-6 boot body selects device id **1** and calls `[record+0x60]` with `(0xa, buf, −1)`. | **CONFIRMED** | `0x401E1F5C` f=`0x1E1F5C` orig=`0x91C5C7C` `E3A00001`; `0x401E1F70` f=`0x1E1F70` orig=`0x91C5C90` `E59F3164` (slot `0x401E20DC`), `E12FFF33`; `0x401E1F7C` `E5903060`; `0x401E1F84` `E3A0000A`; `0x401E1F8C` `E3E02000` |
| T044-2 | `0x40021C7C(id)` = "get disk record for id": `0x40021C4C` reads a 16 × 2-byte table at `0x40E4AF18`, requires `state==1`, returns the value byte; `0x4004B130` returns `*(0x40D64D84) + 0x64*value`. | **CONFIRMED** (mechanism) / **PROVISIONAL** ("disk record" is the layer's own name `diskDevAlloc`, not a hardware identification) | `0x40021C50` `E7D32080`; `0x40021C54` `E3520001`; `0x40021C5C` `05D03001`; `0x40021C98` `EB00A524`; `0x4004B130` `E59F300C`→`0x4004B144`=`0x40D64D84`, `E3A02064`, `E0203092`; name string `0x40AE454D` = `diskDevAlloc` |
| T044-3 | Registering a disk whose descriptor word 0 == **1** also writes ids **0** and **7** with the same record slot (`0x40021BD0`, predicated on `cmp r1,#1`). | **CONFIRMED (bytes)**; runtime occurrence **PROVISIONAL** (needs `devDiskEnumMedia` to run) | `0x40021BD4` `E3A02001`; `0x40021BD8` `E7C32081`; `0x40021BE8` `E5C20001`; `0x40021BDC` `E3510001`; `0x40021BEC..0x40021BF8` = `05C3000F 05C30001 05C3100E 05C31000` |
| T044-4 | Static name→id table at `0x40D6418C`, 13 × 8 B: `A:`→0, `B:`→7, `C:`→1, `D:`→2, `E:`→3, `F:`→4, `G:`→5, `H:`→6, `I:`→0xB, `J:`→8, `K:`→0xC, `L:`→0xD, `M:`→0xE; stride 0x10/0x6/0xC fail to reproduce 13 plausible entries. | **CONFIRMED** | `0x400114D8` `E7920183`; `0x40011520`/`0x40011574` = `0x40D6418C`; table at f=`0xD6418C` orig=`0x9D47EAC` |
| T044-5 | The 0x76 class resolves `A:`/`B:` through `0x40011478` into `[0x40FD0FF8]`, and its **session** upload path passes that value (not a constant) to `0x40035DDC`. Scope: this holds only for the magic-string session (`060916:build<sign>a?`/`b?`); the non-magic branch opens the host path and falls back to the VFS write `0x40010330` (T-042 item 30). Mode 1 returns early unless `[0x40FD0FF4] != 0`, a word set in the inspected mode-0 path by the magic branch at `0x401EC254` (no whole-image writer census was run for it). | **CONFIRMED** | `0x401EC250`→slot `0x401EC424`=`0x40FD0FF4`; `0x401EC274`→slot `0x401EC428`=`0x40011478`; `0x401EC330` `E9940007`; `0x401EC338`→slot `0x401EC43C`=`0x40035DDC`; `E12FFF3C` |
| T044-6 | `0x40035DDC` indexes `0x40E4C864` with stride `0x28`; `+0x00` = handle, `+0x0C` = write entry (called with `(handle, offset, count, buf)`), `+0x18` = read entry (called with `(handle, start, end)`). | **CONFIRMED** (offsets/stride/args); the *callability* of `+0x18` is **UNKNOWN** see T044-9 | `0x40035DF4` `bl 0x4002DEC4`; `0x40035FE8` `E59D3010`, `E12FFF33`; `0x40036008` `bl 0x4002DE34`, `0x40036020` `E12FFF3C`; `0x4002DED0` `E5900018`; `0x4002DE40` `E590000C`; `0x4002DDB0` `ldr r0,[r2,r0]` |
| T044-7 | `0x400CBF18` maps devid 0→`0x40E69768`, 1→`0x40E696C0`, 7→`0x40E697E8`, 0x63→`0x40E69868` (all BSS), default → lazily allocated object at `0x40E4CA8C`. | **CONFIRMED (bytes)** | `0x400CBF18` `E3500001`; `0x400CBF28` `E3500007`; `0x400CBF30` `E3500063`; pool `0x400CBF8C..98` |
| T044-8 | The key-1 disk's `+0x60` op `0xa` executes a `0x4000`-byte raw read into `r0` with the unit selector `−1` resolved to `u16[0x10004054] & 1`; the key-2 disk returns 1 (unsupported) for the same op. | **CONFIRMED (instruction path)**; execution at boot **PROVISIONAL** | `0x400BD47C`=`0x400BD560`; `0x400BD564` `E8930003`; `0x400BD568` `EB00274D`→`0x400C72A4`; `0x400C72B8` `E3A00001`; `0x400C72C0` `bl 0x400CBF18`; `0x400C72D4` `bl 0x40057DCC` (reads `u16[0x10004054]`); `0x400C72FC` `E3A00901`; `0x400C7330` `E3A02020`; key-2 `0x400BC4D0`=`0x400BC5B4`=`E3A04001` |
| T044-9 | `table28[1]+0x18` is set to `0x400C8778`, which is **data** (first words `0x400C83C0`, `0x40AF09C5`, `0x40AF0F8B`), while `0x40035DDC` calls `+0x18` as code. The read leg of this table is therefore internally inconsistent or is populated by a second registration not inspected. | **UNKNOWN** (explicitly flagged; does not affect the write leg `+0x0C`) | `0x400C861C` `E59F1154` → `0x400C8778`; `0x400C8624` `bl 0x4002DEAC`; `0x400C8778` words; Capstone decode of `0x400C8778` = `andmi`, not a prologue |
| T044-10 | No instruction links the 0x76 write destination to the boot read: the write offset is session state (`[0x40FD0FFC]`, advanced by `sectors`), while op `0xa` takes **no offset argument at all**; its block index is produced by `0x400CC154` from the unit selector (`r0 = unit+1`), not from any caller-supplied offset. | **CONFIRMED scoped negative** (blind spots §6) | `0x401EC340..0x401EC34C` `ldr r3,[r4,#8]; ldr r2,[r4,#0xc]; add r3,r2,r3; str r3,[r4,#8]`; `0x400C72F0` `add r0,r4,#1` / `0x400C72F4` `bl 0x400CC154` |

---

## 4. Four identity levels — separate verdicts

### L1 — Common numerical device ID → **FAIL (literal value); PASS (namespace); alias CONFIRMED**

* Boot source: **id 1** (T044-1). The 0x76 destination: **id 0** for `A:`, **id 7** for `B:`
  (T044-4/5). Three different literal numbers.
* All four id consumers accept the same 0..15 numbers: the name table (`0x40D6418C`), the disk
  registry index (`0x40E4AF18`), the block table (`0x40E4C864`, whose 16-entry extent is proven
  by the lazy-pointer array at `+0x280 = 0x28×16` in `0x4002DD60`), and the instance dispatcher
  (`0x400CBF18`). So the **namespace is common**; a match of the numeric value is not.
* New positive finding: `0x40021BD0` aliases ids 0 and 7 to the record of the device registered
  with key 1. Ids 0 and 7 are exactly `A:` and `B:`. Therefore a caller that resolves a drive
  letter to its id and then asks for the *disk record* receives the **same record as the boot
  path**. This is a designed volume→disk binding, verified in bytes.
* Caveat: the alias write happens at registration time; whether `devDiskEnumMedia`
  (`0x4001C7B8`) executes on the device is not proven. It is reached by fall-through from a job
  body at `0x4001C978` (no direct `BL` anywhere in either image), so its runtime occurrence is
  **PROVISIONAL**.

### L2 — Common runtime device object → **FAIL (scoped)**

* The boot path dereferences a **0x64-byte disk record** (`*(0x40D64D84) + 0x64·slot`) and calls
  its `+0x60` method. The 0x76 path dereferences a **0x28-byte table entry**
  (`0x40E4C864 + 0x28·id`) and calls its `+0x0C` field, with the handle from `+0x00`.
* The handle/instance for id 1 is `0x40E696C0`; for id 0 it is `0x40E69768`; for id 7 it is
  `0x40E697E8` (T044-7). Three distinct objects, and the boot record's own op handler
  hard-codes `0x400CBF18(1)` (`0x400C72C0`), i.e. it never consults ids 0 or 7.
* No inspected instruction loads both a disk record and a table28 entry. The two paths are
  therefore **not the same object**; at most they are two views of one device (L3).
* Scoped: this refutes object identity, not medium identity. A driver could wrap both views over
  one controller.

### L3 — Common physical storage medium → **INCONCLUSIVE** (positive alias clue, missing write→disk edge)

* **For:** one id namespace; the 0/7→1 disk-record alias; the layer names itself
  `diskDevAlloc` (string at `0x40AE454D`) and sits beside `devDiskEnumMedia`
  (string at `0x40ADD5F3`, whose trace format is `#S#%s#N#` at `0x40ADD680`); the volume object
  for an id is built from the *same* id's instance
  (`0x400C84D8` `bl 0x400CBF18`), so a volume is at least attached to a per-id device object;
  one volume-layer function *does* read through instance 1 hard-coded (`0x400C83C0`:
  `bl 0x400CBF18` with `r0=1`, then uses `[inst+0x8C]`).
* **Against/unknown:** ids 0, 1 and 7 have distinct instances and distinct `table28` entries;
  the write function actually used by 0x76 is `[instance(id)+0x4C]`, and I did not establish that
  it forwards to instance 1 (it is populated at runtime). The medium of each instance
  (NAND / SD / eMMC, and which unit) is not resolved. `table28[1]+0x18` is a data pointer, so
  the table's read leg cannot be used as corroboration (T044-9).
* So "same physical medium" is plausible but **not demonstrated**; the alias is one layer below
  the object that performs the write.

### L4 — Reachability / persistence → **UNKNOWN**

* Write side: `0x40035DDC(devid, offset=[0x40FD0FFC], count=[0x40FD1000]=len>>9, buf)` →
  `table28[devid]+0x0C` = `[inst+0x4C]` (a block write). The offset is session state advanced by `sectors` per chunk
  (`0x401EC340..4C`); the mode-0 initializer inspected writes `[0x40FD0FF4]` (=9/10) and
  `[0x40FD0FF8]` (id) but I did not see `[0x40FD0FFC]` initialized — its initial value and any
  other writer are UNKNOWN (BSS).
* Read side: op `0xa` takes `(dst, unitSelector)` only. The unit is `u16[0x10004054] & 1`
  (`0x40057DCC`) when the caller passes −1, and the block index is computed by `0x400CC154`
  from the unit, not from the caller. So the boot read is a **fixed, driver-computed block**;
  a host cannot choose it through op `0xa`.
* Nothing inspected maps the 0x76 volume sector offset onto that block. Persistence of the write
  (cache flush, FTL, whether the medium is writable at all) is also unproven. The 0x76
  subcommand `0x84` writes `min(0x80000,len)` chunks and the session only advances its own
  offset — a necessary but not sufficient condition.

### Overall identity verdict → **INCONCLUSIVE**

"Independent" is refuted at the registry level (the alias is a deliberate binding), and "same
device" is not demonstrated at the object or medium level. The claim required by T-042 item 32
is therefore **not closed**; it is replaced by the narrower, falsifiable question in §7.

---

## 5. Competing interpretations considered

1. **Device #1 is a fixed internal device unrelated to `A:`/`B:`.** Consistent with L2 (distinct
   objects and instances) and with the boot read being a fixed block. *Weakened* by the alias:
   the id-1 registration deliberately makes ids 0 and 7 resolve to its record. It would require
   the alias to be vestigial/never used, which needs a caller census (not done).
2. **Index namespaces differ between the two lookup tables.** `0x40D6418C` (name→id) and
   `0x40E4AF18` (id→record) use different entry formats (8 B vs 2 B) but the *same numeric
   domain*: ids 0..14 appear in both, `0x40021C7C` is shared by 32 direct call sites across the
   VFS/USB/mount code, and `0x400CBF18` special-cases ids 0, 1, 7 from the same table. I found
   no evidence of two disjoint id spaces. This interpretation is **rejected at the namespace
   level**, but it is correct that the two tables are different structures.
3. **Same object, different partitions.** Possible at L3/L4: one NAND with raw boot unit and two
   FAT volumes (`RO_RES` on A, `USER_RES` on B, per confirmed item 9). This is the most coherent
   story and is what the alias suggests. It predicts that `[inst(0)+0x4C]` and `[inst(1)+0x2C]`
   converge on one controller; that is exactly the untested edge.
4. **Same number, different device** (e.g. a "1" that means USB endpoint 1 elsewhere). Ruled out
   for these two paths because both resolve their argument through id-indexed storage tables
   (`0x40E4AF18`, `0x40E4C864`) and the instance dispatcher, not through endpoint code.
5. **The `0x28` table is per-driver rather than per-device.** Rejected for id 6: the disk
   registry is written with key 6 (`0x403A0414`, descriptor word 0 = 6) and the block table is
   filled for index 6 in the same `0x403A/0x403B` driver cluster (`0x403B831C` `mov r0,#6`;
   `0x403B8350` `mov r0,#6`, `bl 0x4002DEAC` at `0x403B8354`). One device populates both registries under the
   same number. (This is the co-registration pattern the id-1 case would need, and it is worth
   extending to id 1 — see §7.)

---

## 6. Scoped negatives and blind spots

* **`t044_verify.py` A8:** no `mov r0,#7` or `mov r0,#0` exists in the boot state-6 preamble
  `[0x401E1F40,0x401E1F78)`. Scope: this window; a computed/parameter-passed id elsewhere in the
  dispatcher is a blind spot.
* **`t044_verify.py` D14/D15/D16:** in `[0x40035DDC,0x40036300)` there is no `[.,#0x60]` memory
  access, and `0x4002DEC4` reads `+0x18`, not `+0x60`; the same detector does find the boot
  body's `+0x60` access (positive control). Scope: that function's textual range; indirect
  callees are not covered.
* **Table values are runtime products.** `0x40E4AF18`, `0x40E4C864`, `0x40FD0FF4/FF8/FFC`,
  `0x40E696C0`, `0x40E69768`, `0x40E697E8` and the `0x64` array pointer slot `0x40D64D84`
  (file value `0xFFFFFFFF`) all lie at or beyond the file-backed end of the slice
  (`f > 0xE38400`), i.e. they are BSS. Only their *writers* are static evidence; the runtime
  contents are unknown. Any claim that reads them as fixed data is invalid.
* **Registration reachability is not proven.** `devDiskEnumMedia` (`0x4001C7B8`) has exactly one
  direct caller (`0x4001C978`), reached by fall-through from a job body, and the key-1/2/6
  `diskDevAlloc` calls are 3 of a possible many (only 3 direct `BL` sites; a pointer call through
  a literal slot is a blind spot).
* **The updater image was not compared.** T-042 §1 notes the updater contains a mirrored boot
  path; whether its device numbering matches the APP's is out of scope here and must not be
  assumed.
* **No cross-core / other-stage coverage.** Only APP A32-LE was inspected; boot ROM, first-stage
  loader, and other cores are not in the supplied slices.
* **No decompiler pass.** REA had no provider for headerless raw binaries (§0); Ghidra's
  banked-MSR gap and the unmodeled dispatcher body remain. Linear-sweep Capstone can decode data
  as code — it did during this investigation, and six of my own initial transcriptions were
  wrong (see §8).

---

## 7. Single best next experiment

**Follow `[instance(id)+0x4C]` (the write function the 0x76 class actually calls) to the
controller it uses.**

Concretely, statically:

1. Find the store(s) to `[rX,#0x4C]` in the driver cluster `[0x400C6xxx,0x400C9xxx)` where `rX`
   is a value returned by `0x400CBF18` (the per-id instance). Candidate regions to start:
   `0x400C8E00..0x400C8F40` (mount path that reads `[r4,#0x4C]` into `table28[id]+0x0C`) and
   `0x400BD3xx..0x400BD5xx` (the key-1/key-2 disk driver, which is the only registered disk with
   a working op `0xa`).
2. Test whether that function (directly or through one literal-resolved call) reaches
   `0x400CBF18(1)` / `[0x40E696C0+0x2C]` — the same raw read/write primitive used by
   `0x400C72A4` — or instead a different instance/controller.
3. In parallel, resolve the T044-9 anomaly: determine whether `0x400C8778` is a *function table*
   consumed by a wrapper (find its readers) or a stale store, and re-read `table28[1]+0x18`
   after the full mount sequence.

**Success criterion (falsifiable):** a DIRECT or INDIRECT-RESOLVED call edge from the id-0/id-7
write function to the id-1 instance/controller upgrades **L3 to PASS (same medium)** and makes
L4 a concrete offset-mapping question. A call edge to a *different* controller on a different
bus upgrades L3 to **FAIL (different media)**. Anything else leaves L3 INCONCLUSIVE.

This is a bounded static question over ~3 functions; no hardware action is needed.

---

## 8. Self-check / corrections made before handoff

The verifier's first run failed 11 of 66 checks. Every failure was a **mechanical error in my own
initial transcription**, not in the underlying binary; all were re-derived from raw words and the
script now passes 70/70 (exit 0; the 4 checks added afterwards cover the 16-entry table extent, the unit-selector read, and the id-6 co-registration). Recorded because the corrected values are load-bearing:

| Item | Wrong (first pass) | Correct (raw word / bytes) | Cause |
|---|---|---|---|
| name table | `B`→0, `A:`→7 | `A:`→0, `B:`→7 (both with `:`) | byte order read backwards from a LE word |
| registry header | `0x40E3E4CC` | `0x40E4E3CC` | digit transposition |
| key-1 op-0xa table entry | `0x400BD480` | `0x400BD47C` (10th entry of table at `0x400BD454`) | off-by-one entry index |
| `0x40021BD8` | `E7C32001` | `E7C32081` (`strb r2,[r3,r1]`) | mis-decoded Rt field |
| alias words | `E5C3…` | `05C3…` (predicated `strbeq`) | dropped condition field |
| `0x4002DE34` field | +0x00 | +0x0C | pool word treated as code |

Self-check per the handoff rules: (1) bytes/operands and address ranges re-derived and asserted
mechanically; (2) branch targets recomputed by two independent decoders and compared; (3) the
source→destination value flow is stated explicitly and the runtime pointer gaps (BSS tables) are
visible; (4) one credible alternative (a fixed internal device with a vestigial alias) is carried
in §5; (5) FAIL is used only for the levels where a difference is *shown* (L1 value, L2 object),
INCONCLUSIVE for the medium, and the overall label is INCONCLUSIVE rather than PASS.

---

## 9. Proposed shared-findings text (lead applies; not an edit to shared files)

**Proposed `confirmed.md` item (new, after item 32):**

> **Device-id namespace and the drive/disk alias (T-044).** In the 2.00 main app
> (`VA = 0x40000000 + f`, provisional), the USB vendor-0x76 class and the vendor-dispatcher
> state-6 boot path use one 16-entry numeric device-id space. The static name→id table at
> `0x40D6418C` (13 × 8 B) maps `A:`→0, `B:`→7, `C:`→1 … `M:`→0xE; `0x40011478`
> (`vfsDevIdGetByName`) returns that value and the 0x76 **session** upload path passes it to
> `0x40035DDC` (the non-magic fallback writes through the VFS `0x40010330`),
> which indexes `0x40E4C864 + 0x28*id` (`+0x00` handle, `+0x0C` write, `+0x18` read). The boot
> state-6 body uses id **1** and calls the 0x64-byte disk record's `+0x60` method with
> `(0xa, buf, -1)`; the key-1 record's op `0xa` performs a `0x4000`-byte raw read with the unit
> selected by `u16[0x10004054]&1`. The disk registry (`diskDevAlloc` `0x4004AF08`) writes
> `0x40E4AF18[id] = {state, slot}`, and `0x40021BD0` additionally aliases ids **0 and 7** to the
> record of the id-1 device. **Consequence:** the `A:`/`B:` drive ids resolve to the same disk
> *record* as the boot device (conditional on the runtime registration performed by
> `devDiskEnumMedia` `0x4001C7B8`). The runtime object used by the 0x76 write is nevertheless a
> different structure (`0x28` table entry + per-id instance; ids 0/1/7 → `0x40E69768` /
> `0x40E696C0` / `0x40E697E8`), and `table28[1]+0x18` holds a data pointer
> (`0x400C8778`) where the block layer expects code. Same-medium and write→boot-read
> reachability remain **UNKNOWN**.

**Proposed `hypotheses.md` entry:** the `A:`/`B:` volumes and the boot unit are partitions of one
NAND (predicted by the alias and by confirmed item 9's two FAT volumes); the falsifier is the §7
call-edge trace.

---

## 10. Artifacts and reproduction

| Artifact | Purpose | Result |
|---|---|---|
| `scripts/disassembly/t044_dis.py` | read-only A32 disassembly / literal-ref / branch-target / table-dump helper, with an independent word-level `B/BL/BLX` decoder | runs; `blto`/`refs`/`refrange` used for all censuses |
| `scripts/disassembly/t044_verify.py` | 70 mechanical checks of every load-bearing word, table entry, stride and field offset, with positive/negative controls and two-decoder cross-checks | **exit 0**, `checks run: 70 failures: 0`, `RESULT: PASS` |

Reproduce:

```
python3 scripts/disassembly/t044_verify.py    # exit 0
python3 scripts/disassembly/t044_dis.py dis 0x401E1F40 0x401E2000
python3 scripts/disassembly/t044_dis.py dis 0x40021C4C 0x40021CA4
python3 scripts/disassembly/t044_dis.py table 0x40D6418C 13 8
python3 scripts/disassembly/t044_dis.py dis 0x400CBF18 0x400CBF88
```

The verifier exits 3 if the input hash or size does not match, and 1 on any failed check.

### Limits of this report

Per-level verdicts are limited to the four slices/structures inspected. The decisive edge (the
volume write function → the raw disk controller) is **not** established, and the `0x28` read field
is internally inconsistent for id 1. No claim here should be read as "the boot path executes
host-written bytes", as "the 0x76 write persists", or as "the boot path executes at all on the
device". Those remain T-042/T-045 questions.
