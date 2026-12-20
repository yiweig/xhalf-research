# T-467 — Is the UART console accessible-but-GATED? (offline byte evidence)

**Date:** 2026-12-20. **Task:** T-467 (owner's question). **Mode:** static, offline, read-only;
**THE HOLD STANDS** — no camera, no live round, no execution, no build, no flash, no Linear
writes. The rescue provisions are unchanged. The legacy calibration-mode research was not
read; the held PA-0/APP/UPD bytes and `updater-console-provenance.md` are the evidence.

**Script:** `scripts/disassembly/t467_console_gating_evidence.py` — **357 PASS, 0 FAIL**,
hash-gated fail-closed, deterministic (two runs byte-identical). Every input SHA-256 below is
checked before any assertion; a mismatch prints `BLOCKED` and exits 2.

## 0. Verdicts

| Question | Verdict | One-line answer |
|---|---|---|
| **1–4. Assert-path `SPBoot>` console gating status** | **UNGATED (software)** | RX uses the same enable pair as TX (`0x10000910=1`, `0x10000901 |= 1`); no receiver-disable/TX-only write exists. The init call is on the media-load path, the 0x31D8→first-getc walk has no flag/strap/GPIO/RTC/NAND gate, all 32 commands dispatch without auth, and the `0x100040xx` census contains no debug/console-enable strap. **PRINT-ONLY is not a software/register configuration here.** Hardware RX pad/line state remains a bench measurement (T-465). |
| **5. APP-side console** | **found-and-ungated (software)** | The APP has a `"Cmd"` command task (`cmdTaskInit` 0x401EFC90, thread entry 0x401EFC38, loop 0x401EFB1C) on UART0. `sysAppInit` runs `uartInit(0,115200,0,0)` unconditionally; the boot-mode flag `0x40E38074` selects early vs normal init but **both** branches call `cmdTaskInit`; no password/auth gate on the path. The `"DEAD>"` fault console is a separate polled-UART0 path. |

**What the bench should show:** the listen-only capture already catches TX. On the first typed
`r l 0x40000b94 4`, an ungated console must return the dump header
`..dump[40000b94]sz0x4` and an aligned line containing `00008e05`. See §6 for the exact
observable signature of each gating scenario.

---

## 1. Inputs (hash-verified in-script; fail-closed)

| Input | SHA-256 |
|---|---|
| PA-0 page `firmware/extracted/pa0-page-composed-2026-12-05.bin` (65,536 B) | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (0xE38400 B) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| UPD slice `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (0xA2A00 B) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| `research/disassembly/updater-console-provenance.md` (T-088) | `fa4d0d3517643f784b78042d707907a4a39295a5566b6c7e624b3aede6b1a87d` |
| `research/recovery/T-465-T-466-reconciliation.md` @ `21db32a` | `83470b3590f1b9aa33330a91dee85e5a69eddba1fb0bdcead70fe5ab7aea580d` |
| `research/recovery/T-464-rescue-verification.md` | `8162eda6b9180a575cbc9b9a454b757fe0cadb2df6ff7e1e01df78cb5f0cf3cd` |
| `research/recovery/T-465-rescue-path-verification.md` | `b6c4e83823f04a3b30aa562e8bdb3bccdeb53b1098e781843c2b54305ce66185` |
| `research/recovery/T-466-rescue-adversarial-verification.md` | `933e8eafb47c52e29d7dbeb3d5de5f5e4d5bba8e7b8bc42d5c4744fd86a4e5f8` |
| `scripts/disassembly/t334_full_page_decode.py` (read-only T-334 page resolver) | `fff530b89e45684fde53639896e625279dd86fcaaeee3c377a79f9da3ded8a15` |

A32 little-endian throughout; PA-0 offsets are page offsets, APP/UPD addresses are VA
`0x40000000 + slice_offset`. Ranges are end-exclusive `[start, end)`.

---

## 2. Hypothesis 1 — the print-only RX trap

### 2.1 `0x2D38` write-by-write

`0x0DB8` loads `[0x1354] = 0x1C200` (115200); `0x0DBC` calls `0x2D38`. The complete body:

| Site | Instruction | Effect |
|---|---|---|
| `0x2D38–0x2D48` | `mov r2,#2; ldr r3,=0x0337F980; sdiv r2,r0,r2; add r3,r2,r3; sdiv r0,r3,r0` | r0 = (54,000,000 + baud/2) / baud (rounding term) |
| `0x2D4C` | `mov r2,#1` | later written to `0x910` |
| `0x2D50` | `mov r3,#0x10000000` | UART block base |
| `0x2D54–0x2D58` | `sub r0,r0,#1; str r0,[r3,#0x914]` | divisor **468 (`0x1D4`)** = round(54,000,000/115200) − 1 |
| `0x2D5C` | `strb r2,[r3,#0x910]` | **[0x10000910] = 1** (enable) |
| `0x2D60–0x2D68` | `ldrb r2,[r3,#0x901]; orr r2,r2,#1; strb r2,[r3,#0x901]` | **[0x10000901] bit 0 |= 1** (enable; read-modify-write) |
| `0x2D6C` | `bx lr` | — |

The clock literal at `[0x2D70]` is `0x0337F980` = 54,000,000. Putc `0x2D74` polls
`[0x10000911] & 0x20` and writes `[0x10000918]`; getc `0x2DB4` polls `[0x10000911] & 2`
and reads `[0x1000091C]`, else returns −1 (`0x2DCC mvneq r0,#0`).

**Answer to “are the receiver enable bits among them?”** The only enable-like writes in the
whole ROM init are the two above (`0x10000910=1`, `0x10000901 bit0=1`); the only other write
to `0x10000910` is the `0x2FFC` arm's explicit `0 → 1` toggle at `0x300C`/`0x3014`. There is
**no separate RX-enable register or TX-only register write** in the page; `0x10000911`/`0x1000091C`
are read-only status/data from the code's viewpoint (no store to either). The same enable pair
`0x910=1`/`0x901=1` is written by the UPD and APP full-duplex console open routines
(`0x40087D6C` at `0x40087DE4/DE8`; `0x4002A548` at `0x4002A5C0/5C4`), whose ISRs read
`0x1000091C` on status bit 1 (`0x40087CA4/CDC`; `0x4002A480/4B8`). The held bytes therefore
contain **no TX-only/RX-disabled configuration**; a print-only trap would have to be hardware,
not software.

### 2.2 Call graph — is `0xD9C → 0x2D38` on the path to the assert?

`0x2D38` has exactly one call site: `0xDBC` (in `0xD9C`). `0xD9C` has two callers:
`0x4B4` and `0x3040`.

```
0x0000  b 0x200                         (ROM reset vector -> reset handler)
0x02BC  mov r0,#0x10000000
0x02C4  ldr r3,[r0,#0x838]
0x02CC  beq 0x324                       (arm A: [0x10000838] == 0)
 0x0324..0x0338  set 0x1000031B/31C/32C
 0x033C  b 0x418
   0x0418..0x04AC  setup
   0x04B0  bl 0x6E4                     (template copy/zero)
   0x04B4  b 0xD9C ───────────────┐
 0x02D0..0x030C  clear 16 timers  │    (arm B: [0x10000838] != 0)
 0x0320  b 0x2FFC                  │
   0x2FFC..0x3014  0x910 = 0, then 1│
   0x302C  bl 0xAF00               │
   0x303C  beq 0x3044              │
   0x3040  bl 0xD9C ──────────────┤
                                   ▼
0x0D9C  ... 0x0DB8 ldr r0,=0x1C200
0x0DBC  bl 0x2D38                    <-- UART0 init/divisor/enables
```

- **Arm A (`[0x10000838] == 0`)**: `0x4B4 → 0xD9C → 0xDBC → 0x2D38` is unconditional.
- **Arm B (`[0x10000838] != 0`)**: `0x2FFC` calls `0xD9C` only if `0xAF00()` returns non-zero
  (`0x303C beq 0x3044` skips it). If skipped, the arm does **not** reach the media loaders
  below — it goes to the button/DEAD path at `0x3044..0x3194` — so it cannot produce the APP
  verifier assert.
- **Every media loader call site lies in `0xD9C`'s dispatch tree**: `0x5208` at
  `0xD0C/0xD40` (plus the separate `loadfw` command at `0xBC40`), `0x66CC` at
  `0x1050/0x1084`, `0x8B1C` at `0x12D8/0x1308`, `0xA8D4` at `0x11B0/0x11E0`, and `0xBA4` at
  `0x1324`. Therefore **any path that reaches the APP verifier ran `0xD9C`, and hence ran
  `0x2D38`**. The assert cannot arise on a ROM path that skipped UART0 init.
- **Independent UPD init:** under the first-stage UPD model, the startup task `0x4000125C`
  calls `0x40079F18(0, 115200, 0, 0)` at `0x40001274` **before** its boot decision at
  `0x40001390`; `0x40079F18` calls `0x40087D6C`, which writes the same `0x914/0x910=1/0x901=1`
  and registers IRQ `0x23 → 0x40087C8C`. That is a second init path, so the prompt UART is
  initialized in either the ROM-direct or UPD-first-stage model.
- **Nothing disables it before the prompt.** In PA-0 the only `0x910` writes are `0x2D5C = 1`,
  `0x300C = 0`, `0x3014 = 1` (same arm, ends 1); the only `0x901` write is `0x2D68` (OR 1).
  The APP trampoline/verifier/accept-tail has no UART-window store and only one status read
  (`0x40000748 ldrb r3,[r2,#0x911]` in the accept tail). The UPD handoff stub
  `0x400124A0..0x400124C4` has no UART-window access. UPD's only UART0-close path
  (`0x40079F84 → 0x40087E28`) is inside the pre-existing-queue-handle branch
  (`0x40079F70 beq 0x40079FD0`), skipped on the first init because the BSS clear
  `[0x400A2980,0x400CB980)` (verified) zeroes the console queue handle at `0x400BA68C`.

**Verdict (Hypothesis 1):** **NOT print-only in software.** RX uses the same enable bits as
TX; the path that reaches the assert ran the init; no later write disables RX. The electrical
RX pad/idle condition remains UNKNOWN from bytes and stays the bench's measure-first item.

---

## 3. Hypothesis 2 — gate between `0x31D8` and the first getc

| Step | Instruction(s) | Evidence / gate? |
|---|---|---|
| APP failure → SP-Boot | `0x40000788 ldr r3,=0x31D8; 0x4000078C blx r3` | literal `0x400007F0 = 0x31D8`; no conditional before the `blx` |
| Entry | `0x31D8 push {r3,lr}; 0x31DC ldr r0,=0xE163; 0x31E0 bl 0x2700` | prints `"Entering SP-Boot\n"`; no branch |
| Loop | `0x31E4 bl 0x2DF8; 0x31E8 b 0x31E4` | unconditional |
| First action of line reader | `0x2DF8 push; 0x2DFC sub sp,#0x20; 0x2E00 bl 0x26EC` | **getc call is the first call, before any comparison** |
| getc poll | `0x26EC push; 0x26F0 bl 0x2DB4; 0x26F4 cmn r0,#1; 0x26F8 beq 0x26F0` | only test is “getc returned −1” |
| getc | `0x2DB4 mov r3,#0x10000000; 0x2DB8 ldrb r2,[r3,#0x911]; 0x2DBC and r2,r2,#2; 0x2DC0 uxtb r2,r2; 0x2DC4 cmp r2,#0; 0x2DC8 ldrbne r0,[r3,#0x91C]; 0x2DCC mvneq r0,#0; 0x2DD0 bx lr` | only status bit 1; no enable write, no strap/flag read |

The script searches the four prompt path ranges (`0x31D8..0x31EC`, `0x2DF8..0x2F40`,
`0x26EC..0x2700`, `0x2DB4..0x2DD4`) for literals in `0x10004000..0x100040FF`,
`0x10000058`, `0x10000838`, `0x10001000..0x100010FF`, and for any `[base,#0x838]`
access: **none**. All branches inside `0x2DF8` occur after a received byte (CR/backspace/line
length/command parse); the first getc has no predecessor other than the entry print.

**Verdict (Hypothesis 2):** **no entry gate.** Once the APP failure tail reaches `0x31D8`, the
first getc follows without any flag, strap, GPIO, NAND, RTC, or backup-register test.

---

## 4. Hypothesis 3 — full 32-command sweep

The command table at `0xD814..0xDA14` (32 × 16-byte entries; name/+8 handler/+12 help) is walked
by `0xC500`; `0xC520` forms `index<<4`, `0xC52C bl 0x2B20` (name compare), `0xC530/0xC538`
check the comparison, and `0xC548 ldr r3,[r6,#0x10]; 0xC550 blx r3` calls the matched handler
directly. Unknown commands print `"command >%.10s< not found"` and call `help` (`0xB0A4`).
No auth/password call exists in the dispatcher.

| # | name | handler | help | operator auth gate? |
|---:|---|---|---|---|
| 0 | `cachef` | `0xB6D8` | — | none |
| 1 | `chksum` | `0xB2F4` | `chksum <addr> <size>` | none |
| 2 | `clkdump` | `0xB498` | — | none (dumps `0x10000060` range) |
| 3 | `clktree` | `0xBD68` | — | none; reads `[0x100000A0]` to choose a displayed clock value |
| 4 | `cpuinv` | `0xB658` | `cpuinv <addr> <size>` | none (dangerous primitive; not auth) |
| 5 | `cpuwb` | `0xB5D8` | `cpuwb <addr> <size>` | none |
| 6 | `dump` | `0xC930` | `dump [b|w|h|l] [<saddr> [<eaddr>]]` | none |
| 7 | `emmcid` | `0xBC6C` | — | none; media strap `[0x10000058]&4` chooses port 2/3 |
| 8 | `etfdump` | `0xAFA0` | — | none; **CoreSight hardware unlock magic `0xC5ACCE55`** to `0x10203000+0xFB0`/`0x10204000+0xFB0`; no compare/gate |
| 9 | `fill` | `0xC958` | `fill ...` | none |
| 10 | `gicdump` | `0xB450` | — | none (dumps GIC `0x10401000/2000/3000`) |
| 11 | `help` | `0xB0A4` | — | none; loops all 32 entries |
| 12 | `j` | `0xB97C` | `j <addr>` | none; no endptr check |
| 13 | `loadfw` | `0xBC04` | `loadfw` | none; header/DRAM-param/data checks only |
| 14 | `memcpy` | `0xBB9C` | `memcpy <dst> <src> <size>` | none |
| 15 | `nandblk` | `0xBB48` | `nandblk <page idx>` | none |
| 16 | `nandid` | `0xB4E8` | — | none; reads media strap `[0x10000058]`, NAND ID `[0x10004064]` |
| 17 | `nandrd` | `0xBA94` | `nandrd <addr> <page idx> <number>` | none |
| 18 | `r` | `0xC978` | `r [b|w|h|l] [<saddr> [<size>]]` | none |
| 19 | `ramcpu` | `0xB758` | — | none |
| 20 | `ramdma` | `0xAF74` | — | none; stub (`cmd.c:0x539`, prints and returns 1) |
| 21 | `rampara` | `0xBA64` | `rampara <addr>` | none |
| 22 | `ramsize` | `0xB1C4` | — | none |
| 23 | `regdump` | `0xC4F0` | — | none |
| 24 | `rtcreg` | `0xB9AC` | — | none |
| 25 | `search` | `0xC968` | `search ...` | none |
| 26 | `spiid` | `0xB4B8` | — | none; detection call `0x61E0`, no gate |
| 27 | `stkdump` | `0xB410` | `stkdump [size]` | none |
| 28 | `tlbdump` | `0xB3D0` | `tlbdump [size]` | none |
| 29 | `uartld` | `0xBCD4` | `uartld <addr>` | none (raw write primitive, not auth) |
| 30 | `usbld` | `0xB0F4` | — | none; media strap determines USB2.0/1.1 print |
| 31 | `w` | `0xC9B0` | `w [b|h|w|l] <startaddr> <val>` | none |

**Sweep findings:**
- All 32 names/handlers resolve exactly; every handler entry decodes as A32. No handler body
  loads from `0x100040xx` (the resolver load census has zero sites in `[0xAF74,0xCC00)`).
- PA-0 contains **no** `password`, `login`, `auth`, `secret`, `unlock`, or `key` string; no
  command name/help contains those terms.
- `etfdump`'s `0xC5ACCE55` is a hardware unlock constant written to CoreSight lock registers,
  not a user password/authorization check; it executes unconditionally at entry.
- `clktree`/`nandid`/`emmcid`/`usbld` read hardware/status bytes only to select displayed
  values or media detection; they do not refuse console access. `loadfw`/`rampara` validate
  data/header (normal command behavior), not an operator credential.

**Verdict (Hypothesis 3):** **no auth-gated command subset.** All 32 entries are reachable
under the same predicate (`name match`), with no password/magic operator prompt.

---

## 5. Hypothesis 4 — `0x100040xx` strap/debug-gate sweep

### 5.1 PA-0 full block census (T-334 block resolver, 55 loads / 26 offsets)

Using the committed T-334 resolver over the whole page (hash-pinned above), resolved loads
from `[0x10004000,0x100040FF)`: **55 loads at 26 offsets**.

| Offset(s) | Count | Sites | Role / branch use |
|---|---:|---|---|
| `+0x00` | 5 | `0x24E0,0x440C,0x441C,0x4828,0x9904` | media/engine command/status polls (`0x24E0 tst #2; 0x440C ands #0x40000; 0x4828 loop; 0x9904 tst #2`) — not console |
| `+0x48` | 9 | `0x38F8,0x3AEC,0x55D4,0x61F0,0x86FC,0x95C8,0x9604,0x9638,0x96A0` | SPI/peripheral control RMW (T-087 pin-mux block shares this address; no console path) |
| `+0x54` | 2 | `0x25D4,0x25E8` | boot-status getter/RMW; bit 8–11 media second-copy (`0x0D24→0xC70`, `0x1068/0x11C4/0x12EC→0x1340`; bits 9/10/11 at `0x8B50/8BB4/8C0C/0xA920/0xA940/0xA9A0`) — not console |
| `+0x64` | 8 | `0x383C,0x3A84,0x3BB8,0x3BC4,0x3BCC,0x3BD0,0x48CC,0x49C4` | NAND ID byte reads — detection/printing |
| `+0x71` | 3 | `0x547C,0x5B48,0x60EC` | SPI bus/CS control bits |
| `+0x74,+0x75,+0x7B` | 4 | `0x5588,0x55BC,0x54AC,0x616C` | SPI/peripheral config/status |
| `+0x80,+0x84..0x86,+0x8A,+0x90..0x95,+0xAA` | 18 | `0x82DC,0x8FE4,0x90C4,0x91E8,0x91C8,0x97A4,0x975C,0x9278,0x901C,0x923C..0x9270,0x90EC,0x94F4,0xA178` | eMMC/SD controller/config/status — media drivers |
| `+0xD4..+0xD9` | 6 | `0x3C64,0x3C6C,0x3C74,0x3C7C,0x3C84,0x3C8C` | NAND ID bytes 0..5 |

**No PA-0 read of `0x100040B4..0x100040C3`** (0 loads; and no raw word in that range is a
literal address either). **No PA-0 load site lies in the prompt path** `0x31D8..0x2DD4`, and
no load site lies in any command handler body. `0x10004054` is read only via getter `0x25D0`
(11 call sites, all media/board decisions) and RMW helper `0x25E0` (11 store sites, bits
0..3/copy-status); no reader branches into or out of console init. `0x10004054` has no literal
word in the page.

### 5.2 UPD first-stage known strap reads

| Read | Site | Branch/consequence |
|---|---|---|
| `[0x10004054]` bit 7 (force-card/skip auto-boot) | `0x400009DC bl 0x4006B194; 0x400009E0 tst r0,#0x80; 0x400009E4 bne 0x40000D0C` | skips auto-boot → card/update path (forbidden path; not a console gate) |
| `[0x100040B4..B8]` (button/strap config) | `0x400009EC ldrb r1,[r3,#0xB4]`; `0x400009F4 ldrb r2,[r3,#0xB5]`; `0x40000A04 beq 0x40000C68` | skips button loop if B4==0; button gate can print `"skip load FW"` to card path; no console enable |
| `[0x100040B9..C3]` (card filename bytes) | UPD path builder (`0x40000F0C..0x40000FE8`) | builds card filename; not console |
| other getter `0x4006B194` call sites (22 total) | `0x400009DC` is the boot-selector bit7 site; remaining sites read bits 0–6/byte masks for media/board logic | no console enable; prompt path `0x400009C4→0x400007F4→0x40009C48` reads none |

**Verdict (Hypothesis 4):** **no debug/console-enable strap found.** The `0x100040xx` block is
a shared controller/status/ID area; its boot-relevant fields (`0x10004054`, B4..B8, B9..C3)
gate image selection/card naming only. The SP-Boot console itself is entered from the APP
failure tail without reading this block.

---

## 6. Hypothesis 5 — APP-side console

### 6.1 Normal-boot path

- **Reset registers the init function:** `0x40001034 b 0x400037E8`; `0x40003B40
  ldr r0,=0x40003498`; `0x40003B48 b 0x4001F8CC`; `0x4001F8CC` stores the pointer at
  `0x40E4AEB4`, later consumed by `0x4001F8DC` (the normal-init registration path). The
  early reset function also sets the boot-mode byte `0x40E38074` at `0x400039BC` from
  `0x4001D0DC & 1` (after `0x400039AC bl 0x4001D0DC`). That byte is a boot-mode selector, not
  an auth key.
- **UART init is unconditional:** `sysAppInit` `0x40003498` calls `0x4000E2E8` at `0x400034D0`
  with channel 0, 115200 (`r1=0x1C200`), before the boot-mode branch. `0x4000E2E8` opens
  channel 0 at `0x4002A548` (`0x4002A5C0 strb 0x910=1`, `0x4002A5C4 strb 0x901=1`), installs
  IRQ `0x23 → 0x4002A468` (`0x4002A590/598`; ISR reads status `0x10000911` bit 1 and data
  `0x1000091C` at `0x4002A480/4B8`), and installs the getc chain:
  `0x4002A688` writes `0x4000E5C8` to `[0x40E4B3B4+4]` (`0x4000E428/42C`); `0x4002A650` (default
  getc) calls `[+4]`; `0x4000E5C8` calls `0x4000E55C` (channel-0 queue getc) unless a fault
  override is installed.
- **`cmdTaskInit` is on both boot-mode branches:** `sysAppInit` at `0x400035FC/3600` reads
  `[0x40E38074]`; `0x40003608 beq 0x4000361C` (flag==0) and `0x4000360C bl 0x401EFC90`
  (flag!=0), returning early at `0x40003618 b 0x40003740`. The zero path 0x4000361C..0x40003700
  has **no conditional branch**; it calls `appInit` at `0x40003700` (`0x400F86F4`), and
  `0x400F8754/8758` sets the stack size `0x4000` then calls `0x401EFC90`. `0x401EFC90` is
  found only at `{0x4000360C, 0x400F8758}`. Therefore the `"Cmd"` task is created regardless
  of the boot-mode byte.
- **Cmd task chain:** `0x401EFC90` creates thread `"Cmd"` (literal `0x40B311BA`) with entry
  `0x401EFC38` via `0x4000C420`; `0x401EFC38` registers the base command array `0x40D7ABB8`
  (5 nodes: `help`, `ver`, `hwver`, `mapExe`, `mapVar`) through `0x401EFC18`, registers fault
  console hooks, then calls `0x401EFB1C`. `0x401EFB1C` calls line reader `0x401EF994`, which
  calls `0x4002A650` getc; on a line it calls dispatcher `0x401EFACC`
  (`0x401EF388` tokenizer + `0x401EFA00` handler lookup). There is no credential check in
  this chain and no pass/auth/login strings in the `cmd_parse.c` area.
- **Fault console (`DEAD>`):** `0x401EFB48` installs polled getc `0x40296BB8` via
  `0x4000E620` (the override at `[0x40E490A4+0x80]`), writes `DEAD>` and enters the same
  `0x401EFB1C` loop; `0x40296BB8..BD4` polls `0x10000911` bit 1 and reads `0x1000091C`. It is
  reached on a fault hook, not gated by an operator password.
- **Flag `0x40D7ABA8`** (initial word `0x1`, +4=`0x3D0900`, +0x70=`0x1F00`) is checked by
  `cmdTaskInit` only after thread creation (`0x401EFD10`); it invokes `0x401EF13C`, the
  watchdog/timer helper family, **not** a gate that skips input. (T-177 covers the timer
  consumer.)

**Verdict (Hypothesis 5):** **APP-side console FOUND-and-UNGATED in software.** It is a
normal-boot UART0 command task over the same `0x100009xx` console block; the `0x40E38074`
boot-mode and `0x40D7ABA8` byte do not gate console creation or input. Hardware pad
availability remains the bench question.

---

## 7. Rescue-day consequence (bench-readable)

| Scenario | What the capture shows | What it means / action |
|---|---|---|
| **Ungated (byte-supported)** | Listen-only: `cksum: da0e != 8e05`, `can't recovery`, `(1)ASSERT:load failed`, `Entering SP-Boot`, `SPBoot>`. After typing `r l 0x40000b94 4` + Enter: `..dump[40000b94]sz0x4` and a line with `00008e05`. | Console and RX are live; proceed with the four-command card. |
| **Print-only RX trap (software)** | Banner and `SPBoot>` appear, but no echo/dump line ever follows any typed command. | **Not supported by held bytes** (no TX-only register write; same enables as UPD/APP). Treat as hardware RX pad/line/voltage or wrong RX pad/wiring; measure RX pad and check Bus Pirate TX→camera RX/1 kΩ path before concluding a gate. |
| **Entry gate** | Banner/print may appear but `SPBoot>` prompt never arrives or the loop never reads. | **Not supported by bytes**; the `0x31D8→0x2DF8→0x26EC→0x2DB4` path has no gate. Check whether the camera actually reached the APP failure tail/CPU state, or whether console template initialization (`0x6E4` path) failed. |
| **Command-subset auth gate** | An individual command replies with a password/auth prompt or `command >...< not found` / help. | **Not supported by the 32-entry sweep**; all names dispatch directly; no auth strings in PA-0. Check command spelling/0x prefix/lowercase `l`/`w` width (`w`=2, `l`=4). |
| **APP-side console after UI boots** | After stock UI, typing `help`/Enter prints the APP command list (`help`, `ver`, `hwver`, `mapExe`, `mapVar`, plus registered command nodes). | APP console is present and ungated in software. If silent, suspect hardware UART pad/mux state or that normal sysAppInit did not run; no password gate in bytes. |

**Minimal bench order (unchanged):** disassemble/probe with battery out → measure RX pad
voltage/idle (PA-0 sets no pull) → listen-only capture (settles 8N1, watchdog idle, IRQ
behavior) → only then drive RX through 1 kΩ with the four commands. The first typed `r l`
line is the RX test; the held bytes say it should answer, so silence would redirect to
hardware/connection checks rather than to a software gate.

---

## 8. Pre-handoff self-check

1. **Bytes/operands/ranges:** every quoted instruction was read from the exact slice/word;
   PA-0 offsets, APP/UPD VA distinguished. `0x2D38`'s three register writes were decoded
   individually (`0x914=468`, `0x910=1`, `0x901 |= 1`); `0x2D74/0x2DB4` status/data offsets
   verified; `0x25D4/0x25E8` getter/RMW and `0x1C200/0x337F980` literals verified.
2. **Branch/CFG:** reset 0x200→0x2BC arms; 0x4B4→0xD9C→0xDBC→0x2D38; 0x2FFC→0xAF00→0xD9C
   conditional; all media-loader callsite sets; APP failure→0x31D8→0x2DF8→0x26EC→0x2DB4;
   APP sysAppInit two branches→cmdTaskInit; no conditional between 0x4000361C→0x40003700 or
   appInit→cmdTaskInit. All asserted with raw branch arithmetic.
3. **Source→destination/length flow:** `0x2D38` writes are byte/word exact; RX data is read
   from `0x1000091C` after bit1; command table entries are 16-byte records and handler at
   `+8`; 0x10004054 getter reads halfword +0x54, RMW read-modify-writes +0x54; APP base
   command nodes and thread name/entry addresses resolved from literals.
4. **Credible alternatives:** (i) reset arm `[0x10000838]!=0` with `0xAF00()==0` skips 0xD9C,
   but that arm cannot reach the media loaders/APP verifier; (ii) a direct UPD-first-stage
   boot runs UPD `uartInit` before the boot decision; (iii) a hardware RX pad/floating level
   can make an otherwise-ungated console appear deaf (explicitly UNKNOWN); (iv) an indirect
   function-pointer caller of the UPD UART pause/close routines is a stated blind spot (they
   are not on the traced handoff chain).
5. **Labels/stop conditions:** all inputs hash-pass (no BLOCKED); 357 PASS / 0 FAIL; no live
   work, camera, build, flash, or Linear write; UNKNOWN electrical/trap residuals kept UNKNOWN.

---

## 9. Handoff / next smallest experiment

- **Deliverables:** this report + `scripts/disassembly/t467_console_gating_evidence.py`
  (357 PASS, 0 FAIL, deterministic).
- **Answers:** assert-path console **UNGATED** in software (RX enabled by the same init pair;
  no entry gate; no command auth; no debug/console strap); **PRINT-ONLY not supported by
  bytes** (hardware RX pad still to measure); APP-side console **found-and-ungated** in
  software (`Cmd` task + UART0 chain; `DEAD>` fault path separate).
- **Next smallest experiment (offline/owner decision, HOLD stands):** none on the camera;
  at the bench, use the existing listen-only capture, then the single `r l 0x40000b94 4`
  line as the RX test. If the prompt appears but that line gets no dump, measure the RX pad
  level/continuity and Bus Pirate TX path — the held bytes do not support a software gate.
