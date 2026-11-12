# T-041 — Early boot and cold-recovery selection (X half / X-HF1)

Analyst: disassembly-analyst (fresh instance B), T-041. Static, offline, read-only.
No REA/Ghidra, no shared mutable analysis database, no extraction, no execution/emulation,
no device/media interaction, no network. `firmware/original/` opened read-only; hashes verified below.

**Question (one, falsifiable).** What selects the updater vs the main application *before*
main-application execution, and can the supplied primary artifacts establish a recovery stage
that is invocable independently of the installed main application?

---

## 1. Inputs, provenance, mapping

| Label | File | Size (bytes) | SHA-256 (re-verified here) |
|---|---|---|---|
| UPD | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 (`0xA2A00`) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| ORIG 2.00 | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 (`0x9E1D66A`) | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| ORIG 1.01/1.20/1.30 | `firmware/original/<ver>/FPUPDATE.DAT` | see §2 | `a0276f25…0777d` / `a130ceae…49ac3` / `72d20d9c…040b` (all match) |

All four container hashes and the UPD slice hash reproduce. The frozen region
`[0x200,0xA2C00)` hashes identically in all four versions (recomputed here), confirming
`findings/confirmed.md` items 4 and 12.

Conventions: `f` = slice-relative offset; `file(UPD) = f + 0x200`; `file(APP) = f + 0x8FE3D20`;
`VA = 0x40000000 + f` is a **PROVISIONAL virtual/link mapping**, not a physical address
(`confirmed.md` item 13). All ranges are `[start, end)`, end-exclusive.
Tools: Python 3.14.6, Capstone 5.0.7 (`CS_ARCH_ARM`, `CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN`),
`shasum -a 256`, `xxd`. No target bytes were executed or emulated.

---

## 2. Result

**INCONCLUSIVE — the decisive selector is not in the supplied artifacts.**

The two supplied executables are *peer* reset-entry images linked at the same VA
`0x40000000`, built from the same iCatch startup skeleton, each with its own vector table and
`VBAR` write. Neither contains a transfer into the other; no package metadata names the updater,
and no field carries a load/entry address (no field is identifiable as a boot priority). The updater's update/boot path is
gated by SoC state (`0x10001300`, board/media straps, a predecessor-supplied path string) that the
updater itself never writes. Therefore the artifacts show an **external predecessor is required**,
but do not contain it; and nothing demonstrates that any stage survives a corrupt main application.

Not FAIL: no primary evidence shows updater entry *depends on* the installed main (§6).
Not PASS: no selection edge, surviving-stage evidence, or restore dependency is demonstrated.

---

## 3. Bounded stage/package inventory (what is actually bytes here)

| Stage / structure | Exact range (file) | Grade | Basis |
|---|---|---|---|
| Container header | `[0x000,0x200)` | CONFIRMED present | magic `SUNP BURN FILE\0\0`; length `0x09E1D16A`; six slots at `0x14..0x28` |
| **Updater image** | `[0x200,0xA2C00)` | CONFIRMED present | 7-word A32 vector table + FIQ stub; reset path; byte-identical in 4/4 versions |
| HDR1 | `[0xA2C00,0xA3C00)` | CONFIRMED present | `SUNP BURN HDR 1`; `+0x20=5`; `+0x40=0xFFFFFFFF`; `+0x74=0x07800000`, `+0x78=0x00A00000`, `+0x7C=0x04000000`, `+0x80=1` |
| HDR2 | `[0xA3C00,0xA3D20)` | CONFIRMED present; semantics UNKNOWN | `SUNP BURN HDR 2`; count 2; records at `+0x20` and `+0xA0` (0x80 stride), `XOR 0x7A` gives `060916:build<sign>a?` / `…b?` (`0x7A` fill) — T041-9 |
| FAT16 volume A | `[0xA3D20,0x78A3D20)` | CONFIRMED present | BPB `bps=512 spc=4 resv=1 nfats=2 rootent=512 totsec=245760 fatsz=240`; root = one DIR `RO_RES` |
| FAT16 volume B | `[0x78A3D20,0x82A3D20)` | CONFIRMED present | BPB `bps=512 spc=2 resv=1 nfats=2 rootent=512 totsec=20480 fatsz=40`; root = one DIR `USER_RES` |
| `firstburn` record | `[0x82A3D20,0x82A3D320)` text, region to `0x82C3D20` | CONFIRMED present; two values unexplained | `firstburn\n2084976\n9497344\n4194304\n33554432\n` (11 nonzero words total) |
| Linux zImage | `[0x82C3D20,0x84C0D90)` | CONFIRMED present (item 14) | not re-derived here |
| SquashFS 4.0 | `[0x86C3D20,0x8FD2820)` | CONFIRMED present (item 14) | not re-derived here |
| **Main application** | `[0x8FE3D20,0x9E1C120)` | CONFIRMED present | vector table + reset; matches item 12 hash |
| HDR3 name list | `[0x9E1C120,0x9E1CA70)` | CONFIRMED present | count 21; all `A:\RO_RES\…` / `B:\USER_RES\…` (names only) |
| DRAMPAR3V | `[0x9E1CA70,0x9E1D16A)` | CONFIRMED present; DETECTED DDR-config pattern | `DRAMPAR3V` + byte `0x03` then address/value-shaped 16/32-bit pairs (values like `0x40008510`, `0x8A004088`) |
| Trailer | `[0x9E1D16A,0x9E1D66A)` | CONFIRMED present; crypto meaning UNKNOWN | 0x500 bytes; nonzero runs `(0,19)(20,46)(67,230)(308,5)(336,4)…`; `+0x150=0x09E1D16A`, `+0x154=0x100`, `+0x158=1`, `+0x15C=1` |
| DRAM handoff struct | runtime `0x3F00D000..0x3F00D014` | DETECTED (code only) | written by `0x4001219C`, read by startup task; **not in any file** |
| First-stage / ROM / boot selector | — | **ABSENT (scoped search)** | §8 N1–N3 |

Structural fact worth recording: the header's six slots name HDR1, HDR2, the main application,
`firstburn`, HDR3 and DRAMPAR3V. **No slot names the updater.** Its extent is the implicit gap
between the end of the header (`0x200`) and HDR1 (`0xA2C00`). The package therefore carries no
record for the updater — no name, load address, entry, length field or checksum row.

---

## 4. Boot-relevant code map (exact words and ranges)

### 4.1 Both images are reset-entry peers at VA 0x40000000

*Updater vectors* — file `[0x200,0x220)`, words:
`EA0000CE EA00008F EA000092 EA000099 EA00009C EA0000A0 EA0000B9 E24EE004`.
Relative targets `0x340 0x248 0x258 0x278 0x288 0x29C 0x304`; word 0 = `b 0x40000340`;
`0x1C = E24EE004` (`sub lr,lr,#4`, FIQ stub).

*Updater reset* — file `[0x540,0x5C0)`:
`EE101FB0` = `mrc p15,0,r1,c0,c0,5` (**MPIDR**; not MIDR, whose selector is `c0,c0,0`);
`E300D000`/`E343DF01` = `sp=0x3F010000`; `E3110001 tst r1,#1`; `124DDB02 subne sp,sp,#0x800`;
banked stack setup via `msr cpsr_c,#0xd2` / `cps #0x11/#0x17/#0x1B/#0x13`; stack fill
`0xEFEFEFEF`; then `E3003000`/`E3443000`/`EE0C3F10` = `VBAR = 0x40000000` at file `[0x5B0,0x5BC)`
(`mcr p15,0,r3,c12,c0,0`).

*Updater core fan-out* — file `[0x5C0,0x5EC)`: `EE100FB0` (MPIDR), `E3100003 tst #3`,
`1A000000 bne 0x400003D0` (secondary), `EA00000D b 0x40000408` (primary); secondary path polls
`ldr r1,[0x100002F0]` (`E59012F0`) and executes `E12FFF11 bx r1` at file `[0x5E8,0x5EC)`.

*Main application* — file `[0x8FE3D20,0x8FE3D24)` word `EA0003AE` → `0x40000EC0`;
reset file `[0x8FE4BE0,0x8FE4BF0)` = `EE101FB0` (MPIDR), `E300D000`, `E343DF01` (`sp=0x3F010000`),
`E2111003 ands r1,r1,#3`; `VBAR` write at file `[0x8FE4C4C,0x8FE4C5C)` =
`E3003000 E3443000 EE0C3F10 F57FF06F`.

Because both install `VBAR=0x40000000` and both vector tables live at offset 0 of their own bytes,
**the two images cannot be resident at that VA simultaneously**; one must load the other or a
predecessor must choose one. No literal or `movw`/`movt` reference to the other image's reset was
found in either image. The one numeric branch to `0x40000EC0` (UPD `f=0xE2C`, word `0x1A000023`,
`bne`) resolves **inside UPD** to `f=0xEC0` under the shared link base — see the overlap trap in
§8 N3. The choice is therefore external to both.

### 4.2 The updater's update/boot path is governed by state it does not write

Startup task `0x4000125C` (slice `[0x125C,0x1398)`, file `[0x145C,0x1598)`). The reset path
(`0x434 b 0x13CC`) runs a chain of init calls, then loads the literal `0x4000125C` at `f=0x1400`
(file `[0x1600,0x1604)`) and tail-branches to `0x40082210` at `f=0x13F8` (registration/scheduler
entry; its body was not traced — T033 V3-1 keeps this PROVISIONAL). The task performs a
DRAM-parameter restore and then calls the boot decision with `EBFFFD8B bl 0x400009C4` at file
`[0x1590,0x1594)`.

Boot decision `0x400009C4` (slice `[0x9C4,0x10EC)`, file `[0xBC4,0x12EC)`):
`E92D4FF0` prologue; `E59F371C` → literal `0x10001000`; `E5933300 ldr r3,[r3,#0x300]`
(**0x10001300**); `0A0001B8 beq 0x400010C0`.

* **Gate:** `0x10001300 == 0` → return almost immediately (`0x10C0`: `bl 0x40069374`, return).
  Non-zero → full update/boot decision. **Opposite polarity:** the startup task's DRAM-param
  restore at `f=0x12A0` runs only when the same word is **zero**. So `0x10001300` is not simply an
  "update mode" flag; its meaning is UNKNOWN. The value is **read twice in the whole image**
  (`f=0x9D0`, `f=0x129C`) and **no writer was found** in either supplied image by
  base+offset tracking or literal enumeration (§8 N5; computed addressing is a blind spot).
* **Card-path bit:** `0x9DC bl 0x4006B194` then `E3100080 tst r0,#0x80`; bit 7 of the 16-bit
  register `0x10004054` forces the card path at `0xD0C`. `0x4006B194` is exactly
  `E59F3004 / E1D305B4 ldrh r0,[r3,#0x54] / E12FFF1E` with literal `0x10004000`
  (slice `[0x6B194,0x6B1A4)`, file `[0x6B394,0x6B3A4)`, literal at `f=0x6B1A0`). The main app has an
  identical accessor at slice `[0x7F4,0x804)` (file `[0x8FE4514,0x8FE4524)`), used with `tst r0,#2`.
* **Board straps:** bytes `0x100040B4`, `0xB5`, `0xB6`, `0xB7` read at `f=0x9EC..0xA08`; the high
  nibble of `0xB7` is mapped through a 12-entry table to timing values (`0xC8`, `0x3E8`, `0xBB8`, …)
  at `f=0xA14..0xA48`.
* **Media strap:** `mov r3,#0x10000000` / `E1D315B8 ldrh r1,[r3,#0x58]` / `and r3,r1,#0xE0` at
  `f=0xC80..0xC88`; the masked value selects one of five distinct media-init functions across six
  strap values: `0x2BDE8` (`&0xE0==0`, r0=1; `0x40`, r0=2), `0x1BE6C` (`0x20`), `0x1BAA8` (`0x80`),
  `0x1D7F0` (`0xA0`), `0x1DBE8` (`0xC0`); other → "IOtrap %x unknown media" (`0x4008F07A`).
* **Predecessor-supplied path:** at `f=0xF0C..0xF44` the code reads a NUL-terminated byte string
  from `0x100040B9` (bounded by `0x100040C1`) and a second fragment from `0x100040C1..0x100040C4`,
  assembles it into the path buffer and appends `.brn`. The buffer is pre-filled with the constant
  `D:\firmware.brn` (literal `0x4008F105` at `f=0x110C`) at `f=0xD0C..0xD18` and then modified.
* **Card update and fallback:** `EB003B08 bl 0x4000FC70` at file `[0x1248,0x124C)`; on failure
  `EB003879 bl 0x4000F270` at file `[0x1284,0x1288)`; then a reboot block writes
  `0x10005000+0x105=0`, `0x10000030=8`, `0x10000034=8`, `0x10005000+0x100=2` and calls
  `0x400874E8` (`f=0x1094..0x10BC`).

Strings in that routine: `Button pressed`, ` for %d/%d ms`, `skip load FW`, `IOtrap %x unknown media`,
`no FW`, `SD1 detect fail`, `SD2 detect fail`, `card file %s`, `file not exist`, `reboot`,
`cardISP fail %x`, `FW boot error %x`, `D:\firmware.brn`.

### 4.3 The updater contains a raw-image boot mechanism (entry edge UNRESOLVED)

`0x4000F270` (slice `[0xF270,0xFBE8)`, file `[0xF470,0xFDE8)`; entry `0xF270`, epilogue `0xFBE4`)
resolves a token or path:

| Token (literal) | Value mapped | Site |
|---|---|---|
| `:RAWCBOOT0..5` | `0x10000000,0x20000000,0x30000000,0x40000000,0x50000000,0x60000000` | `f=0xF298..0xF338` |
| `:DEF_FW1` / `:DEF_FW2` | `0x01000000` / `0x02000000` | `f=0xF350` / `f=0xF36C` |
| `:DEF_RAWC` / `:MB_RAWC` | `0x08000000` (prefix match) | `f=0xF374..0xF394` |
| `:NO_BOOT` | compared at `f=0xF588` | `0xF588` |

It then obtains a BootInfo record (`EB003488 bl 0x4001C78C` at `f=0xF564`), reads the image
(open `0x4004061C` at `f=0xF79C`, read `0x4004073C` at `f=0xF7CC`), performs cache maintenance
across `0x20000` bytes (`f=0xF76C..0xF778`), writes the selected slot index into bits `[6:4]` of
`0x10004054` (`E7E20E54 ubfx r0,r4,#0x1c,#3` … `EB016DDC bl 0x4006B1A4` at `f=0xFA20..0xFA30`),
sets/clears bits `0x80/0x82` of the same register (`f=0xFB38`), and creates a thread named
`boot` (literal `0x400914F0`) at `f=0xFBAC` with entry `0x4000F1B0`.

Edge-by-edge graph for the only candidate control-transfer found (all links static, none observed):

```
[UPD] shell/command table ──> 0x4000F270 ──> BootInfo get 0x4001C78C ──> record {ofs,size,...}
                                      └──> storage open/read 0x4004061C / 0x4004073C
                                                │  (destination/buffer identity UNKNOWN)
                                                v
                          thread "boot" 0x4000F1B0
                             ├─ memcpy(0x3F000000, [[0x400A2CB8]+4]+0x800, 0x4000)   DIRECT
                             ├─ stores 0x3F0001FC / 0x3F0001F8                        DIRECT
                             └─ bl 0x4001219C (f=0xF248, file [0xF448,0xF44C))
                                        ├─ logs/clears caches over r6, 0x800 bytes
                                        ├─ stores 0x3F00D000..0x3F00D014               DIRECT
                                        └─ blx r6   (f=0x12358, file [0x12558,0x1255C), word E12FFF36)
                                                     r6 = arg1 = [[0x400A2CB8]+4]
                                                     = a 0x10000-byte heap buffer
                                                     ──> UNKNOWN: executable stub, ISP entry,
                                                         or callback; no reachability shown
```

The same `0x3F00D000` structure is consumed by the startup task **when `[0x10001300]==0`**
(the `bne 0x1388` at `f=0x12A4` skips the block otherwise): it loads
`[0x3F00D000+0xC]`/`[+0x10]` as pointer/length, compares 8 bytes with `DRAMPAR3`
(literal `0x4008F1AD`, `f=0x1320`), copies `len` bytes to `0x3F000200` and zero-fills the rest
(`f=0x1344..0x1358`). This is a **volatile DRAM handoff**, not a persistent stage. Its exact
field semantics and the polarity of the `0x10001300` gate are UNKNOWN.

---

## 5. Claim table

| ID | Claim | Grade | Evidence (exact) |
|---|---|---|---|
| T041-1 | UPD and APP are both A32-LE **reset-entry peer images** linked at VA `0x40000000`, with the same startup skeleton (MPIDR, `sp=0x3F010000`, `VBAR=0x40000000`) and cannot be co-resident there. | **CONFIRMED** (bytes) | §4.1 words/ranges; `t041_negatives.py` N1 |
| T041-2 | Container metadata contains **no record naming the updater** and **no field carrying a load address or entry point** for either image; no field is identifiable as a boot-priority selector. | **CONFIRMED** (bytes; meaning of unexplained fields remains UNKNOWN) | §3; `t041_negatives.py` N2; header slots `0x14,0x18,0x1C,0x20,0x24,0x28` |
| T041-3 | The updater's update/boot path is gated by state it does not originate: `0x10001300` (2 reads, no writer found in either image), straps `0x100040B4..B7`, `0x10000058[7:5]`, path fragment `0x100040B9..0x100040C4` (all read-only in both images). `0x10004054` is read for the card-path bit and boot index **and** written by the raw-boot path (bits `6:4`, `0x82`). | **CONFIRMED** (bytes) | §4.2; `t041_state.py`; `t041_negatives.py` N5 |
| T041-4 | The updater contains a raw-image boot mechanism (token table, BootInfo get/set, file read, cache maintenance, DRAM handoff, indirect `blx`). **Whether it enters the main application is UNKNOWN.** | **CONFIRMED** (code presence) / **UNKNOWN** (handoff) | §4.3; `blx r6` word `E12FFF36` at f=0x12358, file `[0x12558,0x1255C)` |
| T041-5 | The updater contains **no reference to the main image's container offsets** (`0x8FE3D20`, `0x9E1C120`, `0x9E1D16A`) and **no literal/movw-movt reference to `0x40000EC0`**. A "value inside the APP VA range" test is unsound because both images link at `0x40000000` and UPD's BSS extends past its slice (worked example in §8 N3). | **CONFIRMED** (scoped negative) | `t041_negatives.py` N3 |
| T041-6 | Exactly **two** strict A32 vector signatures (7 `b` + `E24EE004`, 1 MiB forward window) exist in the whole 165.8 MB file: file `0x200` and `0x8FE3D20`. | **CONFIRMED** (scoped negative) | `t041_negatives.py` N1: hits = 2 |
| T041-7 | **What selects updater vs main is not present** in any supplied artifact. | **UNKNOWN** | §6 ledger; no selector bytes found |
| T041-8 | No stage or datum is demonstrated to **survive a corrupt main**: the handoff is DRAM, the BootInfo medium is UNKNOWN, and the package has no partition/flash map. | **UNKNOWN** | §7 |
| T041-9 | HDR2's two records are `XOR 0x7A`-obfuscated build/signature records (`060916:build<sign>a?` / `…b?`). | **DETECTED** (decode reproducible; meaning UNKNOWN) | `t041_inventory.py` S2; literal `0x7A` fill |
| T041-10 | Whether the camera ever executes UPD as a resident bootloader (vs. a host-downloaded ISP/burn stub) is not established. | **UNKNOWN** | UPD is a reset image with a boot path, but also has `isp`/USB vendor handlers and sits in a burn file |
| T041-11 | UPD slice is **not a complete memory image**: code references `0x400A3A6C`, beyond region end `0x400A2A00`; ~`0x106C` bytes of BSS tail are absent from the package. | **CONFIRMED** | refs at `f=0x1C814`, `f=0x1C9B8`; region `[0x200,0xA2C00)` |
| T041-12 | No primary evidence was found that updater entry **depends on a functioning installed main**. | **CONFIRMED** (scoped negative) | T041-5, T041-6, §6 |

---

## 6. Selection-dependency ledger

### Updater entry (VA `0x40000000`, vector 0 → `0x40000340`)

| Link | Status | Evidence / gap |
|---|---|---|
| Bytes that place UPD at `0x40000000` and release cores there | **REQUIRED, ABSENT** | no loader/ROM bytes in any supplied file; physical mapping UNKNOWN (`confirmed.md` 13) |
| Gate value `0x10001300` | **REQUIRED, EXTERNAL** | read at `f=0x9D0`,`f=0x129C`; **no writer found** in UPD or APP (N5 locator; computed addressing is a blind spot) |
| Board/media straps `0x100040B4..B7`, `0x10000058` | **REQUIRED, EXTERNAL** | read in UPD; not written by either image (N5) |
| Boot path fragment `0x100040B9..0x100040C4` | **REQUIRED, EXTERNAL** | read/copied at `f=0xF0C..0xF44` |
| Zeroed BSS tail beyond `0x400A2A00` | **REQUIRED, UNKNOWN provider** | T041-11 |
| DRAM initialised before stack/handoff use | **PARTIAL IN-IMAGE** | reset calls `0x6F4`/`0x724` (roles unresolved); startup consumes a DRAM-param blob |
| Any dependency on APP code/data | **NOT DEMONSTRATED** | T041-5: no APP container-offset reference; VA overlap makes range tests unsound (§8 N3) |

### Main-application entry (VA `0x40000000`, vector 0 → `0x40000EC0`)

| Link | Status | Evidence / gap |
|---|---|---|
| Selector that prefers APP over UPD on a healthy device | **REQUIRED, ABSENT** | no package record, no code in either image |
| Loader/placement at `0x40000000` | **REQUIRED, ABSENT** | same gap as UPD |
| APP's own early state | in-image | `VBAR`, MPIDR, cache/MMU setup (items 16–18) |

**Net:** the updater does not select itself, and the main app does not select the updater.
Both are *candidates* for a predecessor that is not supplied. The strongest positive statement the
bytes support is: **the updater's update mode is not reachable from its own code alone** — it
requires an external word/straps/path, i.e. a predecessor's cooperation.

---

## 7. Persistence ledger (what would survive a corrupt main)

| Item | Persistent? | Evidence |
|---|---|---|
| DRAM handoff `0x3F00D000` (+pointer/length) | **NO** (volatile) | written/read in DRAM; cleared by power loss by definition |
| `0x10001300`, `0x10004054`, `0x10000058`, `0x100040B4..C4` | **UNKNOWN** | SoC register/strap state; no retention semantics in the artifacts |
| BootInfo records (6 slots, `0x4001C78C` get / `0x4001C958` set) | **UNKNOWN** | API/strings confirmed; backing medium (SPI/NAND/eMMC) not established; `disk_cmd_rawc.c` string only |
| Updater image itself | **UNKNOWN** | present in the burn file; no partition table or flash offsets in the package; whether it is burned to flash at all is not shown |
| Main application | **UNKNOWN** | same |
| `firstburn` geometry / HDR1 / trailer | not a stage | metadata only; trailer crypto meaning UNKNOWN |
| Backup/rollback copy | **not found** | no second copy of either image; the only such code copy found is `memcpy(0x40A00000/0x40B00000, 0x40000000, 0x8000)` at `f=0xE03C..0xE05C` inside a `disk_cmd_rawc`-cluster routine (purpose UNKNOWN; bounded search) |

No evidence establishes **cold recovery independent of the installed main**.

---

## 8. Scoped negatives and blind spots

* **N1 (third-stage search, A32 vectors):** strict signature `7×b + E24EE004`, all seven relative
  targets within 1 MiB forward, over the whole 2.00 file → **2 hits only** (the two known images).
  *Blind spots:* Thumb-only or AArch64 entry stubs, images using a different FIQ/vector
  convention, compressed content (SquashFS), encrypted/obfuscated regions, and any stage that does
  not begin with a vector table. Not a proof that no other code exists.
* **N2 (metadata load/entry search):** aligned-word search for `0x40000000`, `0x40000340`,
  `0x40000EC0`, `0x8FE3D20`, `0x200`, `0xA2C00`, `0x9E1C120` in header/HDR1/HDR2/firstburn/HDR3/
  DRAMPAR3V/trailer. Only the expected header slot values and two `0x40000000` words inside
  DRAMPAR3V (DDR register/value blob) appear. *Blind spots:* non-u32 encodings, computed or
  relative offsets, semantics of unknown fields.
* **N3 (cross-image reference, overlap-aware):** UPD has **0** PC-relative literal references to
  the APP container offsets `0x08FE3D20`, `0x09E1C120`, `0x09E1D16A`, and **0** literals equal to
  `0x40000EC0`. *Worked example of the trap:* UPD `f=0xE2C` word `0x1A000023` is `bne 0x40000EC0`,
  numerically identical to the APP reset, but under the shared link base it is an intra-image
  backward branch to UPD `f=0xEC0` (the media-strap block); the same holds for UPD `f=0x0` →
  `0x40000340`. UPD's own BSS also extends past the slice (`0x400A3A6C`, `0x400BB860`), so an
  "inside the APP VA range" test is unsound and was withdrawn. *Blind spots:* computed addresses,
  table/indirect dispatch, a different runtime mapping, cross-image calls via a shared register.
* **N5 (state references):** `0x10001300` is **read-only in both images** (2 UPD reads, 0 APP
  reads, 0 writes anywhere); `0x100040B4..B7` and `0x100040C1` are UPD-only; `0x10000058` and
  `0x10004054` are touched by both (shared SDK board support). *Blind spots:* the local
  base+offset tracker does not follow joins, register copies or computed addressing, so it is a
  locator, not an absence proof. Verified with a second method (literal-slot enumeration) that
  only one literal `0x10001000` slot is used for `0x10001300`.
* **Method defect corrected during this task:** an initial "7 consecutive `b` words" census gave
  116,953 hits and is meaningless (branch-dense code). `t041_inventory.py` now uses the strict
  signature; `t041_negatives.py` N1 is the authoritative run. An initial "literal word inside the
  APP VA range" scan produced 100 ASCII false positives (`0x496B7369` = `iksI`); a second attempt
  used a range derived from file offsets and was **withdrawn as unsound** — both images link at
  `0x40000000` and UPD's BSS overlaps the APP VA range, so the `bne 0x40000EC0` at `f=0xE2C` is an
  intra-image branch to `f=0xEC0`. N3 is now an overlap-aware test on container offsets and
  explicit constants only.

---

## 9. Reproduction

| Script | SHA-256 | Run | Exit |
|---|---|---|---|
| `scripts/disassembly/t041_inventory.py` | `78c78f6600712bdc61da097a9980c37ee1cc42e80698ec0584b32104a21a363b` | `python3 scripts/disassembly/t041_inventory.py` | 0 |
| `scripts/disassembly/t041_negatives.py` | `4cd7a16dc68466313f0dbb3ca3a97d3a4f29b7c2de5ff5ca3b27660ff26bffc5` | same | 0 |
| `scripts/disassembly/t041_state.py` | `1d10d9b66b488aa07f4926da09961c5bef34a240896eb5ac5305d17136c21783` | same | 0 |
| `scripts/disassembly/t041_dis.py` | `9b8483d13633387e0007ed65b0da8798a86d21212831b401b2ea02c81a6f4ff8` | `… t041_dis.py 0x340 0xF48` | 0 |
| `scripts/disassembly/t041_calls.py` | `027460e90ae1a8ae08d52f39bd2930c5a40d898baabcc616032b5200062c5fa8` | `… callers 0x4001C78C …` | 0 |
| `scripts/disassembly/t041_xref.py` | `02dd6e2880fd11ce10eb8f7f997819716d71a8d9feb2edfb3f6c2eb2941e4fd0` | `… "Boot from bootinfo%d"` | 0 |

All scripts are read-only and deterministic. The inventory/negative/state scripts hash the inputs
themselves and exit non-zero on a hash mismatch; the three dumpers take explicit ranges and write
nothing. Independent arithmetic checks performed: every `B`/`BL` target recomputed
from `imm24` with sign extension and compared to the decoder's operand; PC-relative literal
addresses recomputed as `insn+8+disp` and the slot contents printed; effective MMIO addresses
recomputed as `base+disp`; the `0x10004054`, `0x10001300` and media-strap instructions re-decoded
from raw LE words (`E5933300`, `E1D305B4`, `E1D315B8`, `E3100080`, `E12FFF36`).

---

## 10. Relation to prior claims (tested, not assumed)

* T-032 §5's chain "updater → boot decision → card path" reproduces at byte level (T033 V3-2,
  V3-3, V3-4, V3-6, V3-7 stand).
* T-032 C7/C8 ("updater is first code", "recovery survives corrupt main") remain **INCONCLUSIVE**;
  this task adds the precise reason: the gate/strap inputs are external and the final handoff is
  unresolved.
* T-032's `0x4006B194` = "MIDR-related status" is **wrong** (T-033 V3-5): it is a 16-bit read of
  `0x10004054`, re-verified here.
* T-033 §13's range corrections are respected; the `BX r1` word is at file `[0x5E8,0x5EC)`.
* New corrections to T-032:
  * The "iCatch ISP" banner and `pispBuf/pimemBuf/pbaseBuf/size` logging belong to `0x4001219C`
    (`f=0x1219C`), whose final edge is `blx r6` — not to a card parser.
  * The updater also contains `sdboot`/`rsvfwr`/`spiBootCmd` strings (`f=0x914EE`, `f=0x90651`,
    `f=0x8B775`), so T-032 §10's "the main app has sdboot/rsvfwr strings only" is incomplete as a
distinguisher: string presence does not separate the images. `BootInfo`/`Boot cfg`/`RAWCBOOT` do
remain updater-only.

---

## 11. Proposed shared-findings changes (text only; lead decides)

* **`findings/confirmed.md` (after T-042 validation), suggested new items:**
  * "Both supplied executables are peer reset-entry A32 images linked at `0x40000000`; exactly two
    strict A32 vector signatures exist in the 2.00 file (`0x200`, `0x8FE3D20`). The container header
    names six structures but not the updater; no package field carries a load address, entry point
    or boot priority."
  * "The updater's update/boot path is gated by `0x10001300` (read twice, no writer found in either
    image), bit 7 of `0x10004054`, board straps `0x100040B4..B7`, media strap `0x10000058[7:5]` and a
    predecessor-supplied path fragment at `0x100040B9..0x100040C4`. The updater also writes bits
    `6:4` and `0x82` of `0x10004054` on the raw-boot path, so that register is shared state, not an
    input-only strap."
* **`findings/hypotheses.md` H13:** replace "smallest missing evidence" with: *the SoC boot ROM or
  flash-resident first-stage loader that places an image at `0x40000000` and the persistent
  configuration it reads; `0x10001300` is a register, not a record. Alternatively, if the updater is
  host-downloaded, the ISP/burn protocol and its entry condition.*
* **`findings/failed-attempts.md`:** record (a) the loose "7 consecutive branches" census
  (116,953 hits) as a non-instrument, replaced by the strict 7+`E24EE004` signature; (b) two failed cross-image tests: an ASCII false-positive scan
  (100 hits) and a file-offset-derived "APP VA range" scan that is unsound because both images link
  at `0x40000000` and UPD's BSS overlaps the APP range (`bne 0x40000EC0` at `f=0xE2C` resolves to
  UPD `f=0xEC0`); replaced by the overlap-aware container-offset test; (c) the observation that `sdboot`/`rsvfwr`/`spiBootCmd` occur in the
  updater as well, so their presence cannot identify the main app.

---

## 12. Single best next experiment, or the missing artifact

**The decisive evidence is an unavailable artifact.** Within the supplied bytes the question
cannot be closed: the selector is not a stage, table, string or instruction in either image or in
any container structure.

The artifact that would decide it is the **SoC-internal boot ROM / first-stage loader** (or,
equivalently, a full read-only flash dump including the partition table and the pre-`0x40000000`
loader), because that is the only place a rule "load updater if X, load main if Y" can live. If the
updater is instead downloaded by a host tool, the missing artifact is the **burn/ISP protocol and
its camera-side entry condition** (the mask-ROM USB/ISP mode). Both require evidence outside the
owner-supplied `.DAT` files; the second may additionally require a passive USB capture, which is a
hardware action and is **not authorized**.

The smallest *offline* experiment that would still add information (but cannot establish
independence) is to finish the `0x4001219C` edge: resolve `[0x400A2CB8+0x10]` and `+0x04` producers
and decide whether `blx r6` executes a loaded stub or calls a registered callback. That answers
"can the updater boot a stored image", not "what selects the updater". Do not start it without a
new assignment; no new extraction or execution is implied.

---

## 13. Stop condition

Stopped at the precise missing edge: **no first-stage/ROM selector bytes and no persistent
boot-configuration record exist in any supplied artifact.** Budget: ~14 functions / ~30 targeted
edges inspected across both images, plus the package inventory; no unbounded survey. If a primary
first-stage artifact is later supplied, the falsifiable test is: does it contain a conditional load
of `[0x200,0xA2C00)` vs `[0x8FE3D20,0x9E1C120)` to `0x40000000`, and does the condition read a
persistent record rather than the installed main image's validity? PASS would then require that
edge plus evidence that the selector's own storage survives a corrupt main; FAIL would be a
selector that validates the main image before offering the updater.
