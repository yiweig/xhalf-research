# T-045 — Origin of the executed RAM buffer in the device-image boot mechanism

**Task:** T-045 (fresh investigator; no prior T-045 output).
**Scope:** offline, read-only static analysis of the two approved 2.00 slices. **No REA/Ghidra, no execution/emulation, no device interaction, no extraction, no payload construction.** All conclusions are from raw bytes + Capstone 5.0.7, with hand-decoded branch/CP15 arithmetic. `firmware/original/` was not modified.
**Outputs:** this report, `scripts/disassembly/t045_lib.py`, `scripts/disassembly/t045_provenance.py`.
**Independence:** this report does not read T-044's in-progress work. It uses only the validated T-042 seed facts and the two slices.

## 0. Inputs, conventions, and verified hashes

| Item | Value | Verified |
|---|---|---|
| APP `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed, matches |
| UPD `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 B (`0xA2A00`), SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | recomputed, matches |

Conventions: `f` = slice-relative offset; `VA = 0x40000000 + f` is the **validated T-042 link mapping, not a physical map**. `orig(APP) = f + 0x8FE3D20`; `orig(UPD) = f + 0x000200`. All ranges are end-exclusive `[start, end)`. Instruction words are little-endian A32. `+0xNN` means the byte offset of a field in the RAM struct named in the sentence.

Two facts frame the report:

* The APP struct `0x40FD0D50` and the UPD struct `0x400A2CB8` are **beyond their slices** (APP slice ends VA `0x40E38400`; UPD ends VA `0x400A2A00`). They are runtime RAM/BSS objects, so their initial contents are not in the supplied bytes. The code that writes their buffer fields is in the slices.
* Both boot paths `blx` a buffer, but the buffer is a **loader stub**, not the final payload. The stub then copies a payload to a separate destination and jumps there. This distinction is load-bearing for the execution chain.

---

## 1. Bottom line (answers to the six sub-questions)

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Where does the executable buffer's base come from? | **APP:** `[0x40FD0D50+0x20]`, produced by a `0x10000`-byte heap allocation at `0x401E15A0` (allocator `0x40020D28`), stored at `0x401E15A8` in the bRequest `0x70` handler. **UPD:** `[0x400A2CB8+4]`, produced by a `0x10000`-byte allocation at `0x4000F66C` (allocator `0x4007F6DC`), stored at `0x4000F678` in the boot-decision function. | CONFIRMED |
| 2 | What initializes its first `0x800` bytes? | **APP:** `FUN_401EB1EC` DMA-copies `0x800` bytes from the static in-image stub at `0x401ED070` into the buffer at `0x401EB300`–`0x401EB338`, then I-cache-invalidates and `blx r6`. **UPD:** `0x4001219C` does the same from static `0x400123DC` at `0x400122C4`–`0x400122FC`. | CONFIRMED |
| 3 | Static image, runtime-generated, external, or unresolved? | **Copied from a static image** — the running image's own code bytes. Not runtime-generated, not externally sourced. | CONFIRMED |
| 4 | How does the `+0x800` read relate to the executed stub? | The `+0x800` read is a **separate payload**, not the stub and not (by construction) the stub's copy source. It is memcpy'd to `0x3F000000` (`0x4000` bytes) in both images. The stub is a generic copy-and-jump loader: it reads `0x3F00D000` as `{pispBuf, size, pbaseBuf}` and copies `pispBuf → pbaseBuf`, then jumps to `pbaseBuf`. In APP `pispBuf`/`pbaseBuf` are host-supplied; a host convention *could* connect `+0x800`/`0x3F000000` to them, but the in-image code does not establish that. In UPD `pispBuf` is a separately allocated/read file buffer. | CONFIRMED (stub copy); PROVISIONAL/UNKNOWN (payload link) |
| 5 | Do APP and UPD use the same buffer format? | **Yes.** Both: a `0x10000`-byte allocation; a `0x800`-byte static stub copied to its base; the same five-word `0x3F00D000` handoff `{pispBuf, size, pbaseBuf, word4, word5}`; the same stub semantics (copy then `blx` destination). The two stub images differ in only 3 of the first `0xEC` words, and all three are encoding/width variants that leave the loader protocol unchanged (same DMA regs, same conditional call, same `blx r4`). | CONFIRMED |
| 6 | Which dependencies require working installed firmware / persistent storage? | The **first `0x800` provenance has no storage dependency**: it is static in-image bytes plus a RAM allocation. The **payload read** is the dependency: APP reads device #1 through a runtime `[obj+0x60]` method (identity UNKNOWN); UPD reads a file/device into `[+0x10]` and `[+4]+0x800`. The APP path also requires the host to invoke bRequest `0x70` before `0xFD/0x4F7`; the UPD startup consumer runs only when `0x10001300 == 0` (T-042, validated). | CONFIRMED for the stub; UNKNOWN for the payload |

**The decisive result:** the executed stub is **in-image static code**, so the "where did the executed bytes come from" link is closed. The remaining execution-chain links are (a) the identity/behaviour of device #1 and its `[obj+0x60]` method, and (b) the runtime value of `pbaseBuf` (host-supplied in APP, load-address argument in UPD). Do not read this as proving host→RAM execution.

---

## 2. APP evidence graph

Legend: **DIRECT** = in-image instruction sequence; **DATA FLOW** = value produced in one place and consumed in another with the producer named; **INDIRECT TARGET RESOLVED** = a register target computed from a known field; **UNKNOWN** = runtime object/method or host-supplied value not in the image.

```
host bRequest 0x70 (state 2)
  -> 0x401E13C4/C8  cmp r6,#0x70 ; beq 0x401E1548                  DIRECT
  -> 0x401E159C      mov r0,#0x10000                                DIRECT
  -> 0x401E15A0      blx sl (sl=[0x401E202C]=0x40020D28)            DIRECT
  -> 0x401E15A8      str r0,[r7,#0x20], r7=[0x401E2004]=0x40FD0D50 INDIRECT TARGET RESOLVED
        => base = [0x40FD0D50+0x20] = malloc(0x10000)
        log string at 0x401E15AC = "pispImemBuf=%x"                 DETECTED

host bRequest 0xFD, wIndex=0x4F7, payload[0..8]
  -> 0x401E1A34/A38/A3C  cmp r1,#0xfd ; bne ... ; b 0x401E1B00     DIRECT
  -> 0x401E1B14..1B1C    read_u32(payload+0) via 0x4002116C        DIRECT
  -> 0x401E1B20          str r0,[r5,#0x28]  (pispBuf)              DIRECT
  -> 0x401E1B2C/1B30     read_u32(payload+4); str r0,[r5,#0x2c]    DIRECT
  -> 0x401E1D64..1D74    read_u32(payload+8); str r0,[r4,#0x3c]    DIRECT
        => +0x28/+0x2c/+0x3c are host-supplied addresses/size
  -> 0x401E1D98/1DA0     mov r2,#6 ; strb r2,[0x40D79B21]          DIRECT

state 6 = 0x401E1F40
  -> 0x401E1F70/1F74     r0=1; blx 0x40021C7C (device object)       DIRECT call; identity UNKNOWN
  -> 0x401E1F7C          ldr r3,[r0,#0x60] (device method)          INDIRECT TARGET RESOLVED (slot)
  -> 0x401E1F80/1F88     r1=[0x40FD0D50+0x20]+0x800                 DATA FLOW
  -> 0x401E1F84/1F8C     r0=0xa; r2=-1                             DIRECT
  -> 0x401E1F90          blx r3 (read into base+0x800)              UNKNOWN implementation
  -> 0x401E1FA8..1FBC    memcpy(0x3F000000, base+0x800, 0x4000)     DIRECT/DATA FLOW
  -> 0x401E1FCC          r1=[0x40FD0D50+0x20]                       DATA FLOW
  -> 0x401E1FD8/1FDC     blx FUN_401EB1EC(r0=[+0x28],r1=[+0x20],    DIRECT
                         r2=[+0x2c],r3=[+0x3c],stack=2)

FUN_401EB1EC [0x401EB1EC,0x401EB39C)
  -> 0x401EB1F8          mov r6,r1  (base)                          DIRECT
  -> 0x401EB300..30C     r1=0x800; r0=r6; blx 0x4002A890            DIRECT
                         (D-cache clean/invalidate + phys alias of base)
  -> 0x401EB310          r4=0x401ED070 (static stub)                DIRECT
  -> 0x401EB31C..328     r1=phys(0x401ED070)                        DIRECT
  -> 0x401EB32C..338     r2=0x800; r0=phys(base); blx 0x4007C7FC     DIRECT
                         (DMA copy: dest=phys(base), src=phys(0x401ED070))
  -> 0x401EB33C..348     r0=r6; r1=0x800; blx 0x400029D8             DIRECT
                         (CP15 c7,c5,1 / c7,c5,7 I-cache + BPI)
  -> 0x401EB36C..394     write 0x3F00D000..+0x14                    DIRECT
  -> 0x401EB398          blx r6  (execute the copied stub)          INDIRECT TARGET RESOLVED

static stub 0x401ED070, now at base
  -> 0x401ED070          r3=0x3F00D000                             DIRECT
  -> 0x401ED078..080     r5=[+4] (size); r4=[+8] (pbaseBuf);        DIRECT
                         r0=[+0] (pispBuf)
  -> 0x401ED088..09C     phys(pispBuf); phys(pbaseBuf)              DIRECT
  -> 0x401ED0E8..0F0     DMA reg 0x48=src, 0x4c=dst, 0x50=len-1     DIRECT
  -> 0x401ED154          blx r4  (jump to pbaseBuf)                 UNKNOWN runtime target
```

The APP handoff `0x3F00D000` has **no consumer found in the APP slice** by literal scan (only two literal occurrences: `0x401EB414` in the writer and `0x401ED15C` in the stub; a base+offset consumer is a blind spot). The `+0xc/+0x10` words are therefore written for a consumer outside the supplied APP bytes (UNKNOWN), or for the UPD-style startup task if that image is co-resident (not established).

---

## 3. UPD evidence graph

```
boot-decision function (around 0x4000F564..0x4000FC40)
  -> 0x4000F60C          str r5,[0x400A2CB8+0xc] (file length)      DIRECT
  -> 0x4000F664/68/6C    bl 0x4007F830; r0=0x10000; bl 0x4007F6DC    DIRECT
  -> 0x4000F670/674/678  r1=0x400A2CB8; cmp r0,#0;                  INDIRECT TARGET RESOLVED
                         str r0,[r1,#4]
        => base = [0x400A2CB8+4] = malloc(0x10000)
  -> 0x4000F704..714     allocate round_up_0x200(file_len);           DIRECT
                         str r0,[0x400A2CB8+0x10]
  -> 0x4000F7A4..FA6C    read file into [+0x10]                      UNKNOWN method (0x4004073C etc.)
  -> 0x4000FB40..FB54    r1=[+4]+0x800; r0=0xa; r2=-1;               DIRECT
                         blx [r8+0x60] (read into base+0x800)        UNKNOWN implementation
  -> 0x4000FB74/78/7C    str [+0]=flags; str [+0x14]=size;           DIRECT
                         str [+0x18]=load address
  -> 0x4000FB94..FBAC    thread create (0x10000 is the STACK size)    DIRECT (T-042)

thread 0x4000F1B0
  -> 0x4000F1F0..F200    memcpy(0x3F000000, [+4]+0x800, 0x4000)      DIRECT/DATA FLOW
  -> 0x4000F21C..F22C    optional stores to 0x3F0001F8/0x3F0001FC    DIRECT
  -> 0x4000F234..F248    r1=[+4]; r0=[+0x10]; r2=[+0x14];           DATA FLOW
                         r3=[+0x18]; bl 0x4001219C

0x4001219C [0x4001219C,0x4001235C)
  -> 0x400121A8          mov r6,r1 (base)                           DIRECT
  -> 0x400122C4..2D0     r1=0x800; r0=r6; blx 0x4007E8CC             DIRECT
                         (D-cache maintenance + phys alias)
  -> 0x400122D4          r4=0x400123DC (static stub)                DIRECT
  -> 0x400122E0..2EC     r1=phys(0x400123DC)                        DIRECT
  -> 0x400122F0..2FC     r2=0x800; r0=phys(base); blx 0x40068ED0     DIRECT
                         (DMA copy: dest=phys(base), src=phys(0x400123DC))
  -> 0x40012300..30C     r0=r6; r1=0x800; blx 0x4008202C             DIRECT
                         (CP15 c7,c5,1 / c7,c5,7 I-cache + BPI)
  -> 0x4001232C..354     write 0x3F00D000..+0x14                    DIRECT
  -> 0x40012358          blx r6                                     INDIRECT TARGET RESOLVED

static stub 0x400123DC, now at base
  -> 0x400123DC          r3=0x3F00D000                             DIRECT
  -> 0x400123E4..3EC     r5=[+4]; r4=[+8]; r0=[+0]                  DIRECT
  -> 0x40012454..45C     DMA reg 0x48=src, 0x4c=dst, 0x50=len-1     DIRECT
  -> 0x400124C0          blx r4 (jump to pbaseBuf)                  UNKNOWN runtime target

startup task 0x400012C0
  -> 0x400012C0          r3=0x3F00D000                             DIRECT (T-042)
  -> 0x400012C8/12CC     r5=[+0xc]; r4=[+0x10]                      DIRECT
  -> 0x400012E8..12F4    r4<=0x3e00, r5 4-aligned                  DIRECT
  -> 0x40001320          cmp 8 bytes with 0x4008F1AD                DIRECT (T-042)
  -> 0x40001340          copy to 0x3F000200                         DIRECT (T-042)
  only when 0x10001300 == 0 (gate read at 0x400009D0 `ldr r3,[r3,#0x300]`)
```

The UPD handoff `0x3F00D000` has three literal occurrences: the writer `0x400123D4`, the stub `0x400124C8`, and the startup consumer `0x400013B8`.

---

## 4. Claim table

Ranges are `[start,end)`; `f` is slice-relative; `orig` is the original-file range. Instruction words are `.word` values.

| ID | Claim | VA / f / orig | Key words | Grade |
|---|---|---|---|---|
| **T045-1** | APP buffer base is `[0x40FD0D50+0x20]`, a `0x10000` heap allocation stored in the bRequest `0x70` handler. | `0x401E1548–0x401E15B4` / `0x1E1548–0x1E15B4` / `[0x091C5268,0x091C52D4)` | `0x401E159C E3A00801` (`mov r0,#0x10000`); `0x401E15A0 E12FFF3A` (`blx sl`); `0x401E15A8 E5870020` (`str r0,[r7,#0x20]`); slot `0x401E202C=0x40020D28`; slot `0x401E2004=0x40FD0D50` | CONFIRMED |
| **T045-2** | APP first `0x800` is a DMA copy of static `0x401ED070` into the buffer, then I-cache invalidate and `blx`. | `0x401EB1EC–0x401EB39C` / `0x1EB1EC–0x1EB39C` / `[0x091CEF0C,0x091CF0BC)`; stub `0x401ED070–0x401ED170` / `[0x091D0D90,0x091D0E90)` | `0x401EB300 E3A01B02`; `0x401EB308 E59F30E4`; `0x401EB310 E59F40E0`; `0x401EB328 E0801004`; `0x401EB32C E3A02B02`; `0x401EB334 E59F30C4`; `0x401EB338 E12FFF33`; `0x401EB348 E12FFF33`; `0x401EB398 E12FFF36`; slots `0x401EB3F8=0x401ED070`, `0x401EB400=0x4007C7FC`, `0x401EB404=0x400029D8` | CONFIRMED |
| **T045-3** | APP device read targets `base+0x800` (`op 0xa`, len `-1`) via `[obj+0x60]`; it does not target the first `0x800`. | `0x401E1F40–0x401E2000` / `0x1E1F40–0x1E2000` / `[0x091C5C60,0x091C5D20)` | `0x401E1F7C E5903060`; `0x401E1F80 E5941020`; `0x401E1F88 E2811B02`; `0x401E1F8C E3E02000`; `0x401E1F90 E12FFF33` | CONFIRMED (call contract); method/device UNKNOWN |
| **T045-4** | APP `memcpy(0x3F000000, base+0x800, 0x4000)`. | same range | `0x401E1FA8 E5941020`; `0x401E1FAC E3A02901`; `0x401E1FB0 E2811B02`; `0x401E1FB8 E3A0043F`; `0x401E1FBC E12FFF33` | CONFIRMED |
| **T045-5** | APP stub payload fields are host-supplied: `+0x28`/`+0x2c` from bRequest `0xFD` payload u32[0]/u32[4]; `+0x3c` from u32[8] or default `0x40000000`. | `0x401E1B00–0x401E1B48` / `0x1E1B00–0x1E1B48` / `[0x091C5820,0x091C5868)`; `0x401E1D20–0x401E1DAC` / `[0x091C5A40,0x091C5ACC)` | `0x401E1B20 E5850028`; `0x401E1B30 E585002C`; `0x401E1D74 E584003C`; `0x401E1F64 059F3098`; `0x401E1F68 03A02101`; `0x401E1F6C 0583203C` | CONFIRMED (stores); host values UNKNOWN |
| **T045-6** | UPD buffer base is `[0x400A2CB8+4]`, a `0x10000` allocation stored in the boot-decision function. | `0x4000F564–0x4000F690` / `0x00F564–0x00F690` / `[0x0000F764,0x0000F890)` | `0x4000F668 E3A00801`; `0x4000F66C EB01C01A`; `0x4000F670 E59F15C4`; `0x4000F678 E5810004`; slot `0x4000FC3C=0x400A2CB8` | CONFIRMED |
| **T045-7** | UPD first `0x800` is a DMA copy of static `0x400123DC` into the buffer, then I-cache invalidate and `blx`. | `0x4001219C–0x4001235C` / `0x01219C–0x01235C` / `[0x0001239C,0x0001255C)`; stub `0x400123DC–0x400124C8` / `[0x000125DC,0x000126C8)` | `0x400122C4 E3A01B02`; `0x400122CC E59F30E0`; `0x400122D4 E59F40DC`; `0x400122EC E0801004`; `0x400122F0 E3A02B02`; `0x400122F8 E59F30C0`; `0x40012308 E59F30B4`; `0x40012358 E12FFF36`; slots `0x400123B8=0x400123DC`, `0x400123C0=0x40068ED0`, `0x400123C4=0x4008202C` | CONFIRMED |
| **T045-8** | UPD device read targets `base+0x800` (`op 0xa`, len `-1`) and `base+0x800` is memcpy'd to `0x3F000000`. | `0x4000FB40–0x4000FB58` / `0x00FB40–0x00FB58` / `[0x0000FD40,0x0000FD58)`; thread `0x4000F1B0–0x4000F270` / `[0x0000F3B0,0x0000F470)` | `0x4000FB40 E5961004`; `0x4000FB4C E2811B02`; `0x4000FB50 E3E02000`; `0x4000FB54 E12FFF33`; `0x4000F1F0 E5941004`; `0x4000F1F8 E2811B02`; `0x4000F1FC E3A02901`; `0x4000F200 EB01E3EB` | CONFIRMED (call contract); method UNKNOWN |
| **T045-9** | UPD stub payload fields: `[+0x10]` (malloc+read) `→ [+0x18]` (load addr), size `[+0x14]`; handoff `0x3F00D000`. | `0x4000F6F0–0x4000F720` / `0x00F6F0–0x00F720` / `[0x0000F8F0,0x0000F920)`; `0x4000FB74–0x4000FB7C` | `0x4000F714 E5830010`; `0x4000FB78 E5865014`; `0x4000FB7C E5863018`; `0x4000F278 03A01101`; `0x4000F288 E58D101C` | CONFIRMED (stores) |
| **T045-10** | APP and UPD share the same buffer format and stub semantics. | stub comparison `0x401ED070` vs `0x400123DC`, first `0xEC` | both `E59F30E4`; 3 differing words only (`+0x60`, `+0xC0`, `+0xDC`), all equivalent | CONFIRMED |
| **T045-11** | The `+0x800` read is a separate staging payload; it is not the stub, and the stub's source is a different pointer. | APP `0x401E1FA8–1FBC`; UPD `0x4000F1F0–F200` | see T045-4 / T045-8 | CONFIRMED for separation; PROVISIONAL for any host link |
| **T045-12** | Device #1 identity and the `[obj+0x60]` read method are runtime/UNKNOWN; no host→RAM execution chain is demonstrated. | APP `0x401E1F70–1F90`; UPD `0x4000FB44–FB54` | `0x401E1F7C E5903060`; `0x4000FB44 E5983060` | UNKNOWN |
| **T045-13** | Bounded negative: only one in-image writer of the base field; the only identified in-image static→buffer writer is the wrapper's DMA copy. | see §6 | writer census | CONFIRMED (bounded) |

---

## 5. Instruction-level evidence for the load-bearing claims

### 5.1 APP base origin (T045-1)

`0x401E159C E3A00801` = `mov r0,#0x10000`.
`0x401E15A0 E12FFF3A` = `blx sl`, `sl = [0x401E202C] = 0x40020D28`.
`0x401E15A8 E5870020` = `str r0,[r7,#0x20]`, `r7 = [0x401E2004] = 0x40FD0D50`.

`0x40020D28` is an allocation wrapper: `push {r0,r1,r2,lr}`, `ldr r3,=0x40E4AEB8`, `ldr r1,[r3,#8]`, `ldr r2,[r3,#0xc]`, `mov r3,#0x8000`, `bl 0x40020C6C` (`0x40020D40 E3A03902`, `0x40020D44 EBFFFFC8`). The returned pointer is stored at `+0x20`. The handler is reached from the state-2 dispatch `0x401E13C4 E3560070` (`cmp r6,#0x70`) / `0x401E13C8 0A00005E` (`beq 0x401E1548`), and the log string at `0x40B1761D` is `pispImemBuf=%x`. The struct `0x40FD0D50` is beyond the slice, so `+0x20` is a runtime RAM field.

The bRequest `0x70` handler sets the dispatcher state back to 2 at `0x401E17BC/17C0` (`mov r2,#2; strb r2,[0x40D79B21]`). A payload-bearing request leaves state 2 via `0x401E17C8/17CC` (`cmp r8,#0; bne 0x401E19A4`), which sets state 3; state 3 then dispatches bRequest `0xFD` at `0x401E1A34/1A38/1A3C` (`cmp r1,#0xfd; bne ...; b 0x401E1B00`). Thus the static ordering is: `0x70` allocates `+0x20`, then `0xFD/0x4F7` arms state 6. If `+0x20` is zero, state 6 would read to `0x800`; the design assumes the host called `0x70` first.

### 5.2 APP stub copy and direction (T045-2)

`0x401EB300 E3A01B02` `mov r1,#0x800`; `0x401EB304 E1A00006` `mov r0,r6` (base); `0x401EB308 E59F30E4` → slot `0x401EB3F4 = 0x4002A890`; `0x401EB30C E12FFF33` (`blx`) returns the physical alias of the base after D-cache maintenance (`0x4002A890` ends with `0x4002A954 E3C40101 bic r0,r4,#0x40000000`).

`0x401EB310 E59F40E0` → slot `0x401EB3F8 = 0x401ED070`.
`0x401EB318 E59F30DC` → slot `0x401EB3FC = 0x4002A964`.
`0x401EB31C E3C4003F` `bic r0,r4,#0x3f`; `0x401EB320 E12FFF33`; `0x401EB324 E204403F` `and r4,r4,#0x3f`; `0x401EB328 E0801004` `add r1,r0,r4` → physical alias of `0x401ED070`.
`0x401EB32C E3A02B02` `mov r2,#0x800`; `0x401EB330 E1A00009` `mov r0,sb`; `0x401EB334 E59F30C4` → slot `0x401EB400 = 0x4007C7FC`; `0x401EB338 E12FFF33`.

`0x4007C7FC E3E03000` `mvn r3,#0`; `0x4007C800 EAFFFFEE` `b 0x4007C7C0`; `0x4007C7C0` calls `0x4007C754`, which builds the descriptor at `sp+4`:
`0x4007C780 E58D6004` `str r6,[sp,#4]` (desc[0]=arg0=phys(base));
`0x4007C784 E58D5008` `str r5,[sp,#8]` (desc[4]=arg1=phys(0x401ED070));
`0x4007C788 E58D400C` `str r4,[sp,#0xc]` (desc[8]=0x800);
`0x4007C78C E58D7014` `str r7,[sp,#0x14]` (desc[0x10]=-1).
`0x4007C7A0` calls `0x4000E870`.

The DMA programming block `0x4000E734` maps the descriptor:
`0x4000E798 E5910004` `ldr r0,[r1,#4]` (source region id);
`0x4000E7A4 E5960000` `ldr r0,[r6]` (destination region id);
`0x4000E7D0 E5961008` `ldr r1,[r6,#8]` (length);
`0x4000E7D8 05960004` `ldreq r0,[r6,#4]`; `0x4000E7DC 05820048` `streq r0,[r2,#0x48]` — **reg 0x48 = descriptor[4]**;
`0x4000E7E4 05960000` `ldreq r0,[r6]`; `0x4000E7E8 0582004C` `streq r0,[r2,#0x4C]` — **reg 0x4c = descriptor[0]**.
The stub itself sets `0x401ED0E8 E5826048` `str r6,[r2,#0x48]` with `r6=phys(handoff[0]=pispBuf)`, and `0x401ED0EC E582004C` `str r0,[r2,#0x4C]` with `r0=phys(handoff[8]=pbaseBuf)`, followed by `0x401ED154 E12FFF34` `blx r4`. Therefore reg 0x48 is the source and reg 0x4c the destination; the wrapper's descriptor is **dest=phys(base), src=phys(0x401ED070)**.

Two independent checks agree: (a) the cache order — the base is D-cache maintained before the DMA and I-cache invalidated after it, and then executed; that sequence fits a DMA **write into** the base (the destination is cleaned/invalidated, then the new bytes are fetched). If the DMA read the base as a source, the I-cache invalidate + `blx` would not make the base contain new code. (b) The static source is a code region, and the destination is a writable heap buffer.

`0x401EB33C E1A00006` / `0x401EB340 E3A01B02` / `0x401EB344 E59F30B8` → slot `0x401EB404 = 0x400029D8`; `0x401EB348 E12FFF33`. Inside, `0x40002958 EE070F35` (`mcr p15,0,r0,c7,c5,1`) and `0x4000295C EE070FF5` (`mcr p15,0,r0,c7,c5,7`), with `DSB`/`ISB` at `0x400029AC/B0`. Then `0x401EB398 E12FFF36` `blx r6`.

### 5.3 UPD mirror (T045-6/7)

`0x4000F668 E3A00801` `mov r0,#0x10000`; `0x4000F66C EB01C01A` `bl 0x4007F6DC`; `0x4000F670 E59F15C4` → slot `0x4000FC3C = 0x400A2CB8`; `0x4000F678 E5810004` `str r0,[r1,#4]`.
`0x4007F6DC` is the same allocation wrapper shape as APP's `0x40020D28` (`0x4007F6F4 E3A03902` `mov r3,#0x8000`; `0x4007F6F8 EBFFFFC8` `bl 0x4007F620`).

`0x400122C4 E3A01B02`; `0x400122C8 E1A00006`; `0x400122CC E59F30E0` → slot `0x400123B4 = 0x4007E8CC`; `0x400122D0 E12FFF33`.
`0x400122D4 E59F40DC` → slot `0x400123B8 = 0x400123DC`.
`0x400122DC E59F30D8` → slot `0x400123BC = 0x4007E958`.
`0x400122E0 E3C4003F`; `0x400122E8 E204403F`; `0x400122EC E0801004`; `0x400122F0 E3A02B02`; `0x400122F4 E1A00009`; `0x400122F8 E59F30C0` → slot `0x400123C0 = 0x40068ED0`; `0x400122FC E12FFF33`.
`0x40012300 E1A00006`; `0x40012304 E3A01B02`; `0x40012308 E59F30B4` → slot `0x400123C4 = 0x4008202C`; `0x4001230C E12FFF33`. Inside, `0x40081FAC EE070F35` / `0x40081FB0 EE070FF5`. Then `0x40012358 E12FFF36`.

The UPD descriptor wrapper `0x40068E44` stores `0x40068E70 E58D7004` (desc[0]=arg0), `0x40068E74 E58D6008` (desc[4]=arg1), `0x40068E78 E58D400C` (desc[8]=arg2). The DMA block `0x40068560` maps `0x40068568 E5910004` (region id of desc[4]) and `0x40068574 E5960000` (region id of desc[0]) to `0x400685B0 05820048` (reg 0x48 = desc[4] = source) and `0x400685BC 0582004C` (reg 0x4c = desc[0] = destination). The UPD stub writes `0x40012454 E5826048` (src=handoff[0]) and `0x40012458 E582004C` (dst=handoff[8]). Direction is the same: static `0x400123DC` → `[+4]`.

### 5.4 Shared format (T045-10)

The two stub images are `0x401ED070` (APP) and `0x400123DC` (UPD). Their first `0xEC` bytes differ in exactly three words:
* `+0x60`: APP `E5823044` `str r3,[r2,#0x44]` vs UPD `E1C234B4` `strh r3,[r2,#0x44]` (4-byte vs 2-byte clear of the same DMA register);
* `+0xC0`: APP `E59F3034` `ldr r3,[pc,#0x34]` (pool word `0x401ED16C = 0x00000B34`) vs UPD `E3003B34` `movw r3,#0xB34` (same target);
* `+0xDC`: APP `E59F301C` vs UPD `E59F3018`, both loading `0x40000200` from different pool offsets.

Both stubs: `E59F30E4` (`ldr r3,=0x3F00D000`); read `[r3+4]` (size), `[r3+8]` (pbaseBuf), `[r3+0]` (pispBuf); set DMA regs 0x48/0x4c/0x50; flush; conditionally call `0x40000200` when `pbaseBuf == 0x40000000`; `blx r4`. The two wrappers write the same five-word handoff at `0x3F00D000`.

---

## 6. Writer census for the buffer-base region

### 6.1 Method

1. Find every in-slice `LDR`-literal reference to the struct base (`0x40FD0D50` / `0x400A2CB8`).
2. Enumerate every store in the containing functions and classify the target offset. This catches the base-field writer and the sibling fields.
3. Resolve the DMA descriptor field direction from the in-image programming block (`0x4000E734` / `0x40068560`) and from the stub's own reg 0x48/0x4c writes.
4. Check the static stub's literal reference count (is it a dedicated template?).
5. Check direct `B`/`BL` references to the stub (none expected).

### 6.2 APP results

* `0x40FD0D50` literal users: `0x401E1230` (init/teardown `0x401E122C`), `0x401E12DC`, `0x401E1338`, `0x401E19C4`, `0x401E1B88`, `0x401E1BA0`, `0x401E1BB4`, `0x401E1C28`, `0x401E1C7C`, `0x401E1CB4`, `0x401E1CF0`, `0x401E1D6C`, `0x401E1F30`, `0x401E1F40`, `0x401E1F78`, `0x401E20F4`. All are in the USB dispatcher or its registration/init helpers.
* Store census over `[0x401E1200,0x401E2100)`: the **only** store to `[base,#0x20]` is `0x401E15A8`. The init helper `0x401E122C` writes `[base]` and `[base,#4]`, not `+0x20`.
* The static stub `0x401ED070` has exactly one literal user (`0x401EB310`) and one `u32` occurrence (`0x401EB3F8`); no `MOVW/MOVT` pair and no direct branch.
* The only identified in-slice writer of `[base,base+0x800)` is the DMA copy in `FUN_401EB1EC` (`0x401EB334` → `0x4007C7FC`). The device read targets `base+0x800`; the memcpy reads `base+0x800`. (The runtime device method and the executed stub are blind spots; see §6.4.)
* `+0x28` is written at `0x401E1B20`, `0x401E1CCC`, `0x401E1D08`; `+0x2c` at `0x401E1B30`, `0x401E1B90`, `0x401E1CB8`, `0x401E1CF4`; `+0x3c` at `0x401E1D74`; `+0x40` at `0x401E20F8` (a registered callback).

### 6.3 UPD results

* `0x400A2CB8` literal users: `0x4000F1BC`, `0x4000F208`, `0x4000F5FC`, `0x4000F670`, `0x4000F70C`, `0x4000F7BC`, `0x4000F924`, `0x4000F948`, `0x4000F984`, `0x4000FA38`, `0x4000FB2C`, `0x4000FB8C`, `0x4000FBB0`. All are in the boot-decision function or the boot thread.
* Store census over `[0x4000F140,0x4000FC40)`: the **only** store to `[base,#4]` is `0x4000F678`. Other field writers: `+0xc` at `0x4000F60C`, `+0x10` at `0x4000F714`, `+0x14` at `0x4000FB78`, `+0x18` at `0x4000FB7C`, `+0x1c` at `0x4000FB90`, `+0x20` at `0x4000FBB8`.
* The static stub `0x400123DC` has exactly one literal user (`0x400122D4`) and one `u32` occurrence (`0x400123B8`); no `MOVW/MOVT` pair and no direct branch.
* The only identified in-slice writer of `[base,base+0x800)` is the DMA copy in `0x4001219C` (`0x400122F8` → `0x40068ED0`). The device read targets `base+0x800`; the thread memcpy reads `base+0x800`. (The runtime device method and the executed stub are blind spots; see §6.4.)

### 6.4 Blind spots (explicit)

* The device read is a runtime method `[obj+0x60]`; its implementation is not in the slice. It could write outside the supplied destination (`base+0x800`). The call contract is `r0=op 0xa`, `r1=dest`, `r2=len`; the method is UNKNOWN.
* The executed stub can write to `base` if `pbaseBuf` overlaps `base` (APP: host-supplied `+0x3c`; UPD: load-address argument `+0x18`). No overlap is established.
* The structs are beyond the slices, so their static initializers are not visible. An earlier stage or another core could write `+0x20`/`+4`; the in-slice writer census cannot see that.
* Parameter-passed pointers to the struct, register values crossing joins, computed addresses, indirect dispatch, other instruction modes/cores: not covered.
* The DMA descriptor field direction is inferred from the in-image programming block and the stub's own use; both agree. A full DMA-controller datasheet would settle the reg 0x48/0x4c naming.
* The device read uses `len = -1`; the actual number of bytes written is runtime, not a fixed length.
* The static stub calls low address `0x00000B34` (`0x401ED16C`, and UPD `movw r3,#0xB34` at `0x4001249C`) and `0x40000200` when `pbaseBuf == 0x40000000`. Those two callees are not resolved; they do not affect the provenance of the copied bytes, but they are part of the stub's runtime behaviour.

---

## 7. Competing interpretations

| Hypothesis | Verdict | Evidence |
|---|---|---|
| **H1 — The stub is part of the device-image header at `+0`.** | **REFUTED.** | The device read destination is `base+0x800` (`0x401E1F88`, `0x4000FB4C`). The stub source is the static image address `0x401ED070`/`0x400123DC`, not `base+0` or `base+0x800`. |
| **H2 — The stub is installed by an earlier stage.** | **Not the immediate writer.** | The in-image wrapper copies the static stub into the buffer unconditionally before each `blx` (`0x401EB334`; `0x400122F8`). An earlier stage could only matter if it pre-populated the malloc region, which the wrapper overwrites. The field `+0x20`/`+4` could be written by an earlier stage only if it bypasses the in-slice writer; no evidence. |
| **H3 — The stub is the first `0x800` of the same read, offset because the read lands at `+0x800`.** | **REFUTED.** | The copy source is a literal static address in the image (`0x401EB3F8 = 0x401ED070`; `0x400123B8 = 0x400123DC`), not `base+0x800`. The cache order is destination-write, not source-read. |
| **H4 — The DMA copy is buffer→static (the wrapper saves the buffer over the image).** | **REFUTED.** | Descriptor `[+0]`=dest, `[+4]`=src (`0x4000E7DC`/`0x4000E7E8`; `0x400685B0`/`0x400685BC`); the stub's own reg 0x48=handoff[0], 0x4c=handoff[8]; the D-cache-before/I-cache-after order fits destination-write. |
| **H5 — `0x401ED070`/`0x400123DC` are ordinary functions that happen to be copied.** | **Possible but not supported as a role.** | Each has exactly one literal reference (the wrapper) and no direct `B/BL`; the code is a self-contained copy-and-jump routine. The "dedicated template" role is strongly supported, not symbol-proven. |
| **H6 — The `+0x800` read is the stub's payload.** | **Not established; the leading hypothesis for the APP path.** | In APP, the stub's source is `[struct+0x28]`, host-supplied (bRequest `0xFD` payload). The host could set it to `0x3F000000` (where the `+0x800` data was copied) or `base+0x800`; the in-image code does not decide. In UPD, the stub's source is `[+0x10]`, a separately read file buffer, not `[+4]+0x800`. |
| **H7 — The stub executes the final firmware; the buffer is the final image.** | **REFUTED.** | The stub `blx`es `pbaseBuf` (`handoff[8]`), not the buffer base. The buffer holds the loader; the final image is copied to `pbaseBuf` (default `0x40000000`). |

---

## 8. Reproduction and cross-checks

| Command | Exit | Result |
|---|---|---|
| `python3 scripts/disassembly/t045_provenance.py` | **0** | 185 PASS, 0 FAIL |
| `python3 scripts/disassembly/t045_lib.py` (import only) | n/a | shared helpers |

The harness:
* recomputes both SHA-256 values before analysis;
* asserts every cited instruction word;
* resolves every cited literal-pool slot and value;
* decodes the two CP15 words from raw fields (`c7,c5,1` / `c7,c5,7`);
* cross-checks seven `B`/`BL` targets with an independent hand decoder against Capstone;
* checks the DMA descriptor field mapping in both images;
* runs the stub byte comparison and the writer census;
* includes negative controls (sibling-field store, no false base).

**Controls that could have failed but did not:** the CP15 decoder initially used the wrong class nibble and the harness failed loudly; the stub comparison initially expected a differing word at `+0xD0` instead of `+0xDC` and failed; both were corrected. The harness is not a tautology.

**Layering note:** no Ghidra/REA output is used. The decompiler-free path is deliberate: a repeated decompiler interpretation is not independent evidence.

---

## 9. Proposed shared-findings text (for the lead; do not edit shared files from this report)

**Confirmed (boot-stub provenance).**
> Both supplied 2.00 images contain a dedicated `0x800`-byte boot-loader stub: APP at `0x401ED070`, UPD at `0x400123DC`. In each image, a wrapper (`FUN_401EB1EC` in APP; `0x4001219C` in UPD) allocates a `0x10000`-byte buffer (`0x401E15A0`/`0x401E15A8` for APP field `0x40FD0D50+0x20`; `0x4000F66C`/`0x4000F678` for UPD field `0x400A2CB8+4`), DMA-copies the static stub into the buffer's first `0x800` bytes (`0x401EB300`–`0x401EB338`; `0x400122C4`–`0x400122FC`), I-cache-invalidates `[base,base+0x800)` (CP15 `c7,c5,1`/`c7,c5,7`), writes a five-word handoff at `0x3F00D000`, and `blx`es the buffer base (`0x401EB398`; `0x40012358`). The descriptor mapping is `[+0]`=destination, `[+4]`=source (`0x4000E7DC`/`0x4000E7E8`; `0x400685B0`/`0x400685BC`), so the copy direction is static→buffer. The executed stub is therefore in-image static code, not host-supplied data.

**Confirmed (shared loader format).**
> APP and UPD use the same buffer format: a `0x10000` allocation, a `0x800` static stub copied to its base, the same five-word `0x3F00D000` handoff `{pispBuf, size, pbaseBuf, word4, word5}`, and the same stub behaviour: copy `size` bytes from `pispBuf` to `pbaseBuf`, then `blx pbaseBuf`. The two stub images differ in only three of the first `0xEC` words, and the differences are encoding/width variants that leave the loader protocol unchanged. The stub's first `0x800` is the loader; the final payload is at `pbaseBuf` (APP host-supplied `+0x3c`, default `0x40000000`; UPD load-address argument `+0x18`).

**Hypothesis (not confirmed) — the remaining execution links.**
> The `+0x800` device read (APP `0x401E1F80`–`0x401E1F90`; UPD `0x4000FB40`–`0x4000FB54`) is a separate payload staged to `0x3F000000`. In APP, the stub's `pispBuf`/`pbaseBuf` are host-supplied bRequest `0xFD` payload fields; a host convention could set `pispBuf=0x3F000000` and `pbaseBuf=0x40000000`, closing a host→device-read→staging→load→execute chain, but the in-image code does not establish it. The identity and behaviour of device #1 (`0x40021C7C` in APP; `0x4001A874(1)` in UPD) and its `[obj+0x60]` method are UNKNOWN. Do not promote a host→RAM execution claim without resolving them.

**Do not promote:** any statement that the executed `0x800` bytes are USB-received; any statement that the `+0x800` read is the stub's payload by construction; any statement that the stub is installed by an earlier stage; any claim that the D-cache/I-cache maintenance alone proves executability.

---

## 10. Single best next experiment

**Resolve device #1 and its `[obj+0x60]` read method.** This is the smallest static experiment that discriminates between the two remaining interpretations:

* If device #1 is the `A:`/`B:` storage device that the vendor `0x76` class writes (T-040/T-042), then the chain host→`0x76` write→`0x4F7` boot→device read→stub→payload is a real host→storage→execute path.
* If device #1 is a fixed/ROM device or a different medium, the boot path executes only pre-existing content and the `0x76` class remains storage-terminal.

Concretely: trace the object returned by `0x40021C7C` (APP) and `0x4001A874(1)` (UPD) into the device table at `0x40E4AF18`/`0x40D64D84` (APP) and compare the device id with the `vfsDevIdGetByName` table (`0x40D6418C`, `0x40011478`). Then disassemble the `[obj+0x60]` method for op `0xa` and check whether it writes only at the supplied destination or can also write `[base,base+0x800)`. That closes both T045-12 and the "first `0x800` not overwritten" gap.

A secondary, cheaper check: determine the host convention for APP `+0x28`/`+0x3c` (whether `pispBuf=0x3F000000` and `pbaseBuf=0x40000000`). That requires host-side protocol documentation or a captured request, not more firmware bytes; it is outside the current static scope.

---

## 11. Limits of this report

* **Mapping:** `VA = 0x40000000 + f` is the validated link mapping, not a physical map. No physical placement is claimed.
* **Runtime targets:** the device object `[obj+0x60]`, the `[obj+0x60]` method body, the low-address callees `0xB34`/`0x40000200`, and the host-supplied `pispBuf`/`pbaseBuf` values are not in the slices. They are marked UNKNOWN.
* **Writer census:** bounded to the in-slice literal users and their containing functions. Parameter-passed pointers, computed addresses, indirect dispatch, other cores, earlier stages, and the runtime device method are blind spots. The structs are beyond the slices, so static initializers are not visible.
* **DMA direction:** inferred from the in-image programming block (`reg 0x48`/`0x4c`) and the stub's own writes; both agree. A DMA-controller datasheet or a controlled replay would settle the naming.
* **No execution/emulation:** no claim is made about what the device actually does at runtime, whether the malloc succeeds, whether the device read completes, or whether `pbaseBuf` is executable. The report is a static data-flow/provenance result.

---

## 12. Artifacts

| Path | Purpose |
|---|---|
| `research/disassembly/T-045-boot-buffer-provenance.md` | this report |
| `scripts/disassembly/t045_lib.py` | read-only slice/word/Capstone/literal helpers |
| `scripts/disassembly/t045_provenance.py` | deterministic 185-assertion provenance harness (exit 0) |
