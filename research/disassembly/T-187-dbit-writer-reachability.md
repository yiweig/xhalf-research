# T-187 — the D-bit writer's reachability: `0x404073D4` is a **shutdown clear**, not a setter

**Task:** T-187 (Linear `XHF-338`). **Investigator:** disassembly-analyst. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, `XHF-13`); offline, read-only
static analysis. No device, hardware, network, emulation, firmware execution, or writes under
`firmware/`. **The UPD slice was not opened.** Region is disjoint from T-186 (mount-arm pointer
census); no `T-186-*` / `t186_*` / `T-188-*` / `t188_*` file was read or written. Nothing here is
promoted; the lead owns canonical grades.

**Question (one, falsifiable).** T-184 (`aff72f8`) reduced the persistence-bridged route's
arm-selection residual to **`D = 1` alone** on a normally booting unit, with `D` the persistent
RTC-record bit whose in-image store site T-181 lists as `0x404073D4`. Is that store reachable from
a host-composable path (a shell/EUC row), from internal paths only, or not at all — and does it
write `D = 1`?

---

## 0. Outcome

**PASS-internal-only — with one material correction: the site writes `D := 0`, not `D := 1`.**

| Fork | Verdict |
|---|---|
| **PASS-shell-composable** | **No.** No shell row reaches `FUN_40407398`; its only caller is the `"IsrCallback"` thread body. The other `D`-touching writers in the resolved census (boot, app and power-off paths) **clear** or **preserve** it; e.g. the `0x40523E94` power-off/RTC-wakeup family clears it (`bfc r0,#11,#1` at `0x40523F30`). No shell row is statically traced to this writer. |
| **PASS-internal-only** | **This is the result.** The containing function is created/entered only from `sysAppInit → devInitPrimary` (split-byte mount arm) and from an app-mode message (`0x10`); the store itself is on a path that ends in a non-returning power-off. At the store the source register is `P = 0` by a dominating branch, so the four `bfi` operations write `C = 0, D = 0, bits[4:3] = 0, bit12 = 0`. |
| **PASS-unreachable-static** | No — it is statically reachable (one direct `BL` at `0x404076F0`). |
| **INCONCLUSIVE** | Only for the *origin of a pre-existing* `D = 1`: the 24 resolved record-word stores never set bit 11, so a 1 must arrive from the persisted record (packer) or an unmodelled path (§6/§8). |

Three results carry the verdict:

1. **(a) The writer's function and what it writes.** `0x404073D4` is inside
   `FUN_40407398 = [0x40407398,0x40407694)` (764 B, 191 instructions; index layer
   *disassembler*, role battery/USB power monitor by its own strings and ADC/power-off code).
   The store is `str r0,[r3]` with `r3 = 0x40E4AE64` (the packed `C/D/E` record word, T-181
   §3.4). Its value is built by `ldr r0,[r3]` + four `bfi` from **`r4`**, and `r4 = P` is forced
   to **0** by the dominating `bne` at `0x404073AC` (`P != 0` skips the whole block). It then
   persists via `0x40041BE8` and calls the non-returning `[SP5K_POWER_OFF]` wrapper
   `0x401251B4`. **This site only ever clears `D`.**
2. **(b) The caller chains are internal.** Reference census of `0x40407398`: exactly one direct
   `BL` (`0x404076F0`, the `"IsrCallback"` thread body), **no** literal-pool word, table word,
   MOVW/MOVT pair or ADR form. The thread body calls the writer only when the split byte
   `byte[0x40E4AE5D] != 0` (mount arm). The thread is created (entry pointer
   `0x404076BC`, INDIRECT-RESOLVED via pool `0x4040777C`) by `FUN_4040771C`, called from
   `FUN_404077A8`, reached by (i) `devInitPrimary`'s mount-arm tail branch at `0x4001CDF8`
   (boot, `sysAppInit` → `devInitPrimary`) and (ii) the app-mode dispatcher `FUN_40400D50`
   message `0x10` (host reachability of that message UNKNOWN).
3. **(c) The route consequence.** On the `byte == 0` boot that the persistence-bridged route
   needs, the thread is either not created at all (the `devInitPrimary` mount-arm tail is taken
   only when the split byte is non-zero) or, if created later by the UI path, takes the
   `FUN_40406C64` branch and never calls `FUN_40407398`. Even on the mount arm the call is a
   shutdown clear. **The D = 1 conjunct therefore cannot be produced by this writer; it must
   pre-exist in the persisted record (a per-device data fact) or come from a writer outside the
   resolved census.**

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Provenance | `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`; 14,910,464 B (`0xE38400`) |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-hashed on every run (`xhalf.load_slice`, fail-closed) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5`; 38.5 % coverage — used only for orientation (extent cross-check); **the census does not use it** |
| Tools | Python **3.14.6**; `scripts/analysis/xhalf.py` (slice pin, address translation, `FunctionIndex`); this task's own A32 decoders (masks documented in §2). Capstone **5.0.7** was used interactively to read instruction text; every asserted word is re-derived from raw masks by the script |
| Command | `python3 scripts/disassembly/t187_dbit_writer_reachability.py` → **110 checks, 0 FAIL, exit 0**; `--tables` prints the links/census; `--json` for machine-readable output. Two consecutive runs are byte-identical |
| Census | one linear pass over 3,727,616 aligned words with same-block constant propagation; 26 LDR-literal sites for `0x40E4AE64` and 32 for `0x40E4AE50` are the only address materialisations; scope and blind spots in §6 |

Address convention: `va = 0x40000000 + slice offset` (`xhalf.VA_BASE`, the link base the image's
own reset code installs in `VBAR`; the physical load address remains UNKNOWN). Slice offset
`= va − 0x40000000`; container offset `= 0x8FE3D20 + slice offset`. Every range is
**end-exclusive**.

**Sealed/validated context cited:** T-184 @ `aff72f8` (the D-only residual; the site number; the
interrupt-init relabel); T-181 @ `8590501` (the residual formula; the record family; the persist
chain `0x40041BE8 → 0x4004148C → 0x40028608 → 0x400283A4`; the split byte `0x40E4AE5D`;
`devInitPrimary`); T-157 @ `5b6a9e8` (formula, RTC record identity, the raw `0x400283F0` API);
T-164 @ `8c6f4d4` (independent 64/64 formula); T-160 @ `1d934af` (P = `byte[0x1000517A] & 1`);
T-179 @ `63c41f4` (the `clbt` shell row 124). The formula and the RTC hop are **not** re-derived;
only the instruction-level facts this task's claims depend on are re-checked.

### Claim index

| ID | Claim | Status |
|---|---|---|
| T187-C0a–n | Provenance; decoder controls (positive + negative, ARM rotation, BFI, BLX H-bit) | PASS |
| T187-C1a–g | Writer extent `[0x40407398,0x40407694)`; pool words; index cross-check | PASS |
| T187-C2a–w | Store `0x404073D4`: op words, `r4 = P = 0` guard, `D := 0`, persist, power-off; call-target decode; leaf-callee check | PASS |
| T187-C3a–n | The function's other three record stores; second store `C := 1, D := 0`; third/fourth + power-off | PASS |
| T187-C4a–b | Every record-word access in the writer is one of four stores / four reads | PASS |
| T187-C5a–e | Reference census: one `BL`, no literal/table/MOVW/ADR | PASS (scoped) |
| T187-C6a–f | Thread body gates on split byte; `BL` to the writer | PASS |
| T187-C7a–h | Thread-create: entry pointer `0x404076BC` from pool `0x4040777C` | PASS (INDIRECT-RESOLVED) |
| T187-C8a–d | Wrapper `FUN_404077A8` → `FUN_4040771C` → event registration | PASS |
| T187-C9a–i | `devInitPrimary`: split-byte test, mount-arm tail `B 0x404077A8`, own `__func__` | PASS |
| T187-C10a–e | App dispatcher message `0x10` case → `FUN_404077A8` | PASS (host reachability UNKNOWN) |
| T187-C11a | `sysAppInit` → `devInitPrimary` | PASS (validated caller) |
| T187-C12a–k | Record-word store census (24 + the pinned `0x40523EF4` store), per-site D classification, no setter | PASS (scoped) |
| T187-C13 | Verdict: PASS-internal-only, with the clear-only correction | PASS |

---

## 2. Method and what the script tests

**Decoders.** Independent raw-mask decoders for: `B/BL/BLX(imm)` (bits 27:25==101; BLX via the
`1111` space with `imm26 = imm24:2|H`); LDR-literal (`01`, `I=0`, `P=1`, `B=0`, `W=0`, `L=1`,
`Rn=1111`); single data transfer immediate (**excluding the `P=0,W=0` LDRD/STRD space**, the
historical trap of treating bit 4 as a register-offset flag) and register offset (zero shift);
halfword/signed transfers; data-processing immediate with the **ARM modified-immediate rotation**
(`imm8 ROR 2*rot`); DP register; MOVW/MOVT; **BFI/BFC** (`cond 1111110 msb[4:0] Rd lsb[4:0] 001
Rn`, `Rn=1111` = BFC); PUSH/POP; STM; and ADR/`add|sub pc,#imm`. Decoder controls include
negative cases (BX is not a branch-imm; `ldr [r3]` is not LDR-literal; MOV is not BFI) and the
BLX `H` bit (`0xFB000000` → `+0xA`, not `+8`).

**Census.** A linear pass with same-block constant propagation. Constants come from
LDR-literal, MOV/MVN/AND/ORR/BIC/EOR/ADD/SUB immediate, ADD/SUB/ORR register, MOV register and
MOVW/MOVT; a resolved load from a known base is recorded with its base provenance; write-back
bases are tracked. A `BL`/`BLX` drops the AAPCS caller-saved set. A `B` (conditional or not)
**keeps** constants — a deliberate over-approximation that can add hits, never hide one. The pass
is **lexical**: literal data embedded in the instruction stream can perturb the constant map; the
24-site set is therefore *asserted*, so any drift fails the script instead of passing silently.

**Bit-11 classification.** For every resolved store, the script finds the enclosing basic block
(last branch target / control-flow instruction before the store), decodes every operation that
writes bit 11 of the stored register (`BFI/BFC` covering 11, `ORR/BIC/AND/EOR` immediate with bit
11, `MOV/MOVW/MOVT`, `LDR`), and asserts a pinned classification. It additionally proves
mechanically that **no** store block contains an `ORR` with bit 11 or a `BFI` into bit 11 from a
constant 1; the three `BFI`-from-register sites are tied to dominating `cmp/bne` guards that prove
the source register is 0.

**What a hit means.** A resolved store *could* write the record word. It does not prove
execution; it does not prove the address is not written through a form the census does not model
(§6).

---

## 3. (a) The containing function and what the store writes

### 3.1 Extent

`FUN_40407398 = [0x40407398, 0x40407694)`, 764 B. Evidence:

```
0x40407398  E92D4030  push {r4,r5,lr}      ; prologue
...
0x40407690  E8BD8030  pop  {r4,r5,pc}      ; epilogue
0x40407694  40E4AE64                        ; literal pool starts here
0x404076BC  E92D4030  push {r4,r5,lr}      ; next function (the thread body)
```

The index records the same extent (`va 0x40407398`, `end_va 0x40407694`, layer *disassembler*).
The function's own literals attribute strings **`"uBattADC = 0x%x"`** (`0x40B8FF21`) and
**`"don't reboot(adc less than 3.6V)"`** (`0x40B8FF32`), and the body reads an ADC, compares it
with `0x302F`, logs, sets a state flag at `0x413ACA60+0x74`, and calls the `[SP5K_POWER_OFF]`
wrapper. **Role: battery/USB-rail monitor on the power-off path — PROVISIONAL** (strings + ADC
compare + power-off are DIRECT; the exact physical quantity behind the ADC is not claimed).

### 3.2 The store at `0x404073D4`

```
0x404073A0  EBF54F72  bl   0x4015B170          ; lock/serialise
0x404073A4  EBF47266  bl   0x40123D44          ; P = byte[0x1000517A] & 1  (T-160/T-181)
0x404073A8  E2504000  subs r4,r0,#0            ; r4 = P
0x404073AC  1A00000B  bne  0x404073E0          ; <-- P != 0: skip the record block
0x404073B0  EBF47506  bl   0x401247D0          ; byte[0x40E7AE41] (leaf, clobbers no r4)
0x404073B4  E3500000  cmp  r0,#0
0x404073B8  0A000007  beq  0x404073DC          ; flag == 0: skip the store
0x404073BC  E59F32D0  ldr  r3,=0x40E4AE64       ; pool 0x40407694 = the record word
0x404073C0  E5930000  ldr  r0,[r3]
0x404073C4  E7C10014  bfi  r0,r4,#0,#2           ; C[1:0]       := r4[1:0]  = 0
0x404073C8  E7CB0594  bfi  r0,r4,#11,#1          ; D[11]        := r4[0]    = 0
0x404073CC  E7C40194  bfi  r0,r4,#3,#2           ; bits[4:3]    := r4[1:0]  = 0
0x404073D0  E7CC0614  bfi  r0,r4,#12,#1          ; bit12         := r4[0]    = 0
0x404073D4  E5830000  str  r0,[r3]               ; <-- the D store site
0x404073D8  EBF0EA02  bl   0x40041BE8           ; persist the 6-byte record (T-181 §3.4)
0x404073DC  EBF47774  bl   0x401251B4           ; [SP5K_POWER_OFF] — does not return
```

**`r4` is 0 on the only path that reaches the store.** The store block `0x404073BC..0x404073D8`
has **no branch target** other than fall-through from `0x404073B8` (whole-slice target scan,
T187-C2p); the only predecessor path sets `r4 = P` and branches *away* when `P != 0`; the
intervening call `0x401247D0` is a leaf that writes only `r3/r0` (T187-C2w). So all four `bfi`
operations write 0 and the site **clears** `C, D, bits[4:3], bit12`.

**The store is immediately followed by a non-returning power-off.** `0x401251B4` logs
`"[SP5K_POWER_OFF] >> %d ms"` (`0x40AFFF23`), then `0x401251D4: EAFFFFFE  b .` — it cannot
return. Every execution of the store at `0x404073D4` therefore ends in a power-off with
`D := 0` persisted.

### 3.3 The function's other record stores (all clear D)

The function contains **four** stores into `0x40E4AE64`:

| Site | Value written | Bit-11 effect | Then |
|---|---|---|---|
| `0x404073D4` | `C=0,D=0,bits4:3=0,bit12=0` (P==0 path) | **clear** | persist, power-off |
| `0x404074A0` | `bits11,12=0; bits0,1,3,4=0; bit0=1 (C=1); bit10=0` | **clear** | persist, power-off |
| `0x40407670` | `C=1` (r4==1 arm), `D=0` on both arms, `bits4:3=0` | **clear** | persist, power-off (`0x40407688`) |
| `0x40407680` | `bit12=1` (bit 11 preserved) | preserve | persist |

The second store's `C := 1` is worth recording for the route: a persisted `C = 1` is one of the
formula's failure states (`C ∈ {1,2}` fails the `B24` term). Whether it survives to the next boot
depends on the conditional P-gated normalisation (T-181 §3.5, which rewrites `C := 3`, `E := 0`
and preserves `D`) — out of scope here, but it is a *different* failure mechanism from `D = 1`.

### 3.4 What "the D field" is

`D` is bit 11 of the packed word at `0x40E4AE64`, i.e. bit 3 of record byte 1 at `0x40E4AE65`.
The formula's own extraction is pinned: `0x4001D128  ldrb r1,[r5,#0x15]` (r5 = `0x40E4AE50`),
`0x4001D12C  and r1,r1,#8`, compared against 0 (`bne` fails the `B24 ∧ D` term). The packer
`0x40041CF8` writes `word := b3|b2<<16|b1<<8|b0`, so the persisted record's byte 1 bit 3 reaches
`D` unchanged (T-181 §3.4; the RTC identity of those bytes is T-157's sealed evidence).

---

## 4. (b) Reference census and caller chains

### 4.1 Reference census of `0x40407398`

| Form | Result |
|---|---|
| `B/BL/BLX(imm)` targets | **exactly one**: `BL` at `0x404076F0` |
| LDR-literal pool words = `0x40407398` | none |
| Any aligned word = `0x40407398` (tables, raw pools) | none |
| MOVW/MOVT pairs = writer/thread VAs | none |
| ADR (`add/sub pc,#imm`) = writer/thread VAs | none |
| Branch targets into the store block `0x404073BC..D8` | none (fall-through only) |

Method: whole-slice branch-target decode (all conditions, `BLX` H bit), `xhalf.literal_refs`,
aligned-word equality, MOVW/MOVT adjacent pairs, and the ADR form. **Scoped negative:** computed
targets, runtime-registered pointers, other instruction modes (Thumb), and other images/stages
are not covered (§6).

### 4.2 The chains, traced to their entries

```
sysAppInit 0x40003498  (validated, T-018/T-019)
  └─ BL 0x400035E8
     devInitPrimary 0x4001CD00   (own __func__ string 0x40ADD66E)
        ├─ split test 0x4001CD9C: ldrb r3,[0x40E4AE50+0xD]
        │     byte == 0 -> 0x4001CDFC (full-init arm; no thread)
        │     byte != 0 -> 0x4001CDF8  b 0x404077A8        [mount arm]
        │
        └─ (also) FUN_40400D50 0x40400D50  app-mode dispatcher
              case 0x10 at 0x40400DA8 -> 0x40400F84
                 └─ BL 0x40400FF8 -> 0x404077A8
                       │
                       FUN_404077A8 0x404077A8
                         ├─ BL 0x404077B0 -> FUN_4040771C
                         └─ b 0x4006A0E4 (register event 0x14, cb 0x40406C30)
                              │
                              FUN_4040771C 0x4040771C
                                ├─ creates queue "IsrCallbackEventFlag" (0x4006E474, block 0x413ACA60)
                                └─ thread create 0x40041138:
                                     name "IsrCallback" (0x40B8FF69), entry r1 = 0x404076BC
                                     (pool 0x4040777C), handle -> [0x413ACA60+0x7C]
                                       │
                                       FUN_404076BC 0x404076BC  thread body
                                         queue get 0x4006E4A4(0x413ACA60, 0x300, 1, &msg)
                                         if byte[0x40E4AE5D] != 0:
                                            BL 0x404076F0 -> FUN_40407398
                                         else if msg & 0x200: 0x401236CC
                                         else:               FUN_40406C64
                                               │
                                               FUN_40407398
                                                 0x404073D4: D := 0; persist; power-off
```

| Link | Claim | Grade |
|---|---|---|
| L1 | `FUN_40407398` has exactly one static caller (`BL 0x404076F0`) | **DIRECT** (scoped to branch-imm forms) |
| L2 | the caller is the `"IsrCallback"` thread body `FUN_404076BC`, and the call is gated by `byte[0x40E4AE5D] != 0` | **DIRECT** (words at `0x404076E4–F0`) |
| L3 | `FUN_404076BC` is the thread entry passed to the create wrapper; the pointer is pool word `0x4040777C` consumed once at `0x40407758` | **INDIRECT-RESOLVED** (pool→r1; the actual launch/scheduling is a runtime fact) |
| L4 | the creator `FUN_4040771C` is called by `FUN_404077A8` (`BL 0x404077B0`) | **DIRECT** |
| L5a | `FUN_404077A8` is reached from `devInitPrimary`'s mount-arm tail (`B 0x4001CDF8`), only when the split byte is non-zero | **DIRECT** |
| L5b | `FUN_404077A8` is also reached from the app dispatcher's message-`0x10` case (`BL 0x40400FF8`) | **DIRECT**; host reachability of message `0x10` **UNKNOWN** |
| L6 | `devInitPrimary` is called by `sysAppInit` (`BL 0x400035E8`) | **DIRECT** (validated caller name) |
| L7 | at the store, `r4 = P = 0`; the four `bfi` write `D := 0`; the record is persisted | **DIRECT** |
| L8 | the store path ends in the non-returning `0x401251B4` power-off | **DIRECT** |

*API names in the diagram are inferred from argument shape, the `"IsrCallback"` strings and the
handle store, not from symbols: `0x40041138` is a thread-create/pool wrapper, `0x4006E474` a
named-object creator, `0x4006E4A4` the blocking receive. The pointer flow and the gates are what
the claims rest on; the API labels are PROVISIONAL.*

**The thread body's split-byte test is the gate that matters for the route.** On a `byte == 0`
boot (the arm the persistence-bridged route needs), even if the UI later creates the thread, the
body takes the `FUN_40406C64` branch and **never reaches `FUN_40407398`**. On a mount-arm boot
(`byte != 0`) the monitor runs, and its record writes clear `D` before powering off.

### 4.3 Classification of the entry paths

| Candidate category | Finding |
|---|---|
| **Shell rows** | No shell row dispatches to `FUN_40407398`. The shell registry's `clbt` handler (`0x40522BA8`, T-179 row 124) was **not** statically traced to any record-word store; the store family at `0x40523E94` is reached from the UI power-off/RTC-wakeup function `FUN_40523F9C` (`"PWR Off(%d)"`, `"Set RTC Wakeup"`) ← `FUN_40400D50`, and it clears `D` (`bfc r0,#11,#1` at `0x40523F30`). A shell→UI-message route from `clbt` to that function is possible but unproven; a complete shell-row → record-store reachability census was **not** performed (blind spot). |
| **POCU / ISR** | No IRQ registration points at the writer or its thread body; `0x4006A0E4` registers `0x40406C30` (a queue-create wrapper), not the writer. The `"IsrCallback"` name is the thread's name, not an ISR vector. |
| **RTC maintenance** | The persist path (`0x40041BE8 → 0x4004148C → 0x40028608 → 0x400283A4`) writes the record from the packed word; no `D = 1` source. The separate `"RTC Lost"` repair (`0x4001CBA4`, called from `devInitPrimary` at `0x4001CD64`) clears `D` on its EQ arm (`biceq r2,#0x800` at `0x4001CCA4`) and preserves it on the NE arm. |
| **Calibration / other record writers** | The remaining resolved writers (`0x4051727C`, `0x4051766C`, `0x405C80FC`, `0x405CAB5C`, `0x405E3F18`, …) preserve `D`; see §5.2. |

---

## 5. (c) Verdict and the `D = 1` question

### 5.1 The fork

**PASS-internal-only.** Named internal paths:

* `sysAppInit → devInitPrimary → (split-byte mount arm) → FUN_404077A8 → FUN_4040771C →
  thread entry FUN_404076BC → FUN_40407398 → store 0x404073D4` (boot path); and
* `FUN_40400D50 (app message 0x10) → FUN_404077A8 → …` (app-mode path).

Neither is a shell row, and the store itself is a `D := 0` shutdown clear.

**Consequence for route 2 variant B:** not fully host-composed. The route's residual `D = 1`
cannot be produced by this writer; it must be a pre-existing persisted-record fact on the device
(or come from a writer outside the resolved census). This is stronger than "RTC-conditioned":
the *only* code that touches `D` in the resolved image either clears it or preserves it.

### 5.2 Is there any in-image `D = 1` setter? (scoped census)

The census resolves **24** distinct stores into `0x40E4AE64` (plus the `0x40523E94` power-off/
RTC-wakeup family store `0x40523EF4`, pinned separately because its base is materialised across a
PC jump table). Each
store's effect on bit 11:

| Class | Sites |
|---|---|
| **CLEAR** | `0x400DF224`, `0x400DF278`, `0x404073D4`, `0x404074A0`, `0x40407670`, `0x40523F34` (power-off/RTC-wakeup), `0x40524364` |
| **CLEAR (conditional)** | `0x4001CCB0` (`biceq #0x800`; NE arm preserves) |
| **PRESERVE** | `0x4001CCCC`, `0x40041DE8`, `0x40041DEC`, `0x40041E04`, `0x400DF1C8`, `0x400DF368`, `0x400DF3D0`, `0x400DF828`, `0x4012518C`, `0x40125194`, `0x40407680`, `0x4051727C`, `0x4051766C`, `0x405C80FC`, `0x405CAB5C`, `0x405E3F18` |
| **SET** | **none** |

The four `BFI`-from-register sites are tied to dominating guards that prove the source is 0:
`0x400DF1E4/E8` (r4==0), `0x400DF250/54` (r4=P==0), `0x404073A8/AC` (r4=P==0),
`0x40524340/44` (r5==0). The mechanical sweep finds no `ORR` with bit 11 and no `BFI` into bit 11
from a constant 1 in any store block. The two parameter-base packers (`0x40041C94`,
`0x40041CF8`) are **record loads**: they write the word from the record bytes, so a 1 reaches
bit 11 only if record byte 1 already has bit 3 set (T-181 §3.4 / T-157).

**Therefore:** within the resolved image, `D = 1` is not written by any store; it is a property
of the persisted 6-byte record's byte 1 (or of an unmodelled path). On a device whose record is
absent/invalid (checksum fails), the packer leaves the previous RAM word — BSS-zero at a cold
boot — so `D = 0` by default.

### 5.3 Corrections for the lead (not applied to other agents' reports)

1. **T-181 §3.4 / §4 F2 and T-184 §8** describe `0x404073D4` as a writer that "writes C and D
   from a parameter" and "can set it". The instruction is indeed a `bfi` into `D`, but the
   parameter register is `P`, and the dominating `bne` at `0x404073AC` makes it 0 on the only
   path that reaches the store. **The site only clears `D`.**
2. **T-181 §3.4** calls `0x4001CCB0/CCCC` "`devInitPrimary`'s own repair path". It is the body of
   a nested function `[0x4001CBA4, …)` whose strings are `"!!RTC Lost(%x)"` / `"Rtc Lost"`,
   called from `devInitPrimary` at `0x4001CD64`. This does not change the D conclusion (it
   clears `D` only on its EQ arm).
3. **T-181 §3.4** attributes the record stores `0x40523EF4/0x40523F34` to "the `clbt` handler
   family, row 124". The direct-call graph does not support that: `0x40523E94`'s only caller is
   `0x40523F9C` (`"PWR Off(%d)"`, `"Set RTC Wakeup"`), whose only caller is `FUN_40400D50`; the
   `clbt` handler `0x40522BA8` has no resolved edge to either. The store class (clear `D`) is
   unaffected.

None of these corrections changes the validated formula or T-184's residual reduction; they change the
*setter* side of the route.

---

## 6. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | `FUN_40407398` has exactly one static caller (`BL 0x404076F0`) | every aligned word; B/BL/BLX(imm) targets, literal pools, aligned-word equality, MOVW/MOVT, ADR | computed/indirect dispatch, runtime-registered pointers, Thumb, other images/stages |
| N2 | No store in the resolved census sets bit 11 | 24 resolved stores + the pinned `0x40523EF4` store; per-site bit-field decode and guard proof | stores through parameter bases, double-indirected pointers, DMA/device writes, unmodelled arithmetic |
| N3 | At `0x404073D4`, `r4 = 0` and `D := 0` | the store's basic block has no other entry; the guard and the leaf callee are pinned | a signal handler or DMA writing `r4` mid-block (not modelled; no evidence) |
| N4 | The writer is not created on a `byte == 0` boot via `devInitPrimary` | the split test at `0x4001CD9C` and the tail branch at `0x4001CDF8` | a second creation path outside the two found; runtime re-creation |
| N5 | The thread body does not call the writer when `byte == 0` | `0x404076E4–F0` | the byte changing between the test and the call (single-threaded read; a race would still require `byte != 0`) |
| N6 | `0x404073D4` is followed by a non-returning power-off | `0x401251D4: b .` | the power-off wrapper's callees side effects (not modelled) |
| N7 | No literal/MOVW/MOVT/ADR materialisation of `0x40407398` or the record word | aligned 32-bit forms | byte-wise tables, compressed data, computed bases |
| N8 | `D` is bit 3 of record byte 1 | the formula extraction at `0x4001D128–12C` and the packer at `0x40041CF8` | **the RTC hop's byte-level identity carries T-157's sealed evidence**; the raw 6-byte API `0x400283F0` (`0x40028124` → `0x40041550` cmd 1, from the clock/`Set Time` function `FUN_4031E060`) was **not** traced and could, in principle, write those bytes |
| N9 | The census is lexical | whole slice, same-block propagation; the 24-site set is asserted | jump-table data inside the linear scan (this is why the `0x40523EF4` site is pinned separately) |

**Runtime facts deliberately not claimed:** the value of `P`, the split byte, the record bytes,
`B15`, `B24`, `D`; whether the thread is scheduled; whether any retail unit has a valid record;
whether the power-off wrapper returns in some build.

**Assumption stated:** `va = 0x40000000 + offset` is the link address (the image installs
`VBAR = 0x40000000`); the physical load address remains UNKNOWN.

---

## 7. Alternatives considered

1. **"`0x404073D4` can set `D` because the `bfi` source is a parameter."** Refuted: the parameter
   is `P`; the only path to the store has `P == 0` (dominating `bne`), and the store block has no
   other entry. A caller cannot enter at `0x404073BC` with `r4 = 1`.
2. **"The intervening `BL 0x401247D0` could change `r4`."** Refuted: its body is
   `ldr r3,[pc,#4]; ldrb r0,[r3,#1]; bx lr` — it writes only `r3/r0`. (AAPCS also makes `r4`
   callee-saved.)
3. **"The store is on a live path that continues after it."** Refuted: the next call is
   `0x401251B4`, which ends in `b .`; it never returns.
4. **"On a `byte == 0` boot the UI-created thread still runs the monitor."** Refuted by the
   thread body's own `byte[0x40E4AE5D]` test: `byte == 0` takes `FUN_40406C64`.
5. **"Some other store in the image sets `D`."** Not in the resolved census: 24 stores, all
   clear or preserve; the mechanical sweep finds no ORR/BFI setter. The remaining possibilities
   are the published blind spots (parameter/double-indirect/DMA/other stage, and the raw RTC
   write API).
6. **"A hit in the census means the code runs."** No; the chains in §4 are argued from branch
   targets and guards, not from hit counts.

---

## 8. Single best next experiment

**Question:** does the raw 6-byte RTC write API `0x400283F0` (T-157) write the **same** bytes the
formula reads as `C/D/E` — and can any caller put a 1 into record byte 1 bit 3?

**Why it decides the remaining uncertainty.** Every word-level writer has now been classified;
the only in-image path that writes the record bytes *without* passing through the packed word is
the `0x400283F0` API. Its reachable caller is `0x40028124`, called from `0x40041550` command 1,
called from the clock/`Set Time` function `FUN_4031E060` (`"Set Time ..."`, `"Reliable Code
[0x%x]"`). If that path writes the record's byte 1 and can set bit 3 while satisfying the
`b5 = sum(b0..b3)` check, then a host-facing time/config command would be a `D = 1` setter and
PASS-internal-only would be overturned; if it writes a different bank (or cannot satisfy the
check), `D = 1` is strictly a factory/persisted fact.

**Bounded scope:** `FUN_4031E060` → `0x40041550` (cmd 1) → `0x40028124` → `0x400283F0` →
`0x40028368` → `0x40057484`; plus the 6-byte buffer construction and the `b5` checksum. ~5
functions, one pass, offline. A secondary, hardware-gated option is a read-only RTC dump on a
booted unit (record bytes `0x10..0x15`) to settle the *values*.

**Why not something else:** the writer's own chain is closed; the D-only residual is validated;
the power-off/RTC-wakeup family clears. The only decision-relevant static unknown left on the setter side is the
raw RTC write path (and, behind it, the record's byte-level identity).

---

## 9. Reproduction and key ranges

```sh
python3 scripts/disassembly/t187_dbit_writer_reachability.py            # 110 checks, 0 FAIL, exit 0
python3 scripts/disassembly/t187_dbit_writer_reachability.py --tables   # links + census
python3 scripts/disassembly/t187_dbit_writer_reachability.py --json     # machine-readable
```

The script verifies the slice SHA-256 via `xhalf.load_slice` before the first read (mismatch
aborts, exit 1), re-reads every pinned word, decodes every branch/call target mechanically, and
writes nothing to the repository, the index or the firmware.

| region | VA range | slice offset | container offset |
|---|---|---|---|
| writer function (whole) | `[0x40407398,0x40407694)` | `[0x407398,0x407694)` | `[0x93EB0B8,0x93EB3B4)` |
| D store + guards | `[0x404073A0,0x404073E0)` | `[0x4073A0,0x4073E0)` | `[0x93EB0C0,0x93EB100)` |
| second record store | `[0x40407480,0x404074DC)` | `[0x407480,0x4074DC)` | `[0x93EB1A0,0x93EB1FC)` |
| third/fourth stores + power-off | `[0x4040764C,0x4040768C)` | `[0x40764C,0x40768C)` | `[0x93EB36C,0x93EB3AC)` |
| thread body | `[0x404076BC,0x40407714)` | `[0x4076BC,0x407714)` | `[0x93EB3DC,0x93EB434)` |
| thread create | `[0x4040771C,0x40407770)` | `[0x40771C,0x407770)` | `[0x93EB43C,0x93EB490)` |
| wrapper | `[0x404077A8,0x404077C8)` | `[0x4077A8,0x4077C8)` | `[0x93EB4C8,0x93EB4E8)` |
| app dispatcher case 0x10 | `[0x40400F84,0x40401000)` | `[0x400F84,0x401000)` | `[0x93E4CA4,0x93E4D20)` |
| `devInitPrimary` split test + tail | `[0x4001CD00,0x4001CDFC)` | `[0x1CD00,0x1CDFC)` | `[0x9000A20,0x9000B1C)` |
| `sysAppInit` call | `[0x400035E0,0x400035EC)` | `[0x35E0,0x35EC)` | `[0x8FE7300,0x8FE730C)` |
| RTC Lost repair | `[0x4001CBA4,0x4001CCF4)` | `[0x1CBA4,0x1CCF4)` | `[0x90008C4,0x9000A14)` |
| power-off wrapper | `[0x401251B4,0x401251D8)` | `[0x1251B4,0x1251D8)` | `[0x9108ED4,0x9108EF8)` |
| `0x40523E94` record store family (pinned) | `[0x40523E94,0x40523F80)` | `[0x523E94,0x523F80)` | `[0x9507BB4,0x9507CA0)` |

---

## 10. Handoff

* **Result and grade:** **(a) PASS** — the containing function is
  `FUN_40407398 = [0x40407398,0x40407694)`, and the site `0x404073D4` writes
  `C := 0, D := 0, bits[4:3] := 0, bit12 := 0` from `r4 = P = 0`, then persists and powers off.
  **(b) PASS** — the full caller chain is traced: `sysAppInit → devInitPrimary → (mount arm)
  → FUN_404077A8 → FUN_4040771C → thread entry FUN_404076BC → FUN_40407398`, plus the app
  dispatcher message-`0x10` path; the only other `D`-touching family (UI power-off/RTC-wakeup)
  clears `D`, and no shell row is statically traced to this writer.
  **(c) PASS-internal-only**, with the correction that the writer *clears* `D`.
* **New evidence:** the `r4 = P = 0` guard at `0x404073A8/AC`; the four `bfi` operands; the
  non-returning power-off `0x401251B4`; the `"IsrCallback"` thread chain and its entry pointer
  pool `0x4040777C`; the split-byte mount-arm tail at `0x4001CDF8`; the app-message-`0x10`
  creation path; the 24-site record-word census with per-site D classification; the mechanical
  "no setter" sweep; the `RTC Lost` repair function identity.
* **Remaining uncertainty:** the origin of a pre-existing `D = 1` (factory vs an unmodelled
  writer); the raw `0x400283F0` RTC write path (the next experiment); the runtime values of `P`,
  the split byte and the record; whether `FUN_4031E060`'s "Set Time" bytes are the same record.
* **Reproducible artifacts:** `scripts/disassembly/t187_dbit_writer_reachability.py` (110
  checks, 0 FAIL), this report.
* **Failures/negatives:** no shell row reaches the writer; no store in the resolved census sets
  `D`; the writer's own store is on a terminal power-off path; the thread body cannot call the
  writer on a `byte == 0` boot.
* **Single best next experiment:** trace `FUN_4031E060 → 0x40041550 (cmd 1) → 0x40028124 →
  0x400283F0` and decide whether that raw 6-byte RTC write targets the record's bytes and can set
  byte 1 bit 3 (§8).
* Nothing is promoted; promotion remains with the lead after independent validation.

**Validator focus.** (1) Re-derive the store block `0x404073BC–D8` and the guard `0x404073A8/AC`
independently, and confirm no branch targets into the block. (2) Confirm `0x401251B4` cannot
return (`0x401251D4: b .`) and that the store path reaches it unconditionally. (3) Re-derive the
24-store census with an independent method and check the bit-11 classification, especially the
three `BFI`-from-register sites and their guards. (4) Re-check the pinned store
`0x40523F34`/`bfc #11,#1` and whether any shell row reaches its caller `0x40523F9C`. (5) Re-derive the thread-create argument and the split-byte gate in
`FUN_404076BC`. (6) Check the "no setter" claim against stores through parameter bases and
double-indirected pointers (the stated blind spots).
