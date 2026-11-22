# T-160 — P's semantics (`0x1000517A.0`) and the init-mode service census

**Task:** T-160 (`disassembly-analyst`), investigative slot 2 of 2 on the 2.00 APP slice.
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear XHF-13). Static,
read-only, offline. **The UPD slice was not opened.**
**Date:** 2026-11-22. **Status:** investigative, **pending independent validation**. Nothing is
promoted; the lead owns canonical grades.

**Inputs (re-verified on every script run; hard failure on mismatch)**

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (read only) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)`, 14,910,464 B (`0xE38400`) |
| APP SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed, matches**) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed, matches**) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice pin, A32 branch/literal decoders). Capstone 5.0.7 used **interactively for exploration only** — **no assertion depends on it**. REA/Ghidra not used (Ghidra provider unconfigured). |
| Cited contracts | T-157 @ `5b6a9e8`, T-154 @ `da7dc63`, T-148 @ `a317db6`, T-150 @ `33d7b47`, T-132 @ `2c56375`, T-081, T-087 |

**Address model.** `VA = 0x40000000 + file_offset` (**PROVISIONAL**; physical load address
UNKNOWN). Slice file offset = `VA − 0x40000000`; container absolute offset = `0x8FE3D20 + slice
offset`. Every range is **end-exclusive** `[start, end)`.

**Reproduction**

```sh
python3 scripts/disassembly/t160_p_semantics.py    # 78 PASS, 0 FAIL, exit 0  (~2.4 s)
python3 scripts/disassembly/t160_mode_census.py    # 118 PASS, 0 FAIL, exit 0 (~5.5 s)
python3 scripts/disassembly/t160_p_semantics.py -v # per-assertion listing
```

---

## 0. Result in one paragraph

**Bit 0 of `byte[0x1000517A]` is the USB plug-in / attach status (1 = attached), read live as a
single read-only input bit.** The naming evidence is in-image and function-level: the USB HAL
getter `0x40056F1C` returns exactly `byte[0x10005000+0x17A] & 1`, and the two halves of
`halusbPlugInDetect` (`0x402EE2E4`, `0x402EE464`) call that getter through a literal function
pointer and log `"halusbPlugInDetect ReqGet/RspGet FAIL"` when it returns **0** — i.e. zero means
"no plug-in". Ten further sites treat the same bit as a live cable-state predicate (polled with
timeouts inside USB HAL transfer loops, used to abort USB operations on unplug, re-sampled per
call by the power/key debouncer), and the standby code registers the containing block as a
wake-up **GPIO** group. There is **no writer** to the byte anywhere in the APP slice. It is
therefore **runtime state sampled at the moment of the read — not an in-image constant and not a
reset-latched per-device strap**. The residual unknown is electrical, not logical: which signal in
that block the pin/status bit mirrors (VBUS comparator, USB-ID, or a PHY status bit) — no string
in the slice names it.

For the census: the boot byte (T-157) selects **two complementary init profiles, and each arm is
missing a different piece of the composed route.** The **byte == 0** arm runs the long
`devInit2 → modeswInit → sysgRes → cdspBootInit → appInit → appInit2` block, and `appInit`
performs the **USBTARGET registrations** (target 0, target 1 and **target 3 = the `0x401BC540`
UVC/EUC handler**) — but in this arm `devInitPrimary`'s disk-enumeration branch is **skipped**, so
the NAND block volumes `A:`/`B:` are **not** mounted. The **byte == 1** arm skips all of that and
runs `cmdTaskInit` early — and in this arm `devInitPrimary` **does** enumerate the disk
(`mountDevice(1)`, `mountVolume(0)`, `mountVolume(7)` and, via `nandDevDetect`,
`vfsMount`). Two services run on **both** arms regardless: the **AMPFS server** (the `Cmd` task
body calls `ampIpcInit` and dispatches service id 12 → `ampFsdInit` → creates the `ampfs` thread)
and the **console UART** (`uartInit(0, 115200, 0, 0)` in the common pre-block). The **USB device
stack** (`usb_platform` init: USBCONTROL/USBTARGET/USBMSDC/USBDPC tasks and queues) is brought up
by `usbModeSet(1)` at USB-mode entry, not by either arm. Crucially, the **USB-mode entry path
itself registers target 3** (`0x40523510` in `SP5K_USB_MODE_PCCAM`, `0x405E2E10` in the
re-connection path), so the mount-capable arm acquires the EUC registration when USB mode is
entered without needing `appInit`.

**Fork grades**

| Fork | Grade |
|---|---|
| **PASS-named-P** | **PASS** — `0x1000517A.0` = USB plug-in/attach status, named by `halusbPlugInDetect`'s use of the getter (in-image function-level naming) plus ten behavioural sites. |
| **PASS-mode-census** | **PASS** — all four requested service groups are resolved to an arm (or to "neither arm / runtime"), with the data-driven items named (see §6.6). |
| **Overall** | **PASS-named-P + PASS-mode-census.** The composed route's mode-conditionality is decided: the **mounts are in the byte==1 arm**, the **EUC registration is in both** (appInit in byte==0; the USB-mode entry path in byte==1), the **AMPFS server and console are in both**, and the **USB stack is a runtime mode-set**. The entry condition is named: **the byte==1 arm requires the USB attach bit `P == 1` (P is *necessary*, not sufficient — T-157's mask/RTC conjunction still applies).** |

---

## 1. Claim table

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T160-C0** | Provenance: slice size/SHA-256 re-verified on every run; scripts fail closed; tool versions recorded; no assertion depends on a disassembler | **PASS** | DIRECT |
| **T160-C1** | `byte[0x1000517A]` is a **read-only** single bit: 16 read sites, **0 writes**, all `ldrb`+`and/tst #1`; every base register resolves to `0x10005000` (or the absolute `0x1000517A` alias) | **PASS** | DIRECT |
| **T160-C2** | The USB HAL getter `0x40056F1C` is `return *(0x10005000+0x17A) & 1` | **PASS** | DIRECT |
| **T160-C3** | `halusbPlugInDetect` (`0x402EE2E4` req / `0x402EE464` rsp) calls `0x40056F1C` through a literal pointer and treats **0 as a plug-in-detect FAIL** ⇒ the bit is the **USB plug-in/attach status**, 1 = attached | **PASS** | DIRECT (naming) |
| **T160-C4** | The bit is used as a live predicate: polled with timeouts in the USB HAL (`0x4005642C`, `0x40056520`, `0x40056914`, `0x40056C54`, `0x40056DBC`), used to abort USB work when 0 (`0x4038DC4C`, `0x4038E274`, `0x4038E308`), re-sampled per call by the power/key module (`0x40122CD0`) | **PASS** | DIRECT |
| **T160-C5** | The standby wake-up decoder treats base `0x10005000` as a **GPIO** group (group id 8) and offset `0x17A` as a pin-status byte; its log names the group "USB" | **PASS** | DIRECT |
| **T160-C6** | Therefore the bit is **runtime state, not a reset-latched strap and not a per-device fact**; the electrical signal it mirrors is **UNNAMED** | **PASS (class) / UNKNOWN (signal)** | class DIRECT, signal UNKNOWN |
| **T160-C7** | `sysAppInit`'s first mode branch (`0x40003570`, byte==0 → `0x4000FB9C`) and its second (`0x40003608`, byte==0 → the full block) are re-derived; the byte==0 block `[0x4000361C,0x40003740)` is 32 straight-line `BL`s with no conditional branch | **PASS** | DIRECT |
| **T160-C8** | `appInit 0x400F86F4` has exactly one `BL` caller (`0x40003700`, byte==0) and registers USBTARGET **targets 0, 1 and 3** through thunks `0x40234A80`/`0x40234A7C`/`0x40234A84`; `appInit2 0x400F8914` is byte==0 only | **PASS** | DIRECT |
| **T160-C9** | Target 3's `+0x40` slot receives `0x401BC540` (the UVC/EUC setup handler) from `0x401BD000`; the registrar's slot layout is `[base+4*id+0x40]`, `[+0x2c]`, `[+0x18]`, `[+0x54]`, `[+0x68]`, `[+0x7c]` | **PASS** | DIRECT |
| **T160-C10** | Target 4's registrar `0x402E0F1C` (slot `+0x40` = `0x402E0EC4`) has **no caller and no pointer** in the slice (its thunk `0x40234A88` is unreferenced) | **PASS** | scoped negative |
| **T160-C11** | The USB-mode entry paths also register target 3: `0x40523510` (`SP5K_USB_MODE_PCCAM`) and `0x405E2E10` (re-connection) both call the `0x40234A84` thunk | **PASS** | DIRECT |
| **T160-C12** | `devInitPrimary 0x4001CD00` (called from `sysAppInit`'s **common** pre-block) branches on `byte[0x40E4AE5D]`; its disk enumeration `0x4001C918` runs only when that byte is non-zero | **PASS** | DIRECT |
| **T160-C13** | `byte[0x40E4AE5D]`'s only writer is the gate evaluator's positive path (`0x4001D190`), which is the same path that returns 1 and therefore writes the boot byte = 1 ⇒ **the disk enumeration and the volume/FS mounts run only on the byte==1 arm** | **PASS** | DIRECT |
| **T160-C14** | The mount chain is `0x4001C918 → 0x400BD608 → 0x400BD5C8 → mountDevice(1) / mountVolume(0) / mountVolume(7)`, and `mountVolume` reaches the `nandDevDetect` function (call site `0x400C8FDC`) → `vfsMount(0x4000FE24)` (filesystem mount) | **PASS** | DIRECT |
| **T160-C15** | `__devDiskEnumBoot 0x4001C918` has exactly one `BL` caller (`0x4001CDC4`), behind the `[0x40E4AE5D]` gate; the no-arg thunk `0x4001C9A8` is unreferenced | **PASS** | scoped negative |
| **T160-C16** | The `Cmd` task body (`0x401EFC38` → `0x40295888`) calls `ampIpcInit` (`0x402958B0 → 0x402957EC → 0x402F38D8 → 0x40022778`) and dispatches **service id 12** (`0x40295868`) which the dispatcher's jump table routes to `0x402F39E8 → ampFsdInit 0x400247F0` → creates the `ampfs` thread (`0x4002333C`) | **PASS** | DIRECT + INDIRECT-RESOLVED |
| **T160-C17** | `cmdTaskInit` has exactly two `BL` callers (one per arm) ⇒ the `Cmd` task, and therefore `ampIpcInit` + `ampFsdInit`, run on **both arms** | **PASS** | DIRECT |
| **T160-C18** | The console (`uartInit 0x4000E2E8(0, 0x1C200, 0, 0)` at `0x400034D0`) and the VFS init + `ram`-on-`/RAM` mount (`0x400035A0 → 0x4000FD40 → 0x4002FE88 → posix_mount`) are in the **common** pre-block ⇒ both arms | **PASS** | DIRECT (console cross-checks T-087) |
| **T160-C19** | The USB device stack (`usb_platform` init `0x401E024C`: USBCONTROL/USBTARGET/USBMSDC/USBDPC tasks + queues + EP handler registration) has exactly one `BL` caller, `0x4038D7CC`, inside the `mode==1` branch of `usbModeSet 0x4038D764`, behind the one-shot guard `[0x4138E5C4+5]` | **PASS** | DIRECT |
| **T160-C20** | No direct `BL`/`BLX(imm)`/tail-`B`/literal-pool edge reaches `0x401E024C` from either arm's init entry set within depth 4 ⇒ the USB stack is a **runtime mode-set**, not an arm service | **PASS (scoped)** | bounded negative |
| **T160-C21** | The retail value of `P`, and hence which arm a given device takes, is a **runtime/hardware fact** | **not claimed** | INCONCLUSIVE by design |

---

## 2. Part (a): P's semantics

### 2.1 The two readers T-157 named (re-decoded word by word)

`0x4001D0DC` is the boot-gate evaluator. Its two P reads (T157-C6) are:

```
0x4001D13C  E59F1074  ldr  r1,=0x10005000      ; pool 0x4001D1B8
0x4001D140  E5D1017A  ldrb r0,[r1,#0x17a]      ; <-- P (read 1)
0x4001D144  E3100001  tst  r0,#1               ; bit 0 only
0x4001D148  0A000001  beq  0x4001D154
0x4001D154  E5D1017A  ldrb r0,[r1,#0x17a]      ; <-- P (read 2)
0x4001D158  E2100001  ands r0,r0,#1
0x4001D15C  0A000013  beq  0x4001D1B0           ; P&1 == 0 -> return 0
```

The evaluator's positive path writes `byte[0x40E4AE5D]=1` at `0x4001D190`
(`E5C3000D strb r0,[r3,#0xd]`) and the negative path (`0x4001D1AC E3A00000`) leaves it
untouched. That side effect matters for §3.

`0x40122CD0` (the ÷10-counter / `0x3E80` reader) is:

```
0x40122CD4  ldr  r3,=0x10005000
0x40122CD8  ldrb r3,[r3,#0x17a]     ; P
0x40122CDC  tst  r3,#1
0x40122CE0  beq  0x40122D28         ; P&1 == 0 -> force status byte = 1
...
0x40122D00  bl   0x40122480         ; veneer -> 0x4001D054 = adcRead(channel 2)
0x40122D08  cmp  r0,#0x3e80         ; <= 16000 -> status = 1, else status = 0
```

`0x40122480` is a one-instruction veneer to `0x4001D054`, which reads **ADC channel 2**
through `0x40042BFC` (a bounded `adcRead(channel, &value)` wrapper, `cmp r0,#0xe`). So this
site re-samples P **on every call** (it sits in the power/charger module that owns the
`ReCheckBatteryLevel` / `PowerIC_Charger_type_*` / `SetUSBCRGVIN` strings) and debounces a
status byte at `0x40D70C7C`. That is a live cable-state input used for a charger/USB decision,
not a read-once strap.

### 2.2 The naming evidence (the decisive link)

The USB HAL exposes a small accessor:

```
0x40056F1C  E59F3008  ldr r3,=0x10005000
0x40056F20  E5D3017A  ldrb r0,[r3,#0x17a]
0x40056F24  E2000001  and  r0,r0,#1
0x40056F28  E12FFF1E  bx   lr
```

Both halves of `halusbPlugInDetect` take the **address** of that getter from a literal pool and
call it through the pointer:

```
0x402EE340  E59F3090  ldr  r3,=0x40056F1C    ; the P&1 getter as a function pointer
0x402EE344  E12FFF33  blx  r3
0x402EE348  E3500000  cmp  r0,#0
0x402EE34C  1A000003  bne  0x402EE360        ; non-zero -> continue the ReqGet exchange
0x402EE354  E59F0084  ldr  r0,=0x40B4B500    ; "halusbPlugInDetect ReqGet FAIL\n"
0x402EE358  ...       blx  <log>

0x402EE4C8  E59F30A0  ldr  r3,=0x40056F1C    ; same getter in the response half
0x402EE4CC  E12FFF33  blx  r3
0x402EE4D0  E2506000  subs r6,r0,#0
0x402EE4D4  059F0098  ldreq r0,=0x40B4B574   ; "halusbPlugInDetect RspGet FAIL\n"
```

A zero result is logged as a **plug-in-detect failure**; a non-zero result continues the DPS
request/response exchange. That is the in-image statement of what the bit means:
**`P == 1` ⇔ USB plug-in present**.

> **Evidence class.** Function-level in-image naming (`__func__`-style strings
> `"halusbPlugInDetect ReqGet/RspGet FAIL"`, in a function that also logs
> `"usbDPSAccessReqGet"`), plus ten behavioural use sites. This is **not** hardware
> documentation and not a runtime observation; it names what the firmware *means* by the bit.

### 2.3 The read/write census (with a correction to T-157's site list)

Both encodings of the same byte are counted: `ldrb Rt,[Rn,#0x17a]` with `Rn == 0x10005000`,
and `ldrb Rt,[Rn,#0]` with `Rn == 0x1000517A`. A bounded backward constant-propagation resolves
each site's base (`ldr =imm`, `movw/movt`, `mov rX,rY`, `add/sub rX,rY,#imm`,
`ldr rX,[sp,#imm]` → matching `str`).

**16 read sites, 0 store sites.**

| # | site | form | consumer family |
|---:|---|---|---|
| 1 | `0x4001D140` | `+0x17a` of `0x10005000` | boot-gate evaluator (T-157) |
| 2 | `0x4001D154` | `+0x17a` | boot-gate evaluator (T-157) |
| 3 | `0x4002C84C` | `+0x17a` | small accessor in the `0x4002C7F4` function (table-referenced) |
| 4 | `0x4005642C` | `+0x17a` | `hal_usb.c` transfer wait loop |
| 5 | `0x40056520` | `+0x17a` | `hal_usb.c` transfer wait loop |
| 6 | `0x40056914` | `+0x17a` | `hal_usb.c` attach/enable sequence |
| 7 | `0x40056C54` | `+0x17a` | `hal_usb.c` attach wait loop — **not in T-157's list** |
| 8 | `0x40056DBC` | `+0x17a` | `hal_usb.c` attach wait loop with timeout |
| 9 | `0x40056F20` | `+0x17a` | the getter `0x40056F1C` |
| 10 | `0x40122CD8` | `+0x17a` | power/charger debouncer (`0x40122CD0`) |
| 11 | `0x40123010` | `+0x17a` | power/charger module |
| 12 | `0x40123900` | `+0x17a` | key/plug event generator (`0x401238E0`) |
| 13 | `0x40123D48` | `+0x17a` | power/charger module |
| 14 | `0x40328E14` | `+0x17a` | `standbyExWakeupSet` (wake-source programming) |
| 15 | `0x40328E24` | absolute `0x1000517A` (`moveq r1,r3`) | `standbyExWakeupSet` alias |
| 16 | `0x40329624` | `+0x17a` of `0x10005000` (via `mov r2,#0x10000000; add r2,r2,#0x5000`) | standby/power teardown |

**Correction to T-157 §5.** T-157 published 15 sites. This census finds **16**: it adds
`0x40056C54` (a genuine P read in the same `hal_usb.c` wait loop family) and it *confirms*
`0x40328E24` — T-157 counted that alias deliberately as an over-approximation; this script
resolves its base instead of assuming it. The set difference matters only for census
completeness, not for any claim: **0 stores remains true.**

**Scoped negatives in this census.** Scope: every aligned word of the APP slice; patterns
`ldrb/strb [.,#0x17a]` and `ldrb/strb [.,#0]`; base resolution by backward scan with the forms
listed above. Blind spots: register values produced by a `BL` return, by a load from memory
(other than the `[sp,#imm]` hop), by conditional execution, or by an address computed across a
function boundary; `strh`/`str` (word) accessors that cover the byte; DMA/device writes; writes
from other images (UPD, boot ROM, Linux). Three same-offset sites in *other* blocks
(`0x403A2154`, `0x403A2164` reads, `0x403A1C9C` store — base `0x403A2xxx`, unresolved) are
printed by the script and excluded; they are not this byte.

### 2.4 Usage pattern: the bit is expected to change

* **Polled with timeouts** (not read once): `0x4005642C` and `0x40056520` sit inside FIFO
  wait loops that re-test `P&1` together with a status byte and a completion flag;
  `0x40056DBC` additionally compares `0x4000CD00()` (a monotonically increasing time source)
  against a per-transfer deadline; `0x40056C54` is the same shape.
* **Abort on unplug**: `0x4038DC50` (`beq 0x4038DDA4`), `0x4038E27C` (`beq 0x4038E3B8`), and
  `0x4038E308` inside `sp5kUsbMaxPowerCheck` (`if !P&1 → usbModeSet(0)`).
* **Re-sampled per call** in the power/key module (`0x40122CD0`), where `P&1 == 0` forces a
  status byte to 1 and where a key-state byte drives key events `0x70`/`0x45` on the
  `P`-low transition (`0x40123900`–`0x40123934`).

A reset-latched strap would be read once and compared to a constant; this code instead waits on
it, aborts on it, and reacts to its transitions.

### 2.5 The standby evidence (why "the USB block's pin status" is the right frame)

`standbyExWakeupSet` (`0x40328C9C`) decodes a wake-source list: it switches on a **group id**
(`0x40328D5C cmp r3,#0xd; 0x40328D60 ldrls pc,[pc,r3,lsl#2]`), maps group 8 to base
`0x10005000`, reads the pin-status byte at `[base+0x17A]`, and builds the wake descriptor it
hands to the other core. Its log strings are
`"%s USB addr (%#x) tmpRegOffset(%#x) tmpBitOffset(%#x)"` with `__func__`
`"standbyExWakeupSet"`, and the sibling error path says
`"%s(%u): Unsupport GPIO grpId[0x%x] for Wake[%u]"` — the switch argument is a **GPIO group
id**. So the firmware itself treats `0x1000517A` as a pin/status byte that can wake the SoC.

### 2.6 Semantics statement and what remains open

> **T160-C1..C6.** `byte[0x1000517A] & 1` is the **USB plug-in (attach) status**, an input level
> in the USB block that the firmware reads live; **1 = attached**, **0 = not attached**. It is
> not a software-maintained flag (no writer in the slice), not an in-image constant, and not a
> reset-latched per-device strap.

Remaining unknowns, stated rather than papered over:

1. **The electrical signal.** VBUS comparator, USB-ID pin, D+/D− pull-up sense, or a PHY "bus
   active" status — no string in the slice names it. Any of those is "cable/attach state", so
   the class is unchanged, but "attach" vs "bus powered" is not distinguished.
2. **Readability at boot.** `0x4001D140` executes before any USB initialisation. Whether the
   block is powered/clocked at that instant (so a live cable would be visible) is a hardware
   fact the slice cannot settle.
3. **P is necessary, not sufficient** for the byte==1 arm (T-157: mask bits + a checksum-gated
   RTC header also participate). So "USB attached at power-on ⇒ byte==1" is **not** implied;
   only "byte==1 ⇒ USB attached at power-on" is.

---

## 3. Part (b): the init-mode service census

### 3.1 The two arms, re-derived

`sysAppInit 0x40003498` has **two** byte branches.

**First branch (pre-block, `0x40003564`–`0x4000359C`)**

```
0x40003568  ldrb r3,[0x40E38074] ; 0x4000356C cmp r3,#0 ; 0x40003570 beq 0x4000358C
byte != 0:  0x4000F458(0x20) ; 0x4000F7B0(1,1)      ; boot-step indicator + MMIO byte writes at 0x10000040/0x10000060
byte == 0:  0x4000FB9C() ; 0x4000F51C(1) ; 0x4000F458(4)   ; a 7-call block (0x4002AF7C … 0x4002C3E8), role unnamed
```

**Second branch (the arm decision, `0x400035FC`)**

```
0x400035FC  ldr r3,=0x40E38074 ; ldrb r4,[r3] ; cmp r4,#0
0x40003608  beq 0x4000361C                     ; byte == 0 -> full block
0x4000360C  bl  0x401EFC90                     ; byte != 0 -> cmdTaskInit
0x40003610  mov r0,#0 ; 0x40003614 bl 0x4000F688
0x40003618  b   0x40003740                     ; ... and skip everything else
```

**byte == 0 block** `[0x4000361C,0x40003740)` — 32 `BL`s, **no conditional branch**, no
unconditional `B` leaving the block (only the entry edge `0x40003608 → 0x4000361C`), in order:

`0x4000F458(0xc)`, `0x4000F5E4(0x4000379C,5)`, `0x4000F51C(0xc)`, `0x4000F458(0xd)`,
**"devInit2"** → `0x4001CAF0` → "devInit2 OK", `0x4000F458(0x15)`, `0x4000F51C(0x15)`,
`0x4000F458(0x16)`, **"modeswInit"** → `0x400D3A5C`, **"sysgRes"** → `0x400D3C58`,
**"cdspBootInit"** → `0x400D3ECC`, `0x400D4074`, `0x400D4AE4`, **"resDone"**,
`0x40080D6C`, **"appInit"** → `0x400F86F4`, "appInit OK", `0x4000F688`, `0x400F8914`,
"appInit 2 OK".

**What the byte != 0 arm skips:** the whole block above, i.e. devInit2, modeswInit, sysgRes,
cdspBootInit (+ `0x400D4074`/`0x400D4AE4`), resDone, `0x40080D6C`, **`appInit`** and
**`appInit2`**. What it does *not* skip: everything in the common pre-block (§3.2), the `Cmd`
task, and — because `[0x40E4AE5D]` is now 1 — the **disk enumeration and mounts** (§3.4).

### 3.2 Services live on both arms

| Service | Chain | Grade |
|---|---|---|
| **Console UART** | `0x400034D0 bl uartInit 0x4000E2E8(0, 0x1C200, 0, 0)`; `uartInit` also installs the monitor read hook (T-087) | DIRECT (cross-checks T-087 T087-3) |
| **VFS + RAM mount** | `0x400035A0 → 0x4000FD40` (VFS_LOCK, init) `→ 0x4002FE88 → posix_mount(0x4002FC68)` mounting `"ram"` on `"/RAM"` | DIRECT |
| **ampIpcInit (AMPFS registry/IPC)** | `cmdTaskInit → Cmd task body 0x401EFC38 → 0x40295888 → 0x402958B0 → 0x402957EC` (copies the 31-entry name table `0x40B30868`) `→ 0x402F38D8 → ampIpcInit 0x40022778` | DIRECT |
| **ampFsdInit → `ampfs` thread** | `0x40295868` dispatches **service id 12**; dispatcher `0x402F38F8` (`r3=id-1; cmp r3,#0x18; ldrls pc,[pc,r3,lsl#2]`), table base `0x402F3928`, slot 11 = `0x402F39E8` → `ampFsdInit 0x400247F0` → creates thread entry `0x4002333C` named `"ampfs"` | DIRECT + INDIRECT-RESOLVED (table slot verified) |
| **`[0x40E4AE5D]` gate state** | gate evaluator `0x4001D0DC` runs in the boot function before `sysAppInit` is queued (T-157 §3) | DIRECT (inherited) |

Both arms queue the `Cmd` task (`cmdTaskInit` has exactly two `BL` callers, `0x4000360C` and
`0x400F8758`), and the `Cmd` body runs the IPC bring-up unconditionally, so **the AMPFS server
is not mode-conditional**.

### 3.3 The EUC/USBUVC registration (`0x401BC540` chain)

`usb_target_registrar 0x401BA258` writes the target table at `0x40FC7B78`:

```
0x401BA25C  str r1,[ip,r0,lsl#2]      ; [base + 4*id]      = arg1
0x401BA264  str r3,[r0,#0x40]         ; [base + 4*id + 0x40] = arg3  (setup/dispatch handler)
0x401BA26C  str r2,[r0,#0x2c]         ; [base + 4*id + 0x2c] = arg2  (host-message handler)
0x401BA270/278/280/288                ; +0x68 / +0x7c / +0x18 / +0x54 = stacked args
```

Target-3 registration `0x401BD000` (`[0x401BD000,0x401BD040)`) sets `id=3`,
`arg3 = 0x401BC540`, `arg2 = 0x401BC540`, `arg1 = 0x401BCDAC`, stack `+0x54 = 0x401BBCAC`,
`+0x7c = 0x401BCECC` — i.e. **`+0x40 = 0x401BC540`**, the UVC/EUC setup handler T-148/T-150
traced.

| Entry | Path | Arm | Grade |
|---|---|---|---|
| `appInit` | `0x400F8890 → 0x40234A84 (thunk) → 0x401BD000` | **byte == 0** | DIRECT |
| `SP5K_USB_MODE_PCCAM` | `0x40523508 usbModeSet(0)`; `0x40523510 → thunk 0x40234A84 → 0x401BD000`; then load `A:\RO_RES\USBUVC.BIN` | **runtime USB-mode entry** (both arms, on USB entry) | DIRECT |
| re-connection | `0x405E2E10 → thunk → 0x401BD000`, then `0x4038D6D0(1)` and `usbModeSet(1)` | **runtime USB-mode entry** | DIRECT |

Targets 0 and 1 are registered from `appInit` as well (`0x400F888C → 0x40234A80 → 0x401E2104`;
`0x400F8888 → 0x40234A7C → 0x402E0E34`), so those two are **byte == 0 only** in the slice
(`0x402E0E34` has one other `BL` caller, `0x4038E240`, in the USB-API layer).

**Target 4 is unreachable in this slice.** `0x402E0F1C` (which would set `+0x40 = 0x402E0EC4`,
the UVC/HID dispatcher) has **no `BL` caller and no pointer word**; its one-instruction thunk
`0x40234A88` is itself **unreferenced**. This independently re-confirms T-081's "slot 4 is
unreachable by any immediate argument".

### 3.4 The AMPFS mounts — the byte==1 arm

`devInitPrimary 0x4001CD00` is called from the **common** pre-block (`0x400035E8`), but its disk
branch is conditional on `byte[0x40E4AE5D]`:

```
0x4001CD9C  ldrb r3,[r5,#0xd]        ; r5 = 0x40E4AE50  ->  byte[0x40E4AE5D]
0x4001CDA0  cmp  r3,r4               ; r4 == 0
0x4001CDA4  beq  0x4001CDFC          ; == 0  -> skip the disk enumeration
0x4001CDC4  bl   0x4001C918          ; != 0  -> __devDiskEnumBoot
```

`byte[0x40E4AE5D]`'s **only** writer in the slice is the gate evaluator's positive path
(`0x4001D190`), which is the path that returns 1 and therefore writes the boot byte = 1. The
gate evaluator has exactly one `BL` caller (`0x400039AC`), and that caller writes the boot byte
from the same result (`0x400039B4 and r0,#1; 0x400039BC strb r0,[r3]`) before `sysAppInit` is
queued. At a cold boot (BSS = 0) and with a single evaluation, therefore:

> **`byte[0x40E4AE5D] == 1` ⇔ the gate returned 1 ⇔ the boot byte == 1.**

The chain behind the branch:

| Link | Evidence | Grade |
|---|---|---|
| `0x4001CDC4 → 0x4001C918` `__devDiskEnumBoot` | `EBFFFED3`; `__func__` at `0x40ADD604` | DIRECT |
| `0x4001C918 → 0x400BD608` | `0x4001C95C EB028329` | DIRECT |
| `0x400BD608` installs the disk ops incl. `0x400BD5C8` | pool `0x400BD6B4 = 0x400BD5C8`; `0x400BD6A4 bl 0x400BD5C8` | DIRECT |
| `0x400BD5C8 → mountDevice(1) 0x400C84BC` | `0x400BD5D0 EB002BB9` (arg `mov r0,#1`) | DIRECT |
| `0x400BD5C8 → mountVolume(0) / mountVolume(7) 0x400C8D80` | `0x400BD5F4 EB002DE1`, `0x400BD5FC` (arg 7) | DIRECT |
| `mountVolume` → `nandDevDetect` (call site `0x400C8FDC`) → `vfsMount 0x4000FE24` (filesystem mount) | `EBFD1B90`; `__func__` `0x40AF1042 "nandDevDetect"` | DIRECT |
| `__devDiskEnumBoot` has exactly one `BL` caller | `0x4001CDC4`; the no-arg thunk `0x4001C9A8` is unreferenced | scoped negative |

`A:` → vfsDev id 0 → `table28[0]` and `B:` → id 7 are the very volumes T-154 established as
libnand instance(1) volumes; so this is the mount bring-up the composed route needs. The NAND
bad-block-scan re-mount path (`nandBadBlkScan 0x400C903C`, which also calls
`mountDevice(1)`/`mountVolume(0)/7` at `0x400C9920/28/30`) is **not** on the boot path: its only
`BL` callers are the disk-op path (`0x400BD590`) and a wrapper `0x402FFC10` that has no direct
caller (only a data-table word at `0x40DF90C8`), and its mount calls are additionally guarded by
a caller-supplied flag.

### 3.5 The USB device stack — runtime, not an arm

`usb_platform.c`'s init `0x401E024C` (`[0x401E024C,0x401E0664)`) creates the `USBCONTROL`,
`USBTARGET`, `USBMSDC`, `USBDPC` tasks with the `USB-CONTROL-QUE` / `USB-TARGET-QUE` /
`USB-MSDC-QUE` / `USB-DPC-QUE` queues, the small/big USB pools, and a set of endpoint-handler registrations through
`0x40008F28`. It has **exactly one `BL` caller**, `0x4038D7CC`, inside `usbModeSet`:

```
0x4038D764  usbModeSet(mode)
0x4038D778  cmp r4,#1 ; 0x4038D780 bne 0x4038D874       ; mode == 1 branch
0x4038D7C0  ldrb r3,[0x4138E5C4+5] ; 0x4038D7C8 bne     ; one-shot guard
0x4038D7CC  bl usb_platform_init 0x401E024C
0x4038D7D0  strb r4,[0x4138E5C4+5]                      ; set guard
...
0x4038D868  strb r5,[0x4138E5C4+4]                      ; "USB enabled"
0x4038D858  "USB_DATA_TRX"
```

`usbModeSet(1)` is issued by the USB mode state machines (`SP5K_USB_MODE_PCCAM`, the
re-connection path, `sp5kUsbMaxPowerCheck`, and the USB-API callers of `0x4038D764`). It is a
**state transition**, not a boot stage. The bounded forward walk finds **no** `BL`/`BLX(imm)`/
tail-`B`/literal-pool edge from either arm's init entry set to `0x401E024C` within depth 4
(§6.5 prints the result per arm).

### 3.6 The census, one line per service

| Service | byte == 0 arm | byte == 1 arm | Basis |
|---|---|---|---|
| Console UART (ch0, 115200) | **live** | **live** | common pre-block `0x400034D0` |
| VFS init + `ram` on `/RAM` | **live** | **live** | common pre-block `0x400035A0` |
| **AMPFS registry (`ampIpcInit`) + server (`ampFsdInit` → `ampfs` thread)** | **live** | **live** | `Cmd` body `0x40295888` on both arms |
| **AMPFS block volumes `A:`/`B:` + FS mount** | **not mounted** (`[0x40E4AE5D]==0`) | **mounted** | `devInitPrimary` branch `0x4001CDA4` |
| **EUC/USBUVC registration (target 3 = `0x401BC540`)** | **registered** by `appInit` `0x400F8890` | **registered** on USB-mode entry `0x40523510` / `0x405E2E10` | two paths |
| USBTARGET target 0 / target 1 | registered (`appInit`) | not from the arm (target 1 also from `0x4038E240`) | `0x400F8888`/`0x400F888C` |
| USBTARGET target 4 (`0x402E0EC4`, UVC/HID dispatch) | **unreachable in slice** | **unreachable in slice** | scoped negative |
| **USB device stack (tasks/queues/EP table)** | runtime `usbModeSet(1)` | runtime `usbModeSet(1)` | `0x4038D7CC` |
| Charge-ISR registration (`0x404077A8`) | not registered | **registered** | tail of `0x4001CDF8`, same `[0x40E4AE5D]` gate |
| Display/OSD thread + `appInit2` block | **live** | absent | `0x400F8624` (`GoGoOsd_Thr`), `0x400F8914` |

**Data-driven / not statically resolvable (named):**

1. `[0x40FC7B78]` is the USBTARGET table **in runtime BSS** (beyond the slice). The `+0x14`
   "current target index" byte is runtime state; whether dispatch lands on target 3 is a
   runtime fact (T-148 §5's open item).
2. `[0x40FC7CF4]` is the UVC class-callback table: `0x401BD080`/`0x401BD0A0`/`0x401BD0C0`/
   `0x401BD0E0`/`0x401BD1DC` are null-checked trampolines into `+0x00/+0x04/+0x08/+0x0C/+0x24`
   of that table. **Who installs those callbacks is not in the slice** (they are populated at
   runtime, most likely by the code that loads `A:\RO_RES\USBUVC.BIN`).
3. `[0x4138E5C4]` (USB-mode state: `+4` enabled, `+5` platform-initialised, `+8` callback) is
   runtime BSS.
4. The `0x4002AF7C … 0x4002C3E8` block called only on the byte==0 arm is not characterised
   (out of budget; it contains the VFS/`posix` neighbourhood, not the four services).

---

## 4. Function index (this task's chain; roles tentative unless a string names them)

| VA | extent (end-exclusive, where asserted/observed) | role | evidence | confidence |
|---|---|---|---|---|
| `0x40003498` | `[0x40003498,0x40003748)` | `sysAppInit`; two byte branches | branch words, stage strings | HIGH |
| `0x4000361C` | `[0x4000361C,0x40003740)` | byte==0 full init block (32 straight-line `BL`s) | CFG membership scan | HIGH |
| `0x400F86F4` | `[0x400F86F4,0x400F88FC)` | `appInit` (USBTARGET registrations, OSD thread, `cmdTaskInit`) | literal `"appInit"` | HIGH |
| `0x400F8914` | `[0x400F8914,0x400F89BC)` | `appInitDelay` / "appInit 2" stage | literal `"appInitDelay"` | HIGH |
| `0x4001CD00` | `[0x4001CD00,0x4001CEB8)` | `devInitPrimary`; `[0x40E4AE5D]` disk branch | literal `"devInitPrimary"` | HIGH |
| `0x4001C918` | `[0x4001C918,0x4001C9A8)` | `__devDiskEnumBoot` | literal | HIGH |
| `0x400BD608` | `[0x400BD608,0x400BD6CC)` | disk-op install (op vector + `0x400BD5C8`) | pool words | MEDIUM-HIGH |
| `0x400BD5C8` | `[0x400BD5C8,0x400BD608)` | mount op body | calls | HIGH |
| `0x400C84BC` | `[0x400C84BC,0x400C87A0)` | `mountDevice` | index name/strings | HIGH |
| `0x400C8D80` | `[0x400C8D80,0x400C9070)` | `mountVolume` | index name/strings | HIGH |
| `0x400C903C` | `[0x400C903C,≈0x400C9980)` | `nandBadBlkScan` (re-mount path) | literal | PROVISIONAL (role) |
| `0x401EFC38` | `[0x401EFC38,0x401EFC60)` | `Cmd` task body | task create | HIGH |
| `0x401EFC90` | `[0x401EFC90,0x401EFD34)` | `cmdTaskInit` (2 callers) | literal + guard | HIGH |
| `0x40295888` | `[0x40295888,0x402958FC)` | `Cmd` service-init body (~20 inits) | callees | HIGH |
| `0x402957EC` | `[0x402957EC,0x40295880)` | boot IPC init (name table + ids `0x0E,0x10,5,8,0x0C,0x14`) | strings + dispatcher | HIGH |
| `0x402F38F8` | `[0x402F38F8,0x402F3A50)` | IPC service dispatcher (jump table `0x402F3928`) | `ldrls pc` + slots | HIGH |
| `0x40022778` | — | `ampIpcInit` (via veneer `0x402F38D8`) | T-132 | HIGH (cited) |
| `0x400247F0` | `[0x400247F0,0x40024900)` | `ampFsdInit` (via veneer `0x402F39E8`) | creates `ampfs` thread | HIGH |
| `0x401BA258` | `[0x401BA258,0x401BA294)` | `usb_target_registrar` | slot stores | HIGH |
| `0x401BD000` | `[0x401BD000,0x401BD040)` | target-3 registrar (UVC/EUC) | `id=3`, `+0x40=0x401BC540` | HIGH |
| `0x402E0E34` | `[0x402E0E34,0x402E0E78)` | target-1 registrar | `id=1` | HIGH |
| `0x401E2104` | `[0x401E2104,0x401E2150)` | target-0 registrar | `id=0` | HIGH |
| `0x402E0F1C` | `[0x402E0F1C,0x402E0F5C)` | target-4 registrar (UVC dispatch) — **unreferenced** | no caller/pointer | HIGH (negative) |
| `0x401E024C` | `[0x401E024C,0x401E0664)` | `usb_platform` init (4 tasks, 4 queues, EP table) | `usb_platform.c`, task names | HIGH |
| `0x4038D764` | `[0x4038D764,0x4038D980)` | `usbModeSet(mode)` (mode 1 = enable) | one-shot guard, `USB_DATA_TRX` | HIGH |
| `0x40056F1C` | `[0x40056F1C,0x40056F2C)` | P getter (`byte[0x1000517A] & 1`) | words | HIGH |
| `0x402EE2E4` | `[0x402EE2E4,0x402EE3C0)` | `halusbPlugInDetect` — ReqGet half | getter call + FAIL string | HIGH |
| `0x402EE464` | `[0x402EE464,0x402EE554)` | `halusbPlugInDetect` — RspGet half | getter call + FAIL string | HIGH |
| `0x40122CD0` | `[0x40122CD0,0x40122D40)` | power/charger debouncer keyed on P, ADC ch2 vs `0x3E80` | words + strings | HIGH |
| `0x40328C9C` | `[0x40328C9C,0x40329050)` | `standbyExWakeupSet` (group 8 = USB block) | `__func__`, GPIO strings | HIGH |
| `0x4000E2E8` | `[0x4000E2E8,0x4000E448)` | `uartInit` (console) | T-087 + words | HIGH |
| `0x4000FD40` | `[0x4000FD40,0x4000FDD0)` | VFS init (`posix_initializtion` → `posix_mount`) | calls + strings | HIGH |

---

## 5. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | No store to `byte[0x1000517A]` in the APP slice | every aligned word; `strb/strh/str [.,#0x17a]` patterns; base resolution | register-computed addresses, DMA/device writes, other images, wider stores that alias |
| N2 | No caller/pointer to `0x402E0F1C` or `0x40234A88` | all `B`/`BL`/`BLX(imm)` targets; every word equal to the address | computed targets, runtime-registered tables, other images |
| N3 | `__devDiskEnumBoot 0x4001C918` has one `BL` caller | as N2 | as N2 |
| N4 | No arm-init → `0x401E024C` edge within depth 4 | `BL`/`BLX(imm)`, unconditional tail-`B`, literal-pool pointer to indexed functions; branch-insensitive | indirect dispatch, deeper chains, threads created via data tables, other images |
| N5 | `byte[0x40E4AE5D]` has one writer (`0x4001D190`) | `ldr base=0x40E4AE50` followed within 40 words by `strb [.,#0xd]` plus the general access census | base reached by `mov`/`add` from a different register, wider stores covering offset 0x0D, DMA |
| N6 | The byte==0 block has no conditional branch | every aligned branch word inside `[0x4000361C,0x40003740)` | computed `pc` writes |
| N7 | Reachability of every chain above is **static** | — | whether any task actually runs on a given device is a runtime fact |

**Instruction-accuracy notes.** Every cited word is asserted little-endian; every branch target
is recomputed by `xhalf.branch_target` (B/BL `(va+8)+sext(imm24<<2,26)`; BLX adds `H<<1`); every
literal is resolved from its own pool slot. Two data-as-code traps were caught and are guarded:

1. The service dispatcher `0x402F38F8` contains an **inline jump table** at `0x402F3928`–`0x402F3988`
   whose entries are pointers (`0x402F39C0`, …, `0x402F39E8`, …). A naive linear sweep decodes
   the word `0x402F39E8` as `bl 0x400247F0` — i.e. it "finds" a direct call to `ampFsdInit`
   that does not exist. The real edge is the table slot proved in §3.2; the forward walk in the
   script deliberately excludes `ampFsdInit` as an anchor for this reason.
2. The standby jump table at `0x40328D64` is decoded with `ldrls pc,[pc,r3,lsl#2]`, so the
   "target" for a group id is table data, not a branch.

---

## 6. Alternatives considered

1. **"`P` is a reset-latched strap / per-device fuse."** Not supported. There is no writer in
   the slice (so nothing latches it into a shadow), and the firmware treats it as mutable: it
   appears inside poll loops with timeouts, it aborts USB work when it reads 0, and a key-state
   machine fires events on its transition. A latch would be read once.
2. **"`P` is a software-maintained 'USB enabled' flag."** Excluded: nothing in the slice writes
   it, while the *software* USB-enable state is a different byte (`[0x4138E5C4+4]`, written by
   `usbModeSet`). The two are read at different sites for different decisions.
3. **"`P` names the USB controller's clock/PLL-ready status rather than the cable."** Possible
   at the electrical level and **not excluded**. It is the same class (runtime status), so the
   fork's decision is unchanged; only the wording "attach" vs "ready" is at stake. The
   `halusbPlugInDetect` naming is what argues for "attach".
4. **"The byte==0 arm is the 'USB-connected' profile."** Excluded. The byte==0 arm is the one
   that skips the disk enumeration and runs the full application init; the byte==1 arm is the
   one that mounts the volumes. The mount arm is also the arm that *requires* `P == 1`
   (necessary condition), which is coherent: the mount/USB profile is reachable only with a USB
   cable present.
5. **"`appInit` registers the whole USB target table, so the registrations are mode-independent
   because the USB path re-registers."** Only target 3 is re-registered by the USB-mode entry
   path; targets 0 and 1 are `appInit`-only in the slice, and target 4 is unreferenced. If
   target 0/1 matter for a future edge, that is a byte==0-only fact.

---

## 7. Consequences for the composed route

The composed route (host → AMPFS op-10/op-12 → file on `A:` → VFS read) needs, at code level:
an AMPFS server, a mounted volume, and an ingress that survives the boot mode.

* **AMPFS server:** both arms (§3.2). Not a gate.
* **Mounted volume:** **byte==1 only** (§3.4). This is the arm-selective link.
* **EUC ingress registration:** both arms — `appInit` in byte==0, the USB-mode entry path in
  byte==1 (§3.3). So the byte==1 arm is not left without the UVC handler.
* **USB device stack:** runtime `usbModeSet(1)` (§3.5), needed in either arm before any USB
  packet flows.
* **Entry condition:** the byte==1 arm requires `P == 1`, i.e. **the USB attach bit was set when
  the boot gate sampled it**. So the mount-capable profile is (necessarily) entered with a USB
  cable present; the byte==0 profile is entered on `P == 0` *or* on any of T-157's mask/RTC
  conditions.

The open question this leaves is not "which services exist" but **when `usbModeSet(1)` runs** —
i.e. whether the USB-mode state machine transitions on its own at boot when the cable is present
(which would make the byte==1 profile self-consistent: mounts + stack + UVC registration all
live without operator action), or only on a host/UI action.

---

## 8. Single best next experiment

**Trace the USB connection state machine that consumes the attach state and issues
`usbModeSet(1)`.** Start at `0x405233xx`–`0x405236xx` (the function containing
`0x405234C0` `"Input: usb mode: %d, connection: %d"`, `0x40523500` `"SP5K_USB_MODE_PCCAM!!"`,
`0x40523510` and `0x4052350C`) and follow (i) where the `"connection"` value comes from — if it is
`0x1000517A.0` or a derivative, P's naming is corroborated a second time independently — and
(ii) who triggers the state machine after boot (a task poll, a USB interrupt, or a UI message).
Budget ≈ 6 functions; it needs no hardware and no new permission. It closes the last link
between "cable present at power-on" and "the USB stack and EUC registration are live in the
mount-capable arm", and it would either confirm or refute the self-consistency story in §7.

*Cheaper alternative if the state machine proves message-driven:* find the `USBTARGET`
interrupt/enumeration path that calls `usbModeSet(1)` from the `USB connect ==S==`
(`0x40BC7954`) / `MSG_UI_USB_DETECT_OUT` (`0x40BFDCCA`) sites, and check whether any of them is
reachable from the `Cmd` task body (both arms) rather than from the UI.

---

## 9. Artifacts and provenance table

```sh
python3 scripts/disassembly/t160_p_semantics.py    # 78 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t160_mode_census.py    # 118 PASS, 0 FAIL, exit 0
```

Both scripts re-hash the slice on every run and exit 2/1 on a hash mismatch or any FAIL; neither
writes anything.

| VA range | container range | content |
|---|---|---|
| `[0x40003498,0x40003748)` | `[0x8FE71B8,0x8FE7468)` | `sysAppInit` |
| `[0x4000361C,0x40003740)` | `[0x8FE733C,0x8FE7460)` | byte==0 full-init block |
| `[0x400F86F4,0x400F88FC)` | `[0x90DC414,0x90DC61C)` | `appInit` |
| `[0x400F8914,0x400F89BC)` | `[0x90DC634,0x90DC6DC)` | `appInit2` (`appInitDelay`) |
| `[0x4001CD00,0x4001CEB8)` | `[0x9000A20,0x9000BD8)` | `devInitPrimary` (+ `[0x40E4AE5D]` branch) |
| `[0x4001C918,0x4001C9A8)` | `[0x9000638,0x90006C8)` | `__devDiskEnumBoot` |
| `[0x400BD608,0x400BD6CC)` | `[0x90A1328,0x90A13EC)` | disk-op install |
| `[0x400BD5C8,0x400BD608)` | `[0x90A12E8,0x90A1328)` | mount op body |
| `[0x400C8D80,0x400C9070)` | `[0x90ACAA0,0x90ACD90)` | `mountVolume` |
| `[0x401EFC38,0x401EFC60)` | `[0x91D3958,0x91D3980)` | `Cmd` task body |
| `[0x401EFC90,0x401EFD34)` | `[0x91D39B0,0x91D3A54)` | `cmdTaskInit` |
| `[0x40295888,0x402958FC)` | `[0x92795A8,0x927961C)` | `Cmd` service-init body |
| `[0x402957EC,0x40295880)` | `[0x927950C,0x92795A0)` | boot IPC init |
| `[0x402F38F8,0x402F3A50)` | `[0x92D7618,0x92D7770)` | service dispatcher (table `0x402F3928`) |
| `[0x400247F0,0x40024900)` | `[0x9008510,0x9008620)` | `ampFsdInit` |
| `[0x401E024C,0x401E0664)` | `[0x91C3F6C,0x91C4384)` | `usb_platform` init |
| `[0x4038D764,0x4038D980)` | `[0x9371484,0x93716A0)` | `usbModeSet` |
| `[0x401BD000,0x401BD040)` | `[0x91A0D20,0x91A0D60)` | target-3 (UVC/EUC) registrar |
| `[0x402E0F1C,0x402E0F5C)` | `[0x92C4C3C,0x92C4C7C)` | target-4 registrar (unreferenced) |
| `[0x40056F1C,0x40056F2C)` | `[0x903AC3C,0x903AC4C)` | P getter |
| `[0x402EE2E4,0x402EE3C0)` | `[0x92D2004,0x92D20E0)` | `halusbPlugInDetect` ReqGet |
| `[0x402EE464,0x402EE554)` | `[0x92D2184,0x92D2274)` | `halusbPlugInDetect` RspGet |
| `[0x4001D0DC,0x4001D1B4)` | `[0x9000DFC,0x9000ED4)` | boot-gate evaluator |
| `[0x40328C9C,0x40329050)` | `[0x930C9BC,0x930CD70)` | `standbyExWakeupSet` |
| `[0x4000E2E8,0x4000E448)` | `[0x8FF2008,0x8FF2168)` | `uartInit` |
| `[0x4000FD40,0x4000FDD0)` | `[0x8FF3A60,0x8FF3AF0)` | VFS init |

**Explicit non-claims.** This report does not establish: that any retail device boots with
`P == 1`; that `A:`/`B:` are mounted FAT on a real device; that the AMPFS server's thread runs;
that any USB transaction completes; that the composed route executes on hardware; or the
electrical identity of the `0x1000517A` bit. The UPD slice was not opened, so any UPD-side
writer or consumer of `0x1000517A` remains out of scope (a queued complementary item).

**Validator focus.** (1) Re-derive the `[0x40E4AE5D]` writer/reader pair and the
`devInitPrimary` branch — it carries the census's most consequential inversion. (2) Re-count the
`+0x17A` census independently (16 reads / 0 stores) including `0x40056C54` and the absolute
alias. (3) Re-decode `0x402EE2E4`/`0x402EE464` and check the getter-pointer call convention —
that is the whole of the naming evidence. (4) Re-derive the id-12 dispatch slot
(`0x402F3928 + 4*11 = 0x402F3954 → 0x402F39E8`).
