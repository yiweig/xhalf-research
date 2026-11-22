# T-171 — the USB interrupt → DPC producer chain in the boot-byte==1 mount arm

**Task:** T-171 (`disassembly-analyst`), investigative slot 2 of 2, 2.00 APP slice.
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear XHF-13).
Static, read-only, offline. **The UPD slice was not opened.** **Date:** 2026-11-22.
**Status:** investigative, **pending independent validation** (set B4); nothing is promoted.
The research lead owns canonical grades and Linear records.

**Question (T-168 §10 / N5 named follow-up).** T-168 proved `usb_platform_init 0x401E024C`
can *complete* in the boot-byte==1 mount arm. Init is not packet flow. Is the
**USB interrupt → DPC producer chain** available in that arm? Specifically:
(i) who registers the USB block's interrupt handler(s), and is that registration
reachable in the byte==1 arm; (ii) do the signals/posts to queue 3
(`[0x40FD0D10+0x1C+12]`, `0x401E0090(3,…)`) and the USBDPC/USBTARGET producer chain
exist there without polling; (iii) is the mount arm's stack able to hear the host?

**Answer (one paragraph). PASS-arm-available, with one scoped reclassification.**
The USB controller's interrupt is **GIC ID `0x83`**. Its handler `0x40008DB0` is
registered and its enable bit set by `0x40008F28` — the endpoint-registration
function that `usb_platform_init` calls **15 times inside the init body** (T-168:
arm-available). The same first call installs the per-endpoint dispatcher
`0x40008DE4` at `[0x40E48D5C]`; that dispatcher reads the USB status/enable words at
`0x10005000` and calls the per-endpoint handlers that `usb_platform_init` registered.
Those handlers post to **queue 0 (`USB-CONTROL-QUE`, the EP0/EP1/EP2 path) or queue 1
(`USB-TARGET-QUE`)** through `0x401E0090`, and both queues plus their tasks are created
by `usb_platform_init`. So the ingress chain **ISR → EP dispatch → EP handler → queue 0/1**
is complete and arm-available: at the static level, the mount arm's stack can hear the
host, and the `clbt usb 1 1` target-3 registration (T-163) has a working doorbell.
The **queue-3 (USBDPC) producer is not an in-slice link at all**: exactly one function
posts to queue 3 (`0x401C17C4`, command `0x12`), and its only address reference is an
**export table at `[0x401E2044,0x401E20EC)` that no in-slice branch, literal, adjacent
MOVW/MOVT pair or PC-relative ADD/SUB refers to**; its caller is external (dynamically
loaded class module or another core) — UNKNOWN, but **not byte==0-only and not required
for ingress**. The second IRQ callback `[0x40E48D5C+4]` (`0x4000B764`, a USB-status →
inter-core doorbell bridge) is installed only from the `usb_vndr` request path
(`0x40002C98`) and is **downstream of EP0 traffic**, so it cannot be a precondition for
it. Two prompt/T-168 §10 premises are corrected: `0x40056594` is **not** a `0x10005000`
MMIO writer (it latches `0x40E4E81E`), and the per-IRQ retarget map in `0x40002C98`
does **not** touch GIC ID `0x83`.

---

## 1. Inputs, tooling, reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (read only) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)`, 14,910,464 B (`0xE38400`) |
| APP SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed on every run, matches**) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed, matches**); 38.5 % coverage, direct `BL`/`BLX(imm)` edges only — "0 callers" is never proof |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice pin, A32 helpers); Capstone **5.0.7** (`detail=True`, listing/operand/`regs_access` and a positive control). REA/Ghidra not used (Ghidra provider unconfigured). |
| Cited, validated contracts | **T-168 @ `525b662` + `e2da98d`** (the `usb_platform_init` create-site closure, arm classification, 15 EP registrations, entry context; pending B3 validation). **T-160 @ `1d934af`** (validated by T-164 @ `8c6f4d4`): the arm census. **T-163 @ `b279f00`** (validated SUSTAIN-WITH-NARROWING by T-167): `clbt usb 1 1` → target-3 + `usbModeSet(1)`. **T-166 @ `fcd596e`** (validated SUSTAIN by T-170 @ `b7ff9e0`): the arm-classification technique. **T-017 @ `74e65d5`**: the ARM vector table / IRQ entry `0x400018A0`. **T-143 @ `dcf9577`**: the DEAD> shell getc polls MMIO. |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL**; physical load address
UNKNOWN). Container offset `= 0x8FE3D20 + slice_offset`. Every range is **end-exclusive**
`[start, end)`.

```sh
python3 scripts/disassembly/t171_usb_dpc.py    # 64 PASS, 0 FAIL, exit 0 (~8 s)
python3 scripts/disassembly/t171_dump.py 0x40008F28 0x400090BC   # reading aid
python3 scripts/disassembly/t171_dump.py 0x40008DB0 0x40008DE4 --callers
```

`t171_usb_dpc.py` re-hashes the slice and the index on every run, writes nothing, and exits
**2** on any artifact/hash failure, **1** on any failed assertion. It never opens the UPD
slice. `t171_dump.py` is a reading aid only; no report claim depends on it.

### 1.1 Decoder controls (T171-C1)

* the known `BL` at `0x40008F7C` (`0xEBFFEB7E`) must resolve to `0x40003D7C`;
* the known `BL` at `0x401E0654` (`0xEBFFFE8D`) must resolve to `0x401E0090`;
* the `BLX(imm)` `H<<1` term is exercised on `0xFB000001` (+2) and `0xFA000001` (+0);
* a **raw LDR-literal decoder** (recomputed from the instruction fields) agrees with
  `xhalf.decode_word` on **705** deterministic words;
* Capstone agrees with the raw branch decoder on **202** words (incl. both known BLs).

Every load-bearing word in this report was also read back as an exact constant by the
script, not inferred from a mnemonic.

---

## 2. Claim table

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T171-C0** | Provenance: slice size/SHA-256 and index SHA-256 verified on every run; scripts fail closed; tool versions recorded | **PASS** | DIRECT |
| **T171-C1** | Decoder controls above (raw ↔ xhalf ↔ Capstone) | **PASS** | controlled |
| **T171-C2** | `0x40003D7C` is the interrupt-register primitive: `irq→table[irq&0x3FF]=handler` at `0x40E38790`, plus an enable-set bit at `0x10401000 + 0x100 + 4·(irq>>5)`; IRQs ≤ 0xF skip the enable. Mechanically IRQ `0x83` → `table[0x83]`, `0x10401110` bit 3 (`0x8`) | **PASS** | DIRECT |
| **T171-C2b** | The ARM IRQ vector word (`0x40000018` = `B 0x400018A0`) → `0x40003CA0`, which reads the acknowledge register `[0x10402000+0xC]`, dispatches `[0x40E38790 + 4·id]`, writes EOI `[+0x10]`. Layout is GICv1/v2-shaped (distributor `0x10401000`, CPU interface `0x10402000`; IAR `+0xC`, EOIR `+0x10`, ISER `+0x100`, ICER `+0x180`, ISPR `+0x280`) | **PASS** | DIRECT + STRUCTURAL (PROVISIONAL: GIC layout is external knowledge) |
| **T171-C2c** | `0x40002C98`'s per-IRQ retarget writes (word offsets `0x824,0x83C,0x884,0x888,0x890,0x89C,0x8A0,0x8B0,0x8C0`) set target bits for IDs `{0x26,0x27,0x3E,0x3F,0x86,0x87,0x8A,0x8B,0x92,0x93,0x9E,0x9F,0xA2,0xA3,0xB2,0xB3,0xC2,0xC3}` — **not** `0x83` | **PASS** | DIRECT + STRUCTURAL (PROVISIONAL) |
| **T171-C3** | `0x40008F28` (endpoint register): first call sets `[0x40E48D5C]=0x40008DE4`; if `[0x40E48D5C+0xC0]==0` it calls `0x40003D7C(0x83, 0x40008DB0)`; stores the handler at `[0x40E48D5C+8+4·ep]`; updates the `0x10005000` per-EP enable bytes | **PASS** | DIRECT |
| **T171-C4** | The ISR `0x40008DB0` calls `[0x40E48D5C]` then `[0x40E48D5C+4]` (both optional) | **PASS** | DIRECT |
| **T171-C5** | `0x40008DE4` (endpoint dispatcher) reads status/enable words at `0x10005000` (`+0`,`+8`,`+4`,`+0xC`), converts set bits to endpoint indices via the table at `0x40ADF0A8`, and calls `[0x40E48D5C+8+4·ep]` | **PASS** | DIRECT |
| **T171-C6** | `usb_platform_init` performs exactly **15** `BLX r4` endpoint registrations with `r4=0x40008F28` (pool `0x401E06D0`) and eps `0x10,0x11,0x12,0,1,2,9,0xA,3,4,0xB,0x1A,0x18,0x1D,0x1E`, handlers matching T-168's list | **PASS** | DIRECT |
| **T171-C7** | The **registration call** for the UART IRQ `0x23` is in the common pre-block (`sysAppInit 0x400034D0 → uartInit 0x4000E2E8 → 0x4002A548 → 0x40003D7C`), before both byte branches — arm-available. **Correction:** the DEAD> shell getc **polls** `0x10000911` bit 1, so the working console does **not** prove interrupt delivery | **PASS** | DIRECT + cited (T-143) |
| **T171-C8** | The three named writers: `0x40055D50` = RMW of `0x10005100` bit 1 (USB config byte), reached only via thunk `0x40055DEC` from `usb_platform_init`'s pool; `0x40055E88` = RMW of the `0x10005104` 4-bit field, called from `usbModeSet(1)`; `0x40056594` writes **`0x40E4E81E`**, not `0x10005000` | **PASS** | DIRECT |
| **T171-C9** | Queue-post helper `0x401E0090(id,msg)` uses `[0x40FD0D10 + 0x1C + 4·id]`; `usb_platform_init` aliases queues 0..3 at `+0x1C/+0x20/+0x24/+0x28`. USBCONTROL / USBTARGET / USBDPC tasks receive id 0 / 1 / 3 via `0x401E0148` | **PASS** | DIRECT |
| **T171-C10** | Every endpoint handler registered by `usb_platform_init` posts only to queue **0**, **1** or **2** (or to `UsbBusEvt` via `0x401DF098`); **no handler posts to queue 3**. Two `mov r0,rN` sites are resolved by the zero-test guard instructions (listed in §5) | **PASS** | DIRECT + DATA FLOW |
| **T171-C11** | The only in-slice queue-3 post is `mov r0,#3` at `0x401C1840` in `0x401C17C4`. That function has **no** in-slice branch referrer and exactly one address reference, the export-table pool word `0x401E2080`; no in-slice branch/literal word/adjacent MOVW-MOVT/PC-relative ADD-SUB refers to `[0x401E2044,0x401E20EC)` | **PASS** | DIRECT + scoped negative |
| **T171-C12** | The second IRQ callback is installed only by `0x400092E8` (stores `r0` at `[0x40E48D5C+4]`, registers IRQ 0x83 if no EP exists); its only caller is `0x40002CD8` in `0x40002C98`, whose callers are the `usb_vndr` request-dispatch region (`0x4000808C/0x40008408/0x40008424/0x400084AC`), whose entry (`0x402F38FC`) has no in-slice referrer. Installed callback = `0x4000B764` | **PASS** | DIRECT + scoped negative |
| **T171-C13** | Runtime facts: does the USB controller actually assert GIC ID 0x83; does the host enumerate; does `clbt usb 1 1` reach `usbModeSet(1)` on a device; is ID 0x83 delivery live in that boot | **not claimed** | INCONCLUSIVE by design |

### Fork outcome

| Fork | Result |
|---|---|
| **PASS-arm-available** | **YES for the ingress chain** — ISR registration (`0x40008F28` ← `usb_platform_init`), enable bits (`0x40003D7C` ISER + `0x10005000` per-EP bytes), EP dispatch, EP handlers and queue 0/1 posts are all arm-available; queue 0/1 and their tasks are created by the same init |
| PASS-appinit-only | **not supported** — no link on the ingress chain is byte==0-only. The only "not in-slice" link is the queue-3 DPC **producer**, and its caller is external, not appInit |
| INCONCLUSIVE | the queue-3 producer's *external* caller and actual GIC delivery are runtime/out-of-slice facts (§7) |

---

## 3. The chain, link by link

```
host packet
  → USB controller asserts GIC ID 0x83                                   [hardware: UNKNOWN/runtime]
  → GIC CPU interface IAR 0x1040200C → 0x40003CA0                        [DIRECT]
  → table 0x40E38790[0x83] = 0x40008DB0                                  [DIRECT: written by 0x40003D7C]
  → 0x40008DB0: [0x40E48D5C] (=0x40008DE4) then [+4] (optional)          [DIRECT]
  → 0x40008DE4: (0x10005000 status & enable) → [0x40E48D5C+8+4·ep]       [DIRECT]
  → per-EP handler (15 registered by usb_platform_init)                  [DIRECT]
  → 0x401E0090(id∈{0,1}, msg) → queue 0 / queue 1                        [DIRECT/DATA FLOW]
  → USBCONTROL task 0x401E0E6C / USBTARGET task 0x401BA2B8               [DIRECT: created by init]
  → class/target dispatch (target 3 = 0x401BC540, T-163)                 [cited]
```

**Link grades**

| Link | Grade | Why |
|---|---|---|
| packet → IRQ 0x83 | UNKNOWN | hardware line assignment and assertion are runtime |
| IRQ 0x83 → table[0x83] | **DIRECT** | `0x40003D7C` arithmetic, exact words; GIC ID `0x83` is only ever registered with handler `0x40008DB0` (register sites `0x40008F7C`, `0x40009318`; unregister `0x4000922C`, `0x40009358`) |
| table[0x83] → `0x40008DB0` | **DIRECT** | pool word `0x400090C4` |
| registration executed in the mount arm | **DIRECT (code) / cited** | 15 BLX r4 sites inside `usb_platform_init`; T-168 proved the init runs all sites on the byte==1 arm |
| `[0x40E48D5C] = 0x40008DE4` | **DIRECT** | `0x40008F60/0x40008F64`, first-registration branch |
| per-EP table | **DIRECT** | `0x40008F94/0x40008F98`; 15 pool words |
| per-EP MMIO enable | **DIRECT** | `0x40008F9C..0x400090A8` write `0x10005000+0..0xD` |
| status → handler index | **DIRECT** | `0x40008DE4..0x40008E9C` |
| handler → queue 0/1 | **DIRECT/DATA FLOW** | 11 tracked `0x401E0090` call sites; 2 guarded (`§5.4`) |
| queue 0/1 → task | **DIRECT** | queue creation + aliases inside `usb_platform_init`; task receive ids |
| queue 3 producer → in-slice caller | **UNKNOWN (external)** | export table has no in-slice referrer |
| `[table+4]` event bridge | **UNKNOWN (external, downstream)** | installed only from `0x40002C98` |

---

## 4. Per-path arm-classification table (the deliverable)

"Which arm reaches it" uses T-166's technique: find every site, then classify by the
arm membership of its *other* callers and by the init path that reaches it.

| # | Path | Site(s) | How it is reached | Arm | Evidence |
|---:|---|---|---|---|---|
| P1 | GIC handler-table write + enable | `0x40003D7C` | called by every driver registrar | **BOTH (kernel primitive)** | `[0x40E38790+4·irq]=handler`; ISER `0x10401100+4·bank` |
| P2 | USB ISR registration | `0x40008F7C` → `0x40003D7C(0x83,0x40008DB0)` | inside `0x40008F28`, first-EP branch (`[table+0xC0]==0`) | **byte==1 (via `usb_platform_init`)** | T-168 C8 entry; 15 calls in the init body (T171-C6) |
| P3 | EP-dispatch install | `0x40008F64` `[table]=0x40008DE4` | same first-EP branch | **byte==1 (same call)** | exact words |
| P4 | Per-EP handler table | 15× `0x401E0588..0x401E0630` | `usb_platform_init` body | **byte==1 (same)** | eps/handlers re-derived |
| P5 | Per-EP interrupt-enable bytes | `0x40008F9C..0x400090A8` (`0x10005000+0..0xD`) | same function | **byte==1 (same)** | RMW instructions |
| P6 | USB config byte `0x10005100` | `0x40055D50` (via thunk `0x40055DEC`) | `usb_platform_init` pool `0x401E0710`; also `0x401E0B18` (exported `usb_start`) | **byte==1 (init)** | T171-C8 |
| P7 | USB field `0x10005104` | `0x40055E88` | `usbModeSet(1)` body `0x4038D828`; `usbModeSet(0)` body `0x4038D904` | **operator path (arm-available once `clbt usb 1 1`)** | T-168 C8; exact sites |
| P8 | USB state latch `0x40E4E81E` | `0x40056594` | same two `usbModeSet` bodies | **operator path** | **correction**: not MMIO |
| P9 | GIC re-target of other IRQs | `0x40002C98` | `usb_vndr` request dispatch (`0x4000808C…`) ← `0x402F398C` | **downstream of EP0 traffic** (not init) | callers + no in-slice entry |
| P10 | second IRQ callback `[table+4]` | `0x400092E8` ← `0x40002CD8` | same vendor path | **downstream** | only caller; callback `0x4000B764` |
| P11 | EP0/1/2… → queue 0/1 posts | 11 sites via `0x401E0090` | registered EP handlers | **byte==1 (handlers registered by init)** | T171-C10 |
| P12 | queue 3 (USBDPC) producer | `0x401C1840` in `0x401C17C4` | **no in-slice caller**; export table `0x401E2080` | **external / UNKNOWN** | `word_refs==[0x401E2080]`, no table referrer |
| P13 | queue 3 consumer | `0x401C1AD8` → `0x401E0148(3)` | USBDPC task, created by `usb_platform_init` | **byte==1 (task created)** | T171-C9 |
| P14 | console UART IRQ `0x23` | `0x4002A598` → `0x40003D7C` | `uartInit` in the common pre-block | **BOTH (pre-split)** | T171-C7; `sysAppInit 0x400034D0` precedes both byte branches |

**Naming collision to avoid.** T-166's "message queue 1" (`0x40E63314`, the debug-envelope
queue) is **not** `USB-TARGET-QUE` (queue 1 of this USB block, handle at
`[0x40FD0D10+0x10]`). T-166's byte==0-only result concerns the former and says nothing
about this queue.

---

## 5. Instruction-level evidence

### 5.1 The GIC-shaped controller and the register primitive

```
0x40000018  EA000620          B   0x400018A0            ; ARM IRQ vector (T-017)
0x40001930  EB0008DA          BL  0x40003CA0            ; INTC dispatch
0x40003CB8  E596500C          LDR r5,[r6,#0xC]          ; r6=0x10402000 -> IAR
0x40003CD8  E1A03B05          LSL r3,r5,#0x16
0x40003CDC  E7984A23          LDR r4,[r8,r3,lsr#20]     ; r8=0x40E38790, index id&0x3FF
0x40003D04  E12FFF34          BLX r4                    ; handler(r0=raw status)
0x40003D2C  E5865010          STR r5,[r6,#0x10]         ; EOIR

0x40003D7C  E92D40F8          PUSH {r3,r4,r5,r6,r7,lr}
0x40003D80  E1A05B00          LSL r5,r0,#0x16
0x40003D90  E1A06B25          LSR r6,r5,#0x16           ; r6 = id & 0x3FF
0x40003DA0  E7837106          STR r7,[r3,r6,lsl#2]      ; table[id] = handler
0x40003DA4  9A000006          BLS 0x40003DC4            ; id <= 0xF -> no enable
0x40003DBC  E2855040          ADD r5,r5,#0x40           ; + 0x100/4
0x40003DC0  E7834105          STR r4,[r3,r5,lsl#2]      ; ISER = 1 << (id & 31)
```
`0x40003DCC = 0x40E38790`, `0x40003DD0 = 0x10401000`. For `id=0x83`: table index `0x83`,
enable `0x10401110` bit 3 (`0x8`).

`0x40003E2C/0x40003E5C/0x40003E8C` are the same arithmetic at `+0x100/+0x180/+0x280`
(ISER/ICER/ISPR). **PROVISIONAL** reading: a GICv1/v2-compatible distributor + CPU
interface. The link grades do not depend on this identification.

### 5.2 The endpoint register registers the ISR

```
0x40008F60  E59F2158   LDR r2,=0x40008DE4
0x40008F64  E5832000   STR r2,[r3]              ; [0x40E48D5C] = EP dispatcher
0x40008F68  E59330C0   LDR r3,[r3,#0xC0]        ; "second callback installed?" refcount
0x40008F70  1A000002   BNE 0x40008F80
0x40008F74  E3A00083   MOV r0,#0x83
0x40008F78  E59F1144   LDR r1,=0x40008DB0
0x40008F7C  EBFFEB7E   BL  0x40003D7C           ; register + enable GIC 0x83
0x40008F94  E0833104   ADD r3,r3,r4,lsl#2       ; r4 = ep
0x40008F98  E5837008   STR r7,[r3,#8]           ; table[8+4·ep] = handler
```
Pool: `0x400090BC = 0x40E48D5C`, `0x400090C0 = 0x40008DE4`,
`0x400090C4 = 0x40008DB0`, `0x400090C8 = 0x10005000`.

The `+0xC0` guard: only `0x400092E8`/`0x40009324` write it (the vendor path). In a fresh
mount arm it is 0, so the EP registration performs the IRQ registration. Even if it were
non-zero, the IRQ was registered by whoever set it. The six in-slice literal references to
`0x40E48D5C` are exactly the six EP-subsystem functions.

### 5.3 The ISR and the dispatcher

```
0x40008DB0  E59F2028   LDR r2,=0x40E48D5C   ; pool 0x40008DE0
0x40008DB8  E5923000   LDR r3,[r2]
0x40008DC8  E12FFF33   BLX r3               ; [table] = 0x40008DE4
0x40008DCC  E5943004   LDR r3,[r4,#4]
0x40008DD8  E12FFF33   BLX r3               ; [table+4] = vendor bridge (optional)

0x40008DE4  E59F3130   LDR r3,=0x10005000   ; pool 0x40008F1C
0x40008DEC  E5932008   LDR r2,[r3,#8]       ; enable word 0
0x40008DF0  E5934000   LDR r4,[r3]          ; status word 0
0x40008DF4  E0044002   AND  r4,r4,r2
0x40008DF8  E1D320BC   LDRH r2,[r3,#0xC]    ; enable word 1
0x40008DFC  E1D380B4   LDRH r8,[r3,#4]      ; status word 1
0x40008E88  E0893100   ADD  r3,sb,r0,lsl#2  ; sb=0x40E48D5C, r0=ep index
0x40008E8C  E5933008   LDR  r3,[r3,#8]      ; handler
0x40008E98  E12FFF33   BLX  r3
```
The bit→index map is the table at `0x40ADF0A8` (`0x40008F20`).

### 5.4 The 15 endpoint registrations and the queue targets

`usb_platform_init` registers, via `BLX r4` with `r4=0x40008F28` (pool `0x401E06D0`):

| ep | handler | posts to (via `0x401E0090`) |
|---|---|---|
| `0x10` | `0x401DF264` | queue 0 (`mov r0,r5`, r5=0 by the `cmp/beq`+`popne` guard) + `UsbBusEvt` event 3 |
| `0x11` | `0x401DF368` | queue 0 (`mov r0,r4`, r4=0 by the `subs`+`popne` guard) + `UsbBusEvt` event 1 |
| `0x12` | `0x401DF3C8` | `UsbBusEvt` event 2 (`b 0x401DF098`) |
| `0x00` | `0x401DF3D0` | queue 0, cmd 4 (`mov r0,#0` @ `0x401DF434`) |
| `0x01` | `0x401DF580` | queue 0, cmd 5 (`mov r0,#0` @ `0x401DF5EC`) |
| `0x02` | `0x401DF6D0` | queue 0 and queue 1 |
| `0x09` | `0x401DF554` | no queue post (HAL EP nak, `0x400562D4`) |
| `0x0A` | `0x401DF6B8` | no queue post |
| `0x03` | `0x401DFAA4` | queue 1 (or 2 on a conditional path) |
| `0x04` | `0x401DF95C` | queue 1 |
| `0x0B` | `0x401DFCF0` | queue 1 |
| `0x1A` | `0x401DF894` | queue 0 |
| `0x18` | `0x401DFBDC` | queue 0 |
| `0x1D` | `0x401DFCDC` | parameter setter (no post) |
| `0x1E` | `0x401DFD88` | queue 1 |

The tracker resolves 11 post sites to ids `{0,1}`; the two `mov r0,rN` sites are proved
zero by the guard instructions asserted in the script; the conditional `moveq/movne`
pairs give `{1,2}`. **No site yields 3.**

`0x401DF098` separately pushes an event id and calls the queue-post primitive with the
handle at `0x40FD0CF4` (`UsbBusEvt`, created by `usb_platform_init` via `0x401DF1E8`).

### 5.5 Queue-3: consumer in-slice, producer out-of-slice

```
0x401C1AC8 (USBDPC task)  MOV r0,#3 ; BLX [0x401E0148]   ; receive queue 3
0x401C1AD8  E3A00003      MOV r0,#3
0x401C1BAC                  = 0x401E0148

0x401C1840  E3A00003      MOV r0,#3                    ; the only queue-3 post
0x401C1844  E12FFF33      BLX r3                       ; r3 = [0x401E0090]
0x401C1850                  = 0x401E0090
```
`0x401C17C4` (`1C17C4..1C184C`, 136 B) allocates a 0xC message, fills command `0x12`,
copies two buffers and posts it. Its **only** address reference in the 14.9 MB slice is the
pool word `0x401E2080` inside the pointer array `[0x401E2044,0x401E20EC)`. No in-slice
branch, no LDR-literal equal to a table address, no adjacent MOVW/MOVT and no PC-relative
ADD/SUB to the table exists (all four censuses asserted). The table is therefore an
**export table** for an external caller (dynamically loaded class module / other core).
This is consistent with the neighbouring string blob `/usb_vndr.c` and with the exported
`usb_dpc.c`/`usb_target.c` helpers.

**Consequence:** the queue-3 DPC producer is not part of the mount arm's *ingress* path.
The host's control/bulk packets reach queue 0/1 through the EP handlers, which are
arm-available. If a particular class path needs DPC (queue 3) processing, that dependent
caller is out-of-slice and remains UNKNOWN; it is **not** a byte==0-only link.

### 5.6 The second callback is downstream of EP0

```
0x400092E8  E59320C0  LDR r2,[r3,#0xC0]      ; r3 = 0x40E48D5C
0x400092F8  E58320C0  STR r2,[r3,#0xC0]      ; refcount++
0x40009300  E5830004  STR r0,[r3,#4]         ; [table+4] = callback
0x40009314  E3A00083  MOV r0,#0x83
0x40009318  EAFFEA97  B   0x40003D7C          ; register if no EP exists
```
Only caller `0x40002CD8`; installed callback `0x4000B764` (pool `0x40002E50`). `0x4000B764`
reads USB status at `0x10005A24/0x10005A28`, ORs into `0x3F004000/0x3F004004` and raises an
inter-core IPI via `0x40003EBC(2, 0xA/0xB)`. `0x40002C98`'s callers are
`0x4000808C/0x40008408/0x40008424/0x400084AC` inside the `usb_vndr` request handlers
(`0x40008070`, `0x400083B4`), whose entry (`0x402F38FC`) has no in-slice referrer.
A vendor request must itself arrive through EP0, so this chain cannot be a precondition
for EP0 delivery.

---

## 6. Corrections to prior phrasing

1. **`0x40056594` is not a `0x10005000` writer.** It is
   `LDR r3,=0x40E4E818; STRB r0,[r3,#6]` → latches the USB driver state byte at
   `0x40E4E81E`. It is called from `usbModeSet(1)` (`0x4038D830`) and `usbModeSet(0)`
   (`0x4038D90C`).
2. **`0x40055E88` is not an interrupt enable.** It RMWs a 4-bit field at `0x10005104`
   (`&0x8F; |0x30/0x40`) — a controller configuration field of unknown meaning.
3. **The per-EP interrupt enable bytes are written by `0x40008F28`**, not by the three
   named writers: `0x10005000+{0,1,2,3,4,5,8,9,A,B,C,D}` bits selected from the endpoint
   number.
4. **`0x40002C98` does not retarget GIC ID `0x83`.** Its nine word RMWs cover
   `{0x26,0x27,0x3E,0x3F,0x86,0x87,0x8A,0x8B,0x92,0x93,0x9E,0x9F,0xA2,0xA3,0xB2,0xB3,0xC2,0xC3}`
   (under the PROVISIONAL GIC ICDIPTR byte-per-ID layout).
5. **The working console does not prove IRQ delivery.** The `DEAD>` shell getc polls
   `0x10000911` bit 1 (`0x40296BBC`) — T-143's finding, re-asserted here. The
   registration *call* is still in the common pre-block (DIRECT).

---

## 7. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | No in-slice caller of the queue-3 producer `0x401C17C4` | every aligned word: direct `B`/`BL`/`BLX(imm)` target, word equality, adjacent MOVW/MOVT, PC-relative ADD/SUB-immediate into `[0x401E2044,0x401E20EC)` | a base register copied from an external module or another core; runtime-patched tables; a caller in the same image that derives the table address via arithmetic from a *different* symbol |
| N2 | No endpoint handler posts to queue 3 | 15 handler extents, 11 tracked call sites + 2 guarded sites; conditional `moveq/movne` pairs give `{1,2}` | a post through a register not loaded from `0x401E0090` in the handler extent; computed queue handles |
| N3 | IRQ 0x83's only registrar entry points are `0x40008F7C` (EP path) and `0x40009318` (vendor path); both install `0x40008DB0` | all `MOV r0,#0x83` + call sites; all literal refs of `0x40003D7C`; all literal refs of `0x40E48D5C` | a computed IRQ argument or a direct table write outside the `0x40003D7C` helper |
| N4 | `0x40002C98` and `0x40002E58` are not init | their callers and the caller of their entry `0x402F38FC` | the entry may be invoked by an external module at runtime (that does not make it init) |
| N5 | The mount arm hears the host | the static chain in §3 | **whether GIC ID 0x83 is actually asserted**; MMU/peripheral clock state; whether `usb_platform_init` returns success on hardware; whether `clbt usb 1 1` is issued (T-163) |

**What the verdict covers.** It covers *static availability* of the ingress chain:
registration, enable, dispatch, per-EP handler, queue post and task creation are all
reachable from the byte==1 arm's `usbModeSet(1)`. It does **not** claim that a packet
arrives, that the host enumerates, or that the EUC/AMPFS layer completes a transfer.

---

## 8. Alternatives considered

1. **"The USB ISR is registered by `appInit`, so the mount arm is deaf."** Refuted: the
   registration is `0x40008F7C` inside `0x40008F28`, called by `usb_platform_init`'s 15
   endpoint registrations. `appInit` is not in that path.
2. **"`[table+4]` (the second callback) is the real packet handler, and it is vendor-only."**
   Refuted for ingress: `[table+0]` is the per-EP status dispatcher `0x40008DE4`, set by the
   first EP registration; `[table+4]` is an additional event bridge called *after* it.
3. **"The queue-3 producer must be byte==0-only, so the DPC path is dead in the mount arm."**
   Not supported: `0x401C17C4` has no in-slice caller at all; its caller is external.
   It is not a byte-polarity link.
4. **"The console proves the GIC works in the mount arm."** Refuted: the shell getc polls.
   The registration *call* is arm-available, but delivery remains a runtime fact. This is
   the honest residual.
5. **"`0x40002C98` sets IRQ 0x83's affinity, so without it the USB IRQ goes to the DSP."**
   Contradicted: its retarget words do not touch ID `0x83` (C2c), and it is downstream of
   EP0 traffic anyway.
6. **"`0x40056594` is the USB interrupt-enable writer."** Corrected: it is a state latch at
   `0x40E4E81E`.

---

## 9. Ranges and provenance

| Content | VA range (end-exclusive) | Slice offset | Container offset |
|---|---|---|---|
| ARM vectors (word 6) | `[0x40000000,0x40000020)` | `[0x000000,0x000020)` | `[0x08FE3D20,0x08FE3D40)` |
| INTC dispatch `0x40003CA0` | `[0x40003CA0,0x40003D6C)` | `[0x003CA0,0x003D6C)` | `[0x08FE79C0,0x08FE7A8C)` |
| INTC register `0x40003D7C` | `[0x40003D7C,0x40003DC8)` | `[0x003D7C,0x003DC8)` | `[0x08FE7A9C,0x08FE7AE8)` |
| INTC enable/disable/pend `0x40003E2C..` | `[0x40003E2C,0x40003EB8)` | `[0x003E2C,0x003EB8)` | `[0x08FE7B4C,0x08FE7BD8)` |
| IRQ entry `0x400018A0` (vector target) | `[0x400018A0,0x40001BD4)` | `[0x0018A0,0x001BD4)` | `[0x08FE55C0,0x08FE58F4)` |
| `uartInit` | `[0x4000E2E8,0x4000E448)` | `[0x00E2E8,0x00E448)` | `[0x08FF2008,0x08FF2168)` |
| UART RX callback `0x4000E200` | `[0x4000E200,0x4000E240)` | `[0x00E200,0x00E240)` | `[0x08FF1F20,0x08FF1F60)` |
| UART ISR `0x4002A468` | `[0x4002A468,0x4002A4D4)` | `[0x02A468,0x02A4D4)` | `[0x0900E188,0x0900E1F4)` |
| UART IRQ register `0x4002A548` | `[0x4002A548,0x4002A604)` | `[0x02A548,0x02A604)` | `[0x0900E268,0x0900E324)` |
| USB ISR `0x40008DB0` | `[0x40008DB0,0x40008DE4)` | `[0x008DB0,0x008DE4)` | `[0x08FECAD0,0x08FECB04)` |
| EP dispatcher `0x40008DE4` | `[0x40008DE4,0x40008F1C)` | `[0x008DE4,0x008F1C)` | `[0x08FECB04,0x08FECC3C)` |
| EP register `0x40008F28` | `[0x40008F28,0x400090BC)` | `[0x008F28,0x0090BC)` | `[0x08FECC48,0x08FECDDC)` |
| EP unregister `0x400090CC` | `[0x400090CC,0x40009240)` | `[0x0090CC,0x009240)` | `[0x08FECDEC,0x08FECF60)` |
| 2nd-callback register `0x400092E8` | `[0x400092E8,0x40009324)` | `[0x0092E8,0x009324)` | `[0x08FED008,0x08FED044)` |
| 2nd-callback unregister `0x40009324` | `[0x40009324,0x4000935C)` | `[0x009324,0x00935C)` | `[0x08FED044,0x08FED07C)` |
| `usb_platform_init` + pool | `[0x401E024C,0x401E0718)` | `[0x1E024C,0x1E0718)` | `[0x091C3F6C,0x091C4438)` |
| queue post `0x401E0090` | `[0x401E0090,0x401E0124)` | `[0x1E0090,0x1E0124)` | `[0x091C3DB0,0x091C3E44)` |
| queue recv `0x401E0148` | `[0x401E0148,0x401E020C)` | `[0x1E0148,0x1E020C)` | `[0x091C3E68,0x091C3F2C)` |
| USBCONTROL task `0x401E0E6C` | `[0x401E0E6C,0x401E0E98)` | `[0x1E0E6C,0x1E0E98)` | `[0x091C4B8C,0x091C4BB8)` |
| USBTARGET task `0x401BA2B8` | `[0x401BA2B8,0x401BA2F8)` | `[0x1BA2B8,0x1BA2F8)` | `[0x0919DFD8,0x0919E018)` |
| USBDPC task `0x401C1AC8` | `[0x401C1AC8,0x401C1BF4)` | `[0x1C1AC8,0x1C1BF4)` | `[0x091A57E8,0x091A5914)` |
| DPC producer `0x401C17C4` | `[0x401C17C4,0x401C184C)` | `[0x1C17C4,0x1C184C)` | `[0x091A54E4,0x091A556C)` |
| export table `0x401E2044` | `[0x401E2044,0x401E20EC)` | `[0x1E2044,0x1E20EC)` | `[0x091C5D64,0x091C5E0C)` |
| `usb_vndr` IRQ cfg `0x40002C98` | `[0x40002C98,0x40002E4C)` | `[0x002C98,0x002E4C)` | `[0x08FE69B8,0x08FE6B6C)` |
| `usb_vndr` cfg undo `0x40002E58` | `[0x40002E58,0x40002FE4)` | `[0x002E58,0x002FE4)` | `[0x08FE6B78,0x08FE6D04)` |
| vendor sub `0x40008070` | `[0x40008070,0x40008100)` | `[0x008070,0x008100)` | `[0x08FEBD90,0x08FEBE20)` |
| vendor dispatch `0x400083B4` | `[0x400083B4,0x400085D8)` | `[0x0083B4,0x0085D8)` | `[0x08FEC0D4,0x08FEC2F8)` |
| vendor action dispatch `0x402F38FC` | `[0x402F38FC,0x402F3A50)` | `[0x2F38FC,0x2F3A50)` | `[0x092D761C,0x092D7770)` |
| `usbModeSet` entry | `[0x4038D764,0x4038D7D4)` | `[0x38D764,0x38D7D4)` | `[0x09371484,0x093714F4)` |
| mode==1 body (after init) | `[0x4038D7D4,0x4038D874)` | `[0x38D7D4,0x38D874)` | `[0x093714F4,0x09371594)` |
| DEAD> shell getc (poll) | `[0x40296BB8,0x40296BE4)` | `[0x296BB8,0x296BE4)` | `[0x0927A8D8,0x0927A904)` |

To decode a word independently:
`word = u32le(FPUPDATE[0x8FE3D20 + (VA − 0x40000000)])`.

---

## 10. Explicit non-claims and the single best next experiment

**Non-claims.** This report does not establish: that GIC ID `0x83` is asserted on a device;
that the host enumerates or that any transfer completes; that `clbt usb 1 1` is issued or
succeeds (T-163); that the queue-3 DPC producer's external caller exists or is loaded in
the mount arm; that the EUC target-3 handler or the AMPFS layer completes; that the
INTC-vs-GIC register identification is correct beyond the observed field arithmetic; or
anything about hardware, clocks, MMU or the UPD slice.

**Single best next experiment.** Close the one remaining static ambiguity of the ingress
chain: prove or refute that `[table+4]`/`0x40002C98` is *ever* required for the EP path by
(a) tracing every writer of `[0x40E48D5C+0]` and `[+4]` and locating any *other* installer
of the USB-status bridge, and (b) mapping the destination of the inter-core IPI
(`0x40003EBC` → `[0x10401F00]`) to the second core's handler table. This is a bounded
follow-up (≈3 functions: `0x4000B764`, `0x40003EBC`, the second core's entry table if it is
in the same image). It needs no hardware and no new permission. A device experiment to watch
GIC ID `0x83` assert remains the runtime complement, behind the owner approval gate.

---

## 11. Validator focus

1. Re-derive the two register primitives from raw words: `0x40003D7C` (table index and
   `0x10401100+4·bank` enable) and `0x40003CA0` (IAR `+0xC`, table, EOIR `+0x10`).
2. Re-derive `0x40008F28`'s first-EP branch (`[table]=0x40008DE4`, `0x40003D7C(0x83,
   0x40008DB0)`), the 15 `BLX r4` sites and the eps/handlers, and confirm the registrar is
   called only from `usb_platform_init`/`usb_start`/the UVC module.
3. Re-run the four censuses for `0x401C17C4`: direct branches, word equality, adjacent
   MOVW/MOVT, PC-relative ADD/SUB — and confirm `0x401E2080` is the only hit.
4. Re-check the endpoint-handler queue ids independently (11 tracked + 2 guarded +
   the conditional `{1,2}` sites) and that queue-3 has no EP producer.
5. Check the honesty boundary: the DEAD> shell polls (so the console is not an IRQ
   liveness proof); the GIC register layout is a PROVISIONAL structural reading; the
   queue-3 producer's caller is out-of-slice.
6. Confirm no T-169/T-168 file was modified and that the UPD slice was not opened.
