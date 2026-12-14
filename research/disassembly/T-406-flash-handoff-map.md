# T-406 — the post-confirm flash handoff: the signature is a pre-check only

**Task:** T-406 (Linear `XHF-644`; follows T-404 `a1c77e2` and T-405 `c9a561e`/`736519b`).
**Role:** `disassembly-analyst`. **Date:** 2026-12-13. **Mode:** offline, static,
in-slice. No camera, no live work, no build; the T-405 rootfs tree was read only
for the mount-path citation. No new extraction. The `.brn` card-ISP route is
untouched.

**Verdict in one line:** after the confirm the staged file is **not re-verified**.
The APP's CardUpdate engine re-checks the **additive sum** and the container
structure at flash time, and the next boot runs the **in-image verifier** and the
**NAND header checksums** — all unkeyed. The RSA-2048 signature (T-405) is a
**pre-check only**, applied at staging; nothing downstream re-checks it.

---

## 1. The post-confirm chain (all words verified in-slice)

| VA | Word | Instruction | Role |
|---|---|---|---|
| `0x4048A64C` | `EB0491D6` | `bl 0x405AEDAC` | Boot handler `0xF000000F` (confirm OK) → post-confirm entry |
| `0x405AEE14` | `EBFFFBFF` | `bl 0x405ADE18` | handoff builder |
| `0x405ADE18` | `E92D4070` | `push {r4,r5,r6,lr}` | builds a request in the global buffer |
| `0x405ADE24` | `EB012DA2` | `bl 0x405F94B4` | returns the global request buffer (`0x413E4AC0`) |
| `0x405ADE28` | `E3A0305A` | `mov r3,#0x5A` | request marker |
| `0x405ADE30` | `E4843004` | `str r3,[r4],#4` | marker at `[buffer]` |
| `0x405ADE48` | `EBE96BB0` | `bl 0x40008D10` | `strcpy(buffer+4, path)` — the path is **`H:\FW_TEMP.DAT`** |
| `0x405ADE50` | `EA012F2B` | `b 0x405F9B04` | request handler |
| `0x405F9B08` | `E59F50E8` | `ldr r5,=0x413E4AC0` | |
| `0x405F9B14/18` | `E353005A / 1A000027` | `cmp r3,#0x5A ; bne` | only a 0x5A request continues |
| `0x405F9B90` | `E2850004` | `add r0,r5,#4` | path = buffer+4 |
| `0x405F9B94` | `EBFFFEFE` | `bl 0x405F9794` | open/read/parse the staged file |
| `0x405F97D0` | `E59F32DC` | open via `0x4001019C` | `open(H:\FW_TEMP.DAT, 0x10, 0)` |
| `0x405F9888` | `E59F323C` | read via `0x400102D4` | reads the whole file into a malloc buffer |
| `0x405F9A90` | — | `bl 0x405F8FDC` | container parser (below) |
| `0x405F99F4` | `E59F30FC` | `ldr r3,=0x405EFDDC` | engine entry |
| `0x405F99F8` | `E12FFF33` | `blx r3` | **CardUpdate engine(buffer, ctx)** |
| `0x405F9A00` | `0A000003` | `beq 0x405F9A14` | engine return 0 → success path |

The caller in the Boot handler loads `H:\FW_TEMP.DAT` (`0x4048A648` → `0x405AEE10`
`mov r0,r5`) and passes exactly that string. The engine opens the **same staged
file**, reads it **once** into RAM, and from then on works on the buffer.

---

## 2. What the engine checks at flash time

### 2.1 The parser (`0x405F8FDC`)

It copies the input descriptor, then compares the container/HDR magics:
`SUNP BURN FILE` (`0x405F9048`), `ICAT BURN FILE` (`0x405F9070`),
`SUNP BURN HDR 1/2/3`, `ICAT BURN HDR 2/3` (`0x40C0845C/6C/7C/CD/DD`);
it reads the HDR3 count (`0x405F9390 str r0,[r4,#0x264]`) and the descriptors.
These are structure checks — no key, no digest, no signature.

### 2.2 The additive sum (`0x405EFDDC`)

| VA | Word | Instruction |
|---|---|---|
| `0x405EFDF0` | `E5917010` | `ldr r7,[r1,#0x10]` — sum length = container word `0x10` = **T** |
| `0x405EFEA8` | `E12FFF3A`-class | `blx` the sum helper `0x40057D68` |
| `0x405EFEC0` | `E3580000` | `cmp r8,#0` |
| `0x405EFEC4` | `0A0006B1` | `beq 0x405F1990` — sum == 0 → continue |
| `0x405EFEC8` | `E59F0E98` | `ldr r0,= "BRN file chksum err:%08x"` |
| `0x405EFED8` | `E3A05009` | `mov r5,#9` — checksum error return |

This is the **only content-wide check at flash time**, and it is the same
unkeyed 32-bit additive sum the builder already recomputes (`0x1FC`): the stock
and the T-402 mod both satisfy it (`sum[0,T) == 0`; script re-derives both).
An unsigned but sum-consistent container passes it.

### 2.3 The rest of the engine (T-119 map, APP copy)

The post-confirm path is bare-metal in the APP; the first stage (UPD) is **not
invoked** by it. The UPD's own card-update engine is the same code (T-119), so a
boot `.brn`/card path would face the same unkeyed check set. The APP engine is
the UPD engine's source copy: storage gate, size checks
(`"Card update size not fit"` `0x405F029C`), the stages
`"backup files"` → `"checksum1 repair"` (`"damage FW1 checksum1"`
`0x405F01D0`) → **Firmware1** (`"[CardUpdate]update Firmware1."`
`0x405F03CC`, op 6 chunks + optional op 5 read-back) → Firmware2 → resource
files → rawC → DRAM, and the read-back compares
(`"[CardUpdate]verify fw failed :%d-%d."` `0x405EF4B4`,
`"Update firmware failed."` `0x405EF3CC`). Per T-119: the read-back is
**container-gated** (`+0x22C`, skipped when clear), and the writes are
**sequential and non-transactional** — a later failure leaves earlier writes in
place; there is **no rollback**.

**No signature re-check:** the post-confirm chain's call set is exactly
{`0x405F94B4`, `0x405F94C0`, `0x40008D10`, `0x405F9794`}; the engine's checksum
prefix calls only the chunk reader `0x405EF114`; no BL/BLX anywhere in the
chain functions or the engine range targets the cross-core verify `0x40583FC0`
or the staging copy `0x401316B8`; and the region `[0x405ADE00,0x405F0E00]`
references no crypto/signature string.

### 2.4 Failure-tail shape

A nonzero engine return is logged `"[CardUpdate]err: 0x%x"`, may be retried
once (the `cmn r4,#2` retry in `0x405AEDAC`), and otherwise reaches the
post-confirm UI (`"FAIL, turn OFF camera"`, T-404). Earlier stage writes persist
(non-transactional). The next boot then runs the boot verifier over the
possibly-partially-written APP image — the T-402 failure mode: `reboot` →
`[0x1000003C]=1` / `can't recovery` → assert, a boot loop that H13 does not
cover (it rescues a first-stage load failure). The genuine stock reflash and
H13 remain the recovery routes.

---

## 3. The next boot's checks

| Check | Evidence | Keyed? |
|---|---|---|
| Boot vector → in-image verifier | `0x4000022C EA000041 b 0x40000338` | no (structure/immediate sums) |
| In-image verifier ranges | T-377/T-396/T-402: loop `[0x40020000,0x40040000)`, blob `[0x40E37C00,0x40E38274)`, entry padding `[0x1F0,0x200)`, ROM leg | no |
| NAND reserved header checksums | T-339 op 3 writes the installed header; the ROM checks `"hdr%d signature ng"`, `"FW%d chksum1 fail"`, `"FW size fail"` | no (updater-maintained) |
| Container signature | **not re-read at boot** — the container is on H:/card, not the boot path | — |

So the end-to-end gate stack is: **signature (pre-check, keyed) → additive sum +
structure (flash time, unkeyed) → in-image verifier + NAND header (next boot,
unkeyed)**.

---

## 4. The verify→write window (descriptive inventory)

The pre-check happens inside `FUN_405AE02C` before the confirm; the engine's
open/read happens after the confirm. The window is the user's think time plus
the `0x405AEDAC` pre-calls. What can change `H:\FW_TEMP.DAT` in that window:

| Path | Evidence | Status |
|---|---|---|
| The staging copy itself (`D:\FPUPDATE.DAT` → `H:\FW_TEMP.DAT`) | all 13 refs to the path string are the update flow (`0x4048A648`, `0x40498E8C..0x404990D8`, `0x405AE04C..0x405AE2D0`) | **CONFIRMED**: the only bare-metal writer found |
| The APP engine | opens read-only (`0x4001019C`, mode `0x10`) and reads once | **CONFIRMED** (no write) |
| The Linux side | `/etc/preinit` mounts H as `/media/diskh` with `-o direct_rw`; the verify daemon reads it | **CONFIRMED** rw mount; the update path issues a disk-control call (`0x405AEDE4 → 0x400BD1F8(6)`) and raw access refuses while mounted (`"Must unmount disk%d first"`, `0x400BD254`) — the mount is cut at write time; the pre-confirm window remains |
| Host PTP/IP send-object | the PTP/IP handler formats **`H:\%s`** from a request name (`0x4057EC64`) and probes `H:\FW_DUMMY.TMP` (`0x4057ECB0`) | **capability present**; whether the service is live during the update, whether the name/storage are constrained, and whether the USB-PTP/PIMA transport shares this path are **UNKNOWN** |
| USB mass-storage | not inspected here | **UNKNOWN** |

The window is therefore **not guarded by a re-check**: the only write-time
content check is the additive sum, which an unsigned image can satisfy. Its
practical guard is that the staged file must be replaced between the pre-check
and the single read, on a volume whose bare-metal writer is the staging copy
and whose host-reachable writer (PTP/IP) needs the service to be live.

---

## 5. Per-link grades and scoped negatives

| Link | Grade | Evidence |
|---|---|---|
| Post-confirm chain | **CONFIRMED** | the word/target table §1 |
| Engine re-checks sum + magic/HDR + sizes at flash time | **CONFIRMED** | §2; the APP copy of the T-119 engine |
| No signature re-check on the chain/engine | **CONFIRMED (bounded)** | exact call sets; no crypto string in `[0x405ADE00,0x405F0E00]`; no key material in the APP (T-401). Blind spots: computed/indirect dispatch, unindexed code |
| Write order and failure tail | **CONFIRMED** (T-119) + APP stage strings | non-transactional, optional read-back, no rollback |
| Next-boot in-image verifier + NAND header | **CONFIRMED** (T-377/T-402/T-339) | boot vector `0x40000338` |
| Signature is **end-to-end** | **NO — pre-check only** | §2.3; the engine has no keyed check; the boot checks are unkeyed |
| `H:\FW_TEMP.DAT`'s only bare-metal writer | **CONFIRMED (LDR-literal census)** | 13 refs; blind spot: computed names |
| Linux rw mount + unmount guard | **PROVISIONAL** | mount confirmed; the disk index `6` = H is UNKNOWN; the guard's effect inferred |
| PTP/IP `H:\%s` is a live window writer | **UNKNOWN** | capability confirmed; service-state/name constraints untraced |

**Scoped negative:** "no signature re-check" holds for the decoded post-confirm
chain and the engine region, and for the boot-time checks on the evidence cited.
It does not cover a computed/indirect call, the Linux userspace (which does not
run on this bare-metal chain), or a host write during the window.

---

## 6. Reproduction and mutants

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
.venv/bin/python3 scripts/disassembly/t406_handoff_map.py            # 60 checks, exit 0
.venv/bin/python3 scripts/disassembly/t406_handoff_map.py --self-test # 66 checks (6 mutants)
```

Script SHA-256 `7c41bc5b549fda96d4ced905f3d29de90b8e48984ddabbe0e7aa2eafc5a6fbdf`;
default stdout SHA-256 `50fd7e43…e946b`, self-test `5e0f0c6d…ca5bb4`; deterministic.
Mutants caught: sum base `+1`, length source `0x10→0x14`, `0x10→0x1C`, magic
byte flip, the `0x5A` compare control, and an adjacent-address control.
(`tests/` writes remain denied; scripts live under `scripts/disassembly/t406_*`.)

---

## 7. Single best next experiment

Close the window inventory's biggest UNKNOWN: trace the PTP/IP send-object
handler's drive/storage selection (the `H:\%s` path at `0x4057EC58–0x4057ECB0`)
and whether the update flow (Boot handler or `0x405AEDAC` pre-calls) stops the
WiFi/PTP service, plus whether the USB-PTP/PIMA layer exposes H: and a
send-object op. Offline, bounded, descriptive; it decides whether the window is
host-reachable at all. No exploit design; any use of a reached window would be a
separate, heavily-gated owner decision.

---

## 8. Blind spots

1. The disk-control index `6` and the H-mount relationship are inferred, not
   proven.
2. The PTP/IP service state during the update is unmapped; the `H:\%s` handler's
   storage-ID and name constraints are not traced.
3. The boot-time verifier analysis is T-377/T-402's (cited), not re-derived here.
4. The Linux rootfs was read for the mount configuration only (T-405 approval);
   no daemon behaviour was traced.
5. Static analysis only; nothing was executed.

*Offline, read-only. Report defects; do not fix. The lead owns canonical grades
and the Linear record.*
