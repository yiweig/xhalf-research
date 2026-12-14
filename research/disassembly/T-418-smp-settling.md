# T-418 — the SMP-on settling hunt: kernel CPU1 bring-up, ACTLR.SMP provenance, first-stage/boot-ROM role, and the go/no-go verdict

**Task:** T-418 (Linear `XHF-659`). **Role:** `disassembly-analyst`.
**Date:** 2026-12-14. **Mode:** Tier 0, offline, read-only, **facts only** — no design
change, no build, no live camera/USB/flash work, no Linear writes, no firmware bytes
persisted. `FPUPDATE.DAT` was not imported as a flat CPU image. All ranges are
end-exclusive `[start, end)`; addresses are hexadecimal.

**Verdict in one line.** The held kernel has **no CPU1 bring-up path and no SCU
programming** (no `scu_enable`/`scu_a9_get_base`/SMP symbols, zero MPIDR reads, a
`spca6500_init_smp` "`%s not implement`" stub, and `__v7_setup`'s ACTLR writes are
conditioned on CPU parts 0xC08/0xC09/0xC0F — not this Cortex-A7 0xC07). The held
**normal** CPU1 release path (boot-ROM secondary loop on `[0x100002F4]` → APP reset
vector `0x40000000` → `0x40000EC0` → `0x4000147C` → `0x4000143C`) **does write
`ACTLR=0x6040` (SMP=1)** on the releasing core before `amp_boot_main` and the kernel
entry; that is new positive provenance, **PROVISIONAL for the live path** because the
fastboot restore branch can overwrite ACTLR from an unknown blob and no live CPU1
path was observed. **No held image programs/enables the SCU** (SCU control register
enable is a separate requirement), and no CPU0-readable SCU proxy is proven.
Therefore **full SMP-on coherence is STATICALLY UNDECIDABLE and T-417's
default-abort go rule keeps the key-swap route abort-blocked** at the scan stage
until an owner-gated probe (best: CPU0 CBAR → SCU Control read) supplies positive
SCU/snoop evidence or a live CPU1 visibility proof.

**Artifacts.**
- `scripts/disassembly/t418_smp_settling.py` — SHA-256
  `68c5a513b1a331ccc097e3a7599e1edaff07aa3f04e885d8a6e048ab963b3e60`,
  **34/34 checks PASS**, **19/19 byte-level mutants caught**; two runs
  byte-identical; read-only.
  Run:
  ```sh
  .venv/bin/python3 scripts/disassembly/t418_smp_settling.py
  .venv/bin/python3 scripts/disassembly/t418_smp_settling.py --self-test
  ```
- No firmware slices, captures or built images are committed.

---

## 0. Four hunt items answered and graded

| # | Item | Answer | Grade |
|---:|---|---|---|
| 1 | Held kernel's CPU1/SCU bring-up path | **Kernel is UP-only: no SMP bring-up, no `scu_enable`/`scu_a9_get_base`, no SCU base, zero MPIDR reads in the symbol-delimited function stream; `smp_setup_processor_id` is an UP printk-zero stub; `spca6500_init_smp` is a `%s not implement` stub; `__v7_setup` ACTLR writes do not match CPU part 0xC07; L2C310 init code has no direct caller. `0xF1000000` maps `PA 0x3F000000` 64 KiB type 0x0A (DPRAM), not SCU.** | **PASS (scoped negative)** |
| 2 | `ACTLR.SMP` value's provenance | **Normal CPU1 path statically sets `ACTLR=0x6040`**: boot-ROM secondary `bx r1` on `[0x100002F4]` → `0x40000000` APP reset → `0x40000EC0` → `0x4000147C`/`0x4000143C` -> `ACTLR=0x6040` (SMP=1) before `amp_boot_main`; kernel C07 leaves it. Held writers of `[0x100002F4]` write `0x40000000`. **Alternative:** fastboot branch mailbox `0x20B`/`0x208` restores ACTLR from a runtime blob with no held creator (T-054); normal branch `0x200`/`0x201` skips restore gate when `[0x40E48C0C+0x20]==0`. | **PASS (static path) / PROVISIONAL (live path and blob)** |
| 3 | First-stage / boot-ROM role before kernel; F86 capture | **PA-0 full 64 KiB page is held**: exactly one ACTLR write in the whole page at `0x4F0` (`0x6040`) on the core-0 path (`0x2B4 BL 0x4EC`); secondary path `0x294..0x2B0` writes no ACTLR and `bx r1` on `[0x100002F4]`; MPIDR reads at `0x230`, `0x1898`; no SCU code/base. **UPD** reset also writes `ACTLR=0x6040` before its MPIDR gate (`0x40000390 -> 0x400006F4 -> 0x400006B4`); 3 ACTLR writes total in UPD slice. **F86/F87** captures are CPU0 ThreadX (`MPIDR=0x80000000`, Aff0=0) with `ACTLR=0x6040`, so they constrain CPU0 only. | **PASS (scoped)** |
| 4 | Verdict | **STATICALLY UNDECIDABLE for full SMP-on coherence; T-417 default-abort remains unsatisfied -> route is abort-blocked at the scan stage.** CPU1 `ACTLR.SMP=1` on the held normal release path is new support (PROVISIONAL live), but **SCU enable/snoop is unproven** (no held image programs SCU; no known SCU base/readable proxy; no live CPU1 visibility proof). Named owner-gated probes: P1 CPU0 CBAR→SCU Control read-only; P2 live CPU1 visibility proof; P3 CPU1-executed ACTLR read. | **PASS (verdict) / abort-blocked** |

---

## 1. Provenance and pinned inputs

| Input | Size (B) | SHA-256 | Note |
|---|---:|---|---|
| `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin` | 2,084,976 | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` | gzip at `+0x3193` |
| Decompressed Linux `Image` (in memory) | 3,486,368 | `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` | VA = `0x90008000 + file_offset`; Thumb-2 |
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | VA base `0x40000000` |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | VA base `0x40000000` |
| `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` | PA `[0,0x10000)`; composition per T-334 |
| `research/captures/memread-stage1b-capture-2026-12-01.txt` | — | `aad828f7c94a569d4400dea949adb3e93b8af8d3071de1f8a76379ab7e5ec7aa` | F86 CPU0 CP15 result words at `0x40E4EB40` |
| `research/captures/memread-stage1c-capture-2026-12-01.txt` | — | `811c45082f1f13260196785aba4e1280358ac20e7f407835415817c24e9b0315` | F87 CPU0 CP15; only `TTBR1` bit 7 differs |

The PA-0 page is the complete page `[0,0x10000)`, not only the earlier
`[0x160,0x5000)` slice: T-334 composed the cprime `[0,0x160)`, T-326 lo
`[0x160,0x5000)` and T-331 hi `[0x5000,0x10000)` sources byte-for-byte. This
matters for item 3: the earlier guess that boot-ROM code past `0x5000` was
unheld is superseded by T-334/T-331 (the full page is held and censused here).

The script uses Capstone only as a Thumb-2/A32 decoder for the CP15/branch/string
census; every asserted value is also present as an explicit raw little-endian
word or literal in the script. The `--self-test` runs 19 mutants with the
provenance hash check bypassed in-memory so each mutant must bite a semantic
check, not merely the hash.

---

## 2. Item 1 — the held kernel's CPU1 bring-up path

### 2.1 Symbols and MPIDR reads

Kallsyms decodes to **31,617 symbols** (same pinned tables as T-416). The
following names are **absent** (K1/K2):

`scu_enable`, `scu_a9_get_base`, `smp_init`, `smp_prepare_cpus`,
`smp_set_ops`, `smp_operations`, `secondary_start_kernel`, `secondary_startup`,
`smp_cross_call`, `handle_IPI`, `cpu_up`, `smp_boot_secondary`,
`smp_secondary_init`, `smp_twd`, `smp_send_reschedule`.

A Thumb-2 disassembly of every kallsyms-delimited function range finds **zero
`mrc p15,0,Rt,c0,c0,5` MPIDR reads** (K7) and **zero direct `BL`/`B.W` callers**
of `l2c310_enable` (`0x9031F024`) or `l2x0_init` (`0x9031F17C`) (K12). Literal
occurrences of `0x9031F024`/`0x9031F17C`/`0x9032E91C`/`0x9031F420` exist only in a
data table at `0x902553F0..`/`0x9025607C` (not branch targets; T-416 identified
the same table class for `spca6500_init_smp`).

### 2.2 The two stubs

* **`smp_setup_processor_id`** at `0x9031D1F8`: raw words
  `0x9031D1F8=0x21004B02` (`ldr r3,[pc,#8]`; `movs r1,#0`),
  `0x9031D1FC=0x60194802` (`ldr r0,[pc,#8]`; `str r1,[r3]`),
  `0x9031D200=0xBD6CF6F9` (`b.w printk`), literals
  `0x9031D204=0x9033C1F0` (`__cpu_logical_map`) and
  `0x9031D208=0x902B32BF` (`"Booting Linux on physical CPU 0x%x\n"`).
  It stores logical CPU 0 and prints CPU 0 without reading MPIDR (K8) — the
  UP-style stub, not a CPU1 bring-up.
* **`spca6500_init_smp`** at `0x9031F420`: raw
  `0x9031F420=0x49024801` (`ldr r0,[pc,#4]; ldr r1,[pc,#8]`),
  `0x9031F424=0xBC5AF6F7` (`b.w printk`), literals
  `0x9031F428=0x902B4E93` (`"%s not implement\n"`),
  `0x9031F42C=0x9021C589` (`"spca6500_init_smp"`) (K9).
  The SPCA6500 machine_desc at `0x9032AB70` (`nr=0x0D0B`, name `0x902B4F7C`
  `"SPCA6500"`) contains no word equal to `0x9031F420`/`0x9031F421` (K10); no
  direct branch caller was found in the function stream (scope: direct
  `BL`/`B.W`; computed/indirect dispatch not ruled out).

### 2.3 `__v7_setup` is part-conditioned, not Cortex-A7

`__v7_ca7mp_setup` is an alias at `0x90012E2C` (`0x0A00F04F`: `mov.w sl,#0`;
`0x90012E30` halfword `0xE7FF`: `b 0x90012E32`), falling into `__v7_setup` at
`0x90012E32`. The MIDR-part comparison literals are:

| Literal address | Value |
|---|---:|
| `0x90012F7C` | `0x00000C08` |
| `0x90012F80` | `0x00000C09` |
| `0x90012F84` | `0x00000C0F` |

The measured CPU is `MIDR=0x410FC075` (Cortex-A7 r0p5), part `(0x410FC075>>4)&0xFFF =
0xC07`, matching none (K11). The ACTLR write instructions in `__v7_setup`
(`0x90012E78`, `0x90012E8E`, `0x90012EDC`, each raw `0xAF30EE01`/`0xAF30EE01`/...
under their IT blocks; the paired reads are `0xAF30EE11`) are therefore not
executed for this part. The kernel has no other ACTLR writer on the normal path;
the only shutdown-side writer found is `spca6500_power_off` at `0x9001378E`
(`0x3F30EE01`, preceded by `0x9001378A=0x43C0F44F` `mov.w r3,#0x6000`; K15),
which clears SMP only in the power-off path. The generic `l2c310_enable` body
(`0x9031F12C`, ACTLR OR `0xE`) is not called directly (K12).

### 2.4 The `0xF1000000` lead

`spca6500_map_io` at `0x9031F2F8` loads the map pointer `0x9032C304` and count 2
(`0x9031F300=0x9032C304`; halfwords `4801 2102 F7FF B9A4 C304 9032`; K13).
`spca6500_internal_map` at `0x9032C304` is:

| Entry | `virt` | `pfn` | `length` | `type` | Meaning |
|---:|---:|---:|---:|---:|---|
| 0 | `0xF0000000` | `0x00010000` | `0x01000000` | `0` | PA `0x10000000`, 16 MiB |
| 1 | `0xF1000000` | `0x0003F000` | `0x00010000` | `0x0A` | PA `0x3F000000`, 64 KiB (DPRAM/table/SRAM area), **not SCU** |

The CPU0 live L1 capture (T-285/T-416) has 5 Device PXN sections at `0x100..0x104`
covering PA `0x10000000..0x104FFFFF`, the `0x3F0` self-map, and the Linux window
sections; no SCU control base is mapped or proven readable. `spca6500_map_io` is
the only map table referenced; there is no `scu_a9_get_base` symbol or platform
SCU constant in the kernel.

**Item 1 conclusion (K1–K15): PASS (scoped negative).** The kernel does not
bring up CPU1 and does not program the SCU; its own code cannot settle CPU1
`ACTLR.SMP`/SCU state.

---

## 3. Item 2 — `ACTLR.SMP` value provenance

### 3.1 New positive static path: boot-ROM secondary → APP reset → `ACTLR=0x6040`

The held boot-ROM page's secondary-core path is:

```
0294  E3A00201  mov r0,#0x10000000
0298  E59012F4  ldr r1,[r0,#0x2f4]        ; [0x100002F4]
029C  E311020F  tst r1,#0xF0000000
02A0  0320F002  wfeeq
02A4  0AFFFFFB  beq 0x298                 ; recomputed: 0x2AC - 0x14 = 0x298
02A8  F57FF04F  dsb sy
02AC  F57FF06F  isb sy
02B0  E12FFF11  bx r1
```

The core-0 branch (`0x28C tst r1,#3; 0x290 beq 0x2B4`) calls `0x4EC`
(`0x2B4 BL 0x4EC`, word `0xEB00008C`), which sets `ACTLR=0x6040` at
`0x4EC=0xE3063040` / `0x4F0=0xEE013F30` (K/B1/B2). The secondary path does
**not** call `0x4EC` and has no ACTLR write in the held page.

Every held nonzero writer of `[0x100002F4]` writes `0x40000000` (the APP reset
vector base; `0x40000000` word `0xEA0003AE` = `b 0x40000EC0`, recomputed):

| App/UPD site | Enclosing function (held bytes) | Value |
|---|---|---:|
| APP `0x40001830` | leaf `0x40001824` (no direct/literal refs in slice) | `0x40000000` |
| APP `0x40007DC4` | fastboot release initiator `0x40007D80` (posts `0x20B` after release) | `0x40000000` |
| APP `0x400080C4` | handler `0x40008070` (writes mailbox `0x201` at `0x400080B8`; `linuxPMPowerOn`/`AMP_POWER` strings) | `0x40000000` |
| APP `0x400083F8` | state-dispatch body `0x400083B4` entry 0 | `0x40000000` |
| APP `0x400084A4` | state-dispatch body `0x400083B4` post-wait arm | `0x40000000` |
| APP `0x40003190` | teardown `0x40003128` | `0` (park) |
| UPD `0x400003F8` | helper `0x400003EC` (no direct branch refs in UPD) | `0x40000000` |

Raw store/constant words asserted in K/B3 (e.g. `0x400080BC=0xE3A02101`
`mov r2,#0x40000000`, `0x400080C4=0xE58322F4` `str r2,[r3,#0x2F4]`). The
`0x40000000` value is the very word at `0x40000000` (`b 0x40000EC0`). Thus a
CPU1 released by the boot ROM loop lands at APP reset `0x40000EC0`.

APP reset `0x40000EC0` runs the same per-core prologue on either core:
`mrc MPIDR` at `0x40000EC0` (`0xEE101FB0`); per-core stack; `bl 0x40001180`
(`0x40000EF0=0xEB0000A2`, recomputed target `0x40001180`); then
`bl 0x4000147C` at `0x40000EF4=0xEB000160` (recomputed target `0x4000147C`).
The helper is:

```
4000147C  E3A00001  mov r0,#1
40001480  EAFFFFED  b 0x4000143C        ; recomputed: 0x40001488 - 0x4C = 0x4000143C
4000143C  E3063040  movw r3,#0x6040
40001440  EE013F30  mcr p15,0,r3,c1,c0,1   ; ACTLR = 0x6040: L1PCTL=11, SMP bit6=1
40001444  F57FF06F  isb sy
40001448  E59F3024  ldr r3,[pc,#0x24]   ; -> 0x40001474 = 0x3F00404A (TTBR0)
4000144C  EE023F10  mcr p15,0,r3,c2,c0,0  ; TTBR0
40001450  E3800020  orr r0,r0,#0x20
40001454  EE020F50  mcr p15,0,r0,c2,c0,2  ; TTBCR = 0x21 (r0=1)
40001458  E3A03001  mov r3,#1
4000145C  EE033F10  mcr p15,0,r3,c3,c0,0  ; DACR = 1
40001464  E59F300C  ldr r3,[pc,#0xC]    ; -> 0x40001478 = 0x20C5187D (SCTLR)
40001468  EE013F10  mcr p15,0,r3,c1,c0,0  ; SCTLR
```

The MPIDR gate at `0x40000F3C` (`0xEE100FB0`), `ands r0,r0,#3`
(`0x40000F40=0xE2100003`), `bne 0x40000F4C` (`0x40000F44=0x1A000000`) sends
Aff0 != 0 to `0x40000F4C ldr r0,=[0x40000F78]=0x40000060` (`0xE59F0024`),
`ldr r0,[r0]` (`0xE5900000`), `cmp r0,#0`, `bxne r0` (`0x112FFF10`); the hook
word `[0x40000060]=0x4000148C` is the AMP dispatcher (A1–A3). So **CPU1 gets
`ACTLR=0x6040` before entering `amp_boot_main`**.

`amp_boot_main` (`0x4000148C`) re-checks MPIDR (`0x40001494=0xEE103FB0`,
`tst r3,#3` at `0x40001498=0xE3130003`, `bne 0x400014AC` at `0x4000149C`),
uses mailbox `((0xFC+0x100)<<20)+0x40004000 = 0x5FC04000`, and distinguishes:

* **normal path**: mailbox loop accepts `0x200` (`0x40001508=0xE3530C02`,
  `bne 0x40001528` at `0x4000150C=0x1A000005`) or `0x201`
  (`0x400014BC=0xE3005201`; `cmp r3,r5` at `0x40001550=E1530005`,
  `bne 0x400014C0` at `0x40001554=0x1AFFFFD9`); then builds ATAG, logs,
  `cpsid if` (`0x400016E4=F10C00C0`), `mrc SCTLR` (`0x4000170C=0xEE110F10`),
  `bic r0,#5` (`0x40001710=E3C00005` — clears only M and C), `mcr SCTLR`
  (`0x40001714=0xEE010F10`), and `blx r6` (`0x40001758=E12FFF36`). **No ACTLR
  write occurs on this path** (A3/A6).
* **fastboot path**: mailbox `0x20B` → `BL 0x40007E58` at `0x400014E0`
  (`0xEB001A5C`) → restore A; mailbox `0x208` → `BL 0x4000826C` at
  `0x400014FC` (`0xEB001B5A`) → restore B. Restore A/B each write CP15 ACTLR
  from a runtime struct (`0x40007F64=0xEE013F30` from struct base
  `0x40E48C60+0xC0`; `0x40008360=0xEE013F30` from base `0x5FC04100+0xB0`), as
  recorded in T-054. Normal boot reaches restore only if the flag word
  `[0x40E48C0C+0x20]` is nonzero (`0x400073B8=E3530000 cmp`, `beq 0x400073D8`
  at `0x400073C0=0x0A000004` skipping `BL 0x40007D80` at `0x400073C4=0xEB00026D`;
  A5/A6). The restore blob's producer is still **UNKNOWN** in the held slices
  (T-054; device staging copy `0x400078E8`, no held writer).

### 3.2 Clearing sites off the reset path

The held code also contains `ACTLR=0x6000` (SMP=0) writes: APP
`0x400011EC`/`0x40001230`/`0x400011C8`-family, `0x40E37C24`, UPD `0x4000052C`,
kernel `spca6500_power_off` `0x9001378E`. None is on the reset → AMP → kernel
normal path:

* APP `0x400011C8` is called only from `0x4000120C`; its upstream
  `0x400011FC`/`0x40001210`/`0x400012D4` have no direct/literal callers in the
  scanned slice; `0x40001824`/`0x40001484`/`0x40E37C00`/`0x40E37C34` have no
  direct branch refs (A4; scope direct branch scan; indirect/computed targets
  not ruled out).
* UPD `0x400004EC`/`0x400005C4`/`0x400003EC` have no direct branch refs (U2).

### 3.3 F86/F87 CPU0 capture provenance

Both captures parse to 15 little-endian result words at `0x40E4EB40`; for 1b:
`CPSR=0x6000001F`, `MIDR=0x410FC075`, `MPIDR=0x80000000`, `CTR=0x84448003`,
`CLIDR=0x0A200023`, `SCTLR=0x20C5187D`, **`ACTLR=0x00006040`**,
`TTBR0=0x3F00404A`, `TTBR1=0x00004002`, `TTBCR=0x21`, `DACR=1`,
`PRRR=0x00098AA4`, `NMRR=0x44E048E0`, `VBAR=0x40000000`, `CONTEXTIDR=0`.
1c is identical except `TTBR1=0x00004082` (word 8); sums match T-289
(`0x94240D69` / `0x94240DE9`) (C1). `MPIDR=0x80000000` is the MP-extension
format with `U=0`, `Aff0=0` — **CPU0 ThreadX only**. It confirms CPU0's
`ACTLR=0x6040` and cannot constrain CPU1's per-core ACTLR.

**Item 2 conclusion:** for the normal held release path, CPU1 `ACTLR.SMP=1` is
statically supported end-to-end and is **not** rewritten by this kernel on part
0xC07; grade **PASS (static path) / PROVISIONAL (live path)** because the live
camera's CPU1 launch branch (normal `0x200/0x201` vs fastboot `0x20B/0x208`
blob restore) is not observed and the blob producer is UNKNOWN.

---

## 4. Item 3 — first-stage / boot-ROM role

### 4.1 Complete PA-0 page CP15 census

Raw A32 CP15 MCR/MRC census over all 65,536 bytes of
`pa0-page-composed-2026-12-05.bin` (49 CP15 instruction words) yields exactly:

* **ACTLR write**: one site, `0x4F0=0xEE013F30`, preceded by
  `0x4EC=0xE3063040` (`movw r3,#0x6040`) — the **core-0** path entered from
  `0x2B4 BL 0x4EC`. The secondary core path `0x294..0x2B0` does not reach it
  and has no ACTLR write.
* **MPIDR reads**: two sites, `0x230=0xEE101FB0` (reset dispatcher) and
  `0x1898=0xEE101FB0` (a logging helper that passes `MPIDR&3` to `0x2700`; no
  ACTLR/SCU write).
* No SCU CP15 exists (SCU is MMIO on A7); the full page's code/store census
  (T-334) carries no SCU base/control programming. The held page's only
  reference to the CPU1 handshake is the secondary read of `[0x100002F4]`.
* The page also sets up the SCTLR/MMU/TTBR0 (`0x3F00404A`), page table at
  `0x3F006000` and `0x40000000` handoff (T-334) on core 0; the held core-0
  code never writes [0x100002F4].

### 4.2 UPD first stage

Full-slice CP15 census (`updater_0x000200-0x0A2C00.bin`, raw A32) gives 3 ACTLR
writes and 5 MPIDR reads (U2):

| UPD site | Value | Reachability in slice |
|---|---:|---|
| `0x4000052C` (`0xEE013F30`) | `0x6000` (SMP=0; `0x40000528=E3A03A06`) | helper `0x400004EC`; no direct branch ref (U2) |
| `0x400005CC` (`0xEE013F30`) | `0x6040` (`0x400005C8=E3063040`) | builder `0x400005C4`; no direct branch ref (U2) |
| `0x400006B8` (`0xEE013F30`) | `0x6040` (`0x400006B4=E3063040`) | **reset path** (U1) |

`UPD 0x40000000` (`0xEA0000CE`) branches to reset `0x40000340`; reset reads
MPIDR at `0x40000340`, sets per-core stacks, then calls `0x400006F4`
(`0x40000390=0xEB0000D7`) → `0x400006B4` (`0x400006F4=E3A00001`; `0x400006F8=
EAFFFFED` → `0x400006B4`) → `ACTLR=0x6040`. Only then does it read MPIDR again
at `0x400003C0` (`0xEE100FB0`), test `#3` (`0x400003C4=E3100003`),
`bne 0x400003D0` (`0x400003C8=0x1A000000`), and on the secondary branch poll
`[0x100002F0]` (`0x400003D0=E3A00201`, `0x400003D4=E59012F0`, `bx r1`
`0x400003E8=E12FFF11`). Thus UPD reset also writes `ACTLR=0x6040` on any core
that executes it, before its own MPIDR gate; UPD has no SCU code/symbol.

### 4.3 F86 constraint

F86/F87 are the CPU0 ThreadX snapshots (§3.3): `MPIDR=0x80000000` Aff0=0,
`ACTLR=0x6040`, `SCTLR=0x20C5187D`, `TTBR0=0x3F00404A`, `TTBCR=0x21`. They are
consistent with CPU0 having executed the boot-ROM `0x4EC` / APP reset path and
**cannot** constrain CPU1's per-core ACTLR/SCU state.

**Item 3 conclusion:** PASS (scoped). The complete held boot ROM and UPD first
stage program ACTLR on the core-0/reset paths but contain no SCU programming;
the held CPU1 ACTLR value comes from the APP reset helper on release, not from
boot ROM or the kernel.

---

## 5. Item 4 — verdict and named owner-gated settling probes

### 5.1 What is established and what is missing

**Architectural requirement (ARM DEN0013B, Snoop Control Unit):** for coherency
to be active, all of these must hold: (1) **the SCU is enabled through its
control register** in the private memory region; (2) the core's `ACTLR.SMP=1`;
(3) MMU enabled; (4) Normal Shareable WB-WA attributes. T-416/T-417 confirm (3)
and (4) on both cores: CPU0 descriptors `0x1D406`/edit `0x15406` are Normal
WB-WA shareable; CPU1 kernel descriptors `0x1140E`/`0x1141E` are Normal WB-WA
shareable with TRE=1/writealloc intent. T-418 now statically supports (2) for
CPU1 on the held normal path (`ACTLR=0x6040`) and CPU0 is measured `0x6040`.

**Missing for (1):** no held image programs or reads the SCU control register
(`scu_enable`/`scu_a9_get_base` absent from kernel; no SCU programming in APP,
UPD or the full PA-0 page; no SCU base/constant in `spca6500_internal_map` or
the live L1 map; `0xF1000000` is DPRAM PA `0x3F000000` type 0x0A). The Cortex-A7
SCU is MMIO (private memory region); its enable bit is a software-written
control bit, and no held code performs that write. The `ACTLR.SMP=1` proof is
necessary but **not sufficient** to claim snoop enable; T-417 §3 explicitly
requires positive coherence evidence beyond CPU0-only ACTLR and names a
readable SCU control register proving snoop enable or a live CPU1 visibility
proof.

**Additional live uncertainty:** the camera's CPU1 launch branch is not observed
live. Normal `0x200`/`0x201` uses reset `ACTLR=0x6040`; if the flag
`[0x40E48C0C+0x20] != 0` takes the fastboot restore A/B branch (`0x20B`/`0x208`),
ACTLR is overwritten from the runtime blob (no held creator; T-054), so the
normal-path proof would not apply. The old T-018 claim that `ipc_power`'s
`0x3F004002` write releases CPU1 is **not** used here: `0x3F004000` is the
TTBR0 L1 table base (T-051/T-285), no held consumer proves it releases CPU1, and
its write remains UNKNOWN.

### 5.2 Verdict

**STATICALLY UNDECIDABLE for full SMP-on coherence. Under the revised T-417
design's default-abort go rule (§3/§10), the key-swap route remains
abort-blocked at the scan stage** (the swap is aborted pre-write, INCONCLUSIVE,
not "probably coherent"). The new static CPU1 `ACTLR.SMP=1` path is a real
narrowing of the unknown (previously "CPU1 setup does not establish a write"),
but without SCU enable/snoop proof the go rule's positive-coherence condition
is not satisfied.

### 5.3 Named owner-gated probe options and risk classes

No CPU0 instruction can read CPU1's banked `ACTLR`; a CPU0-only scan cannot
settle it by CP15 alone. Options, in recommended order:

1. **P1 — CPU0 CBAR → SCU Control read-only probe (recommended; Tier 3 live
   read-only, owner go + validation + plan-critic).** A read-only payload on
   CPU0 reads CP15 **CBAR** (`mrc p15, 4, Rt, c15, c0, 0`, opc1=4; the same
   selector as the kernel's suspend-save `0x90013D12`), derives
   `PERIPHBASE[31:13]` if implemented, then reads the SCU register block
   read-only: `+0x00` SCU Control Register (bit 0 SCU enable; also filters/
   standby bits), `+0x04` SCU Configuration, `+0x08` SCU CPU Power Status.
   *Positive outcome:* `SCU_CTRL[0]=1` (and CPU1 present/powered status) proves
   snoop enable; combined with the static CPU1 `ACTLR.SMP=1` path this gives
   the positive coherence evidence T-417 §3 asks for, without needing a CPU1
   agent. *Negative:* bit0=0 or unreadable/bus fault keeps SMP-off/unknown and
   the route aborted.
   *Risk class:* Tier 3 new live read probe (new payload round, owner go). If
   CBAR is unimplemented or the base is unmapped, a read can cause an external
   abort; T-414 F3 records the firmware fatal/spin behaviour there (no
   automatic reset) — a **power cycle recovers**; no write, no flash, no
   address change to any live mapping. Keep the probe read-only and bounded.
2. **P2 — live CPU1 visibility proof (Tier 3, owner go).** Perform a controlled,
   reversible CPU0 store to a named shared Linux lowmem page that is already
   resident/cached on CPU1 (e.g. a benign test span outside the key), then
   observe the new bytes via a CPU1-side read (existing `/etc` verify read path
   or a controlled IPC/verify readback). This proves end-to-end coherency
   regardless of register-level separation. *Risk:* modifies Linux memory and
   races a reader/verify; needs the same design/validation/plan-critic and a
   defined restore; if wrong, memory state can be corrupted (power cycle as
   last resort; no flash). It cannot separate SCU vs ACTLR but directly
   satisfies T-417's "live CPU1 visibility proof" alternative.
3. **P3 — CPU1-executed ACTLR read (not recommended as first; Tier 3 /
   strategy + new path).** Execute `mrc p15, 0, Rt, c1, c0, 1` on CPU1 and
   report the value (plus optionally CBAR/SCU control on that core). This
   requires a CPU1 code-delivery/agent path not held or approved (H12 hook and
   the current payload vehicle run on CPU0), so it needs a design/vehicle
   decision before any run; highest risk and not needed if P1/P2 succeeds.

### 5.4 Single best next experiment

**P1 — the owner-gated, read-only CPU0 CBAR → SCU Control/Configuration/CPU
Power Status read probe** (with the existing live-session approval gates,
card attestation and plan-critic/validator pass). It is the smallest experiment
that can turn the remaining static unknown (SCU enable) into direct positive
evidence and make T-417's SMP-on branch satisfiable; if SCU bit 0 is 0 or the
base is unreadable, the honest abort-blocked conclusion stands and the route
must not proceed.

---

## 6. Pre-handoff self-check

1. **Bytes/operands/ranges.** Every asserted word was read at its exact VA/PA
   offset and size/hash-checked; ranges are end-exclusive; the script fails on
   any byte mismatch; all 34 checks pass and 19/19 mutants bite.
2. **Branch targets/CFG.** Mechanically recomputed: `0x40000000`→`0x40000EC0`;
   `0x40000EF0`→`0x40001180`; `0x40000EF4`→`0x4000147C`; `0x40001480`→
   `0x4000143C`; `0x40000F44`→`0x40000F4C`; `0x40000F48`→`0x40000F7C`;
   boot-ROM `0x290`→`0x2B4`, `0x2A4`→`0x298`, `0x2B4`→`0x4EC`; UPD
   `0x40000000`→`0x40000340`, `0x40000390`→`0x400006F4`, `0x400006F8`→
   `0x400006B4`, `0x400003C8`→`0x400003D0`; APP `0x4000149C`→`0x400014AC`,
   `0x400014E0`→`0x40007E58`, `0x400014FC`→`0x4000826C`,
   `0x400073C0`→`0x400073D8`, `0x400073C4`→`0x40007D80`, `0x4000150C`→
   `0x40001528`, `0x40001554`→`0x400014C0`.
3. **Value/pointer flow and runtime gaps.** Boot-ROM `[0x100002F4]` reads the
   value stored as `0x40000000` by held APP/UPD writers; `0x40000000` is the
   vector `b 0x40000EC0`; reset helper writes `ACTLR=0x6040` and jumps via
   `[0x40000060]=0x4000148C`; `amp_boot_main` jumps to the kernel without
   another ACTLR write on the `0x200/0x201` branch. UNKNOWN gaps kept visible:
   fastboot blob `ACTLR` producer (restore A/B), live CPU1 launch branch
   selection, live SCU enable state, and actual execution of the measured
   static path on the camera.
4. **Alternative interpretation considered.** The fastboot restore A/B branch
   (`mailbox 0x20B/0x208`, reached when `[0x40E48C0C+0x20] != 0` in `F`) would
   replace CPU1's ACTLR with a runtime blob value of UNKNOWN provenance; this
   is why item 2 is PROVISIONAL, not a runtime fact. Also `ipc_power`'s
   `0x3F004002` store is not treated as a release path because `0x3F004000` is
   the TTBR0 L1 table base and no held consumer exists.
5. **Grade/stop fit.** Four hunt items answered with raw-word evidence and
   explicit scope; verdict kept **statically UNDECIDABLE / abort-blocked**, not
   overclaimed as ESTABLISHED. No two-failure stop trigger; no live, build,
   flash or Linear write occurred. Remaining limits: kernel negative census is
   scoped to symbol-delimited Thumb-2 functions (computed/indirect dispatch
   and data excluded); no SCU base is known so an unlabelled MMIO/default SCU
   state is not measured; PA-0 readback composition is from T-334/T-331; no
   CPU1 live state exists in the held captures.
