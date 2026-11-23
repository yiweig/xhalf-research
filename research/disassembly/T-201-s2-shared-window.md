# T-201 — Is S2 (`0x4138E5C4`) inside a peer-mappable physical window?

**Task:** T-201 (Linear `XHF-358`). **Agent:** `disassembly-analyst`. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, `XHF-13`); offline, read-only
static analysis. No device, hardware, network, emulation, firmware execution or writes under
`firmware/`. **The UPD slice was not opened.** T-200's files were not read or written. Nothing here
is promoted — the research lead owns canonical grades.

**Question (one, falsifiable).** T-198 (sealed @ `15a9873`) resolved the `0x401` producer class
**empty in-image**, leaving one cross-core route: could a peer-image writer store to `S2+0x20`
(`S2 = 0x4138E5C4`) **directly** — i.e., is S2's physical page inside a memory window the peer
(Linux CPU1 / its userspace) can map? Resolve:
(a) the APP's MMU picture for the region containing `0x4138E5C4` (descriptor census and attributes);
(b) the kernel's shared-window mappings — do any cover S2's physical pages?
(c) the verdict fork: `PASS-no-shared-mapping` / `PASS-shared-window` / `INCONCLUSIVE`.

---

## 0. Outcome

**(a) PASS (in-image bits) / PROVISIONAL (runtime table). (b) PASS. (c) Verdict: `PASS-shared-window`.**

| Result | Value |
|---|---|
| APP's in-image encoding of VA `0x4138E5C4` | **1 MB identity section `0x41315406`** (VA index `0x413` → PA `0x41300000` + offset); built by the **unreferenced** full-table builder `0x400012D4` → `0x40001240`; the **reachable** reset builder writes only VA `0` and `0x3F000000` |
| APP region attributes | section, `AP[2:0]=0b001` (PL1 RW), `XN=0`, `TEX=101 C=0 B=1 S=1`; `SCTLR.TRE=0`, no `PRRR`/`NMRR` write in-slice ⇒ cacheability **INCONCLUSIVE**, RW at PL1 **PASS** |
| APP effective memory partition (CPU0 boot, `0x4000103C`) | **mem 124 MB, icatmem 896 MB, sharemem 4 MB** (static `.data` defaults `252/256/4` are overwritten before the cmdline is built) |
| Kernel window covering S2 | **`spca6500_amp_map[0]`**: VA `0xA0000000` → **PA `0x40000000`**, length = `icatmem` (**896 MB**; minimum candidate 124 MB), type `0x0B` |
| S2 peer VA | **`0xA138E5C4`** (`0xA0000000 + 0x0138E5C4`), inside `[0xA0000000,0xD8000000)` (and inside the 124 MB minimum window) |
| Kernel attributes of that window | `mem_types[0x0B].prot_sect = 0x2` → section, **`AP=000` (PL1 RW)**, `XN=0`, `TEX=0 C=0 B=0` (strongly ordered) |
| Userspace interface | `/dev/icatmem` mmap (`icatmem_fops` mmap → `0x9001F898`) calls `remap_pfn_range(vma, vm_start, pfn=0x40000, size, prot)` → **PA `0x40000000`**; root-only by devtmpfs default (T-130) |
| Other defined windows | sharemem `0xF1100000` → PA `0x7FC00000..0x80000000` (4 MB) — **no**; mailbox `0xF1000000` → PA `0x3F000000..0x3F010000` — **no**; peripheral `0xF0000000` → PA `0x10000000..0x11000000` — **no**; fastboot `0xF1500000` — **not installed** |
| Held peer code that writes S2 / its peer VA | **0** aligned words in the kernel Image equal `0x4138E5C4` or `0xA138E5C4` (scoped) |
| Fork verdict | **`PASS-shared-window`** — a named cross-core store interface to S2 exists; the T-198 residual stays **INCONCLUSIVE-with-interface** (interface present, no held user) |

**The disposition.** The dispatcher arc does **not** close outright. The Linux kernel maps the entire
iCatos/ThreadX RAM partition at kernel VA `0xA0000000` (static `map_desc`, `icatmem=`-sized) and
exposes the same PA base through `/dev/icatmem`; S2's page is inside both. A peer-image writer *can*
therefore store `S2+0x20` without calling the dispatcher — at kernel VA `0xA138E5C4`, or at a
userspace mapping of PA `0x40000000` plus offset `0x0138E5C4`. No held code does so, so the residual is
a named interface, not a demonstrated producer. This is a **different and stronger** interface than
T-198's named mailbox/doorbell lane: it is a full-RAM mapping, not a data-only frame.

---

## 1. Inputs, tools, provenance

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT` |
| APP size / SHA-256 | 14,910,464 B (`0xE38400`); `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — **re-hashed**; hard exit on mismatch |
| zImage slice | `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin`, 2,084,976 B, SHA-256 `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` — **re-hashed** |
| Decompressed Image | gzip at slice `0x3193`; 3,486,368 B (`0x3532A0`), SHA-256 `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` — decompressed **in memory only**, never committed |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (checked; orientation only — no claim relies on it) |
| Tools | Python **3.14.6**; Capstone **5.0.7** (cross-check of quoted Thumb-2 forms only); `scripts/analysis/xhalf.py` (SHA-256 `b7aa7570390a06a845384fa96434dd9842c91ff5260a0964c15e5eeecc2b0362`); `scripts/disassembly/t130_zimage_common.py` (SHA-256 `2469d81beee319a74d8255d83c557ee1a9a7a25a8fee60b4345b8ada83255a2a`); task script `scripts/disassembly/t201_s2_shared_window.py` |
| Command | `python3 scripts/disassembly/t201_s2_shared_window.py` → **95 PASS, 0 FAIL, exit 0**; two runs byte-identical |
| REA / Ghidra | Not used: the Ghidra provider is unconfigured (T-157/160/164/180/185/186/190). Bounded A32/Thumb-2 decoding with independent raw-word/mask checks and Capstone cross-checks; recorded as the limitation. |
| Cited (validated) context | T-198 @ `15a9873` (the `0x401` producer trace; S2 role); T-197 @ `fa852f9` (`S2+0x20` chain); T-161 @ (F64, `0x5615`/section descriptor forms, `PRRR`/`NMRR` context); T-051/T-052 (`TTBR0=0x3F00404A`, reset path, descriptor bits); T-134 (map_desc field order, `0xF1000000`→PA `0x3F000000`); T-130/T-125 (kernel ipc driver, `/dev/icatmem`, `/dev/sharemem`); T-018 (ATAG/cmdline path); T-169 (zImage decompression precedent); T-196 @ `8920352` (peer local-SGI lane). |

**Address conventions.** APP: `VA = 0x40000000 + slice_offset` (`xhalf.VA_BASE`, **PROVISIONAL**;
physical load address separate). Kernel Image: `VA = 0x90008000 + file_offset` (T-130 §1.3,
re-corroborated by kallsyms `stext = 0x90008000`). Every range is **end-exclusive** `[start,end)`.
`S2 = 0x4138E5C4` is beyond the APP slice end `0x40E38400` (a RAM structure).

---

## 2. Method

* **APP side.** Read every load-bearing word from the hash-pinned slice. Re-derive the MMU builder
  arithmetic independently: the section descriptor is `((0x3F004000 + 4·index) << 18) | 0x15400 | 6`
  in `0x40001240` (which reduces to `(index<<20)|0x15406`, base = VA index), and
  `((0x3F004FFC + 4·r0)<<2)` slot / `(0x400+r0)<<20` base in `0x400013B0`. Decode the descriptor
  bit fields by mask (type, B, C, XN, domain, AP[1:0], AP[2], TEX, S, nG).
* **Kernel side.** Decode the pinned kallsyms (31,617 symbols; positive controls `stext`,
  `iotable_init`, `create_mapping`, `mem_types`, `spca6500_amp_map`, `icatmem_dev_mmap`). Read the
  static `map_desc` arrays, the `__setup` parameter table and its strings, the setup functions and
  `create_mapping`'s section path, the fops tables and the mmap bodies. Recompute the partition
  arithmetic from the APP's block and from the kernel's setup functions; compare.
* **Controls.** Branch targets recomputed and checked against Capstone (`0x9031F396 → 0x9031E648`,
  `0x9001F8A8 → 0x90075EC4`); rotated-immediate decoder controls (`0x15400`, `6`, `0x0B000000`);
  descriptor level-dependence control (`0x3F006401` is an L1 coarse table, not a large page);
  coverage falsification (a `0x50000000`-based window or PA `0x0138E5C4` fails the containment test).
* **What the script proves.** Every word cited below is asserted in the script (raw word or mask
  field), not merely rendered. A green assertion count is not a proof of claims the checks do not
  cover; §7 names those gaps explicitly.

---

## 3. (a) The APP's MMU picture for `0x4138E5C4`

### 3.1 The reachable reset path maps only VA `0` and `0x3F000000`

The chip-rev-gated path `0x40000EF0 → 0x40001180 → 0x400010A0` installs:

| Level | Word | Type | Base | Notes |
|---|---|---|---|---|
| L1 slot `0` | `0x3F006001` | coarse table | `0x3F006000` | level-1 (bits `[1:0]=01` at L1) |
| L2 leaf | `0x00005615` ×16 | 64 KB large page | PA `0` | `XN=0`, `AP=101` (PL1 RO / PL0 no access), `TEX=5 C=0 B=1 S=1` (T-161/T-134) |
| L1 slot `0x3F0` | `0x3F006401` | coarse table | `0x3F006400` | level-1 |
| L2 leaf | `0x3F005415` ×16 | 64 KB large page | PA `0x3F000000` | `XN=0`, `AP=001` (PL1 RW), same memtype bits |

L1 base `0x3F004000`, `TTBR0=0x3F00404A`, `TTBCR=0x21` (N=1), `DACR=1`, `SCTLR=0x20C5187D`
(T-051/T-134). **This path does not encode VA `0x40000000..`.** T-051/T-134's conclusion stands: the
runtime table for every other VA is established by an earlier stage, not by the reachable in-image
builder.

### 3.2 The image's only encoding of the `0x40000000` region: identity sections

The **unreferenced** full-table builder `0x400012D4` (TTBR0 `0x3F00404A`, zero loops, `SCTLR
0x20C5187D` at the end) calls:

1. `0x40002B0C` — `(u8[0x10015872] & 0x1F) << 6` = the DRAM/partition size in MB (runtime strap);
2. `0x40001240` — writes L1 `[0x400 .. 0x400+N-1]` with
   `desc = ((slot)<<18) | 0x15400 | 6 = (index<<20) | 0x15406`.

For index `0x413` (VA `0x41300000`): slot address `0x3F004000 + 4·0x413 = 0x3F00504C`;
`desc = 0x41315406`. **Base field `0x413` = VA index ⇒ VA `0x4138E5C4` → PA `0x4138E5C4`.**
`0x40001240` is the *only* site in the 14.9 MB slice that ORs the section attribute `0x15400`
(whole-slice scan of A32 `ORR #imm` decoded; exactly one hit, `0x4000126C`).

The same builder also writes the hand-coded peripheral words `0x10010417..0x10410417` (VA
`0x10000000..0x104FFFFF`): base bits `[31:20]` are identity, but **bits `[1:0]=0b11` are not a valid
ARMv7 section encoding** (at L1 that is a deprecated fine page table) — a dead-template defect that
does not affect the generated `0x15406` RAM sections (bits `[1:0]=0b10`).

The layout is otherwise **coherent and self-consistent**. The trailing zero loop of `0x40001240`
(`0x40001280..0x400012A0`) runs from index `0x400+N` to `0x7FF` (the top of the 2 GB TTBR0 range;
the script asserts the pool end `0x3F005FFC` = index `0x7FF`). With `N = 896` (the effective `icatmem`),
the identity span is exactly `0x400..0x77F` (VA `0x40000000..0x77FFFFFF`, the iCatos 896 MB) and the
zero span is exactly `0x780..0x7FF` (the Linux/sharemem VA range) — the builder maps the iCatos
partition identity and clears the rest. It is **unreferenced in-slice** (T-051/T-134), so it is the
image's intent encoding rather than the runtime table, but unlike a broken template it is internally
consistent with the effective partition.

### 3.3 Descriptor census table (APP)

| VA region | Descriptor / form | PA | AP | XN | TEX/C/B/S | Source |
|---|---|---|---|---|---|---|
| `0x00000000..0x0000FFFF` | L2 64 KB large page `0x00005615` | `0` | `101` (PL1 RO) | 0 | 5/0/1/1 | `0x400010A4`, `0x400010E4` |
| `0x3F000000..0x3F00FFFF` | L2 64 KB large page `0x3F005415` | `0x3F000000` | `001` (PL1 RW) | 0 | 5/0/1/1 | `0x4000113C`, `0x40001124` |
| `0x10000000..0x104FFFFF` | intended peripheral section words `0x10010417..0x10410417` — **bits[1:0]=0b11 (at L1 a deprecated fine page table, not a section)** | identity | n/a | n/a | n/a | `0x40001314..0x40001334` (dead-template defect) |
| `0x40000000..0x40000000+N·1MB` | L1 sections `(index<<20)\|0x15406` | identity | `001` (PL1 RW) | 0 | 5/0/1/1 | `0x40001240` (dead builder) |
| **`0x41300000..0x413FFFFF`** | **`0x41315406`** | **`0x41300000`** | **`001` (PL1 RW)** | **0** | **5/0/1/1** | **S2's section** |
| `0x78000000..0x80000000` (effective) | L1 sections `(index<<20)\|0x1D406` (0x780..0x7FB) and `\|0x15406` (0x7FC..0x7FF) | identity | `101` (PL1 RO) / `001` (RW) | 0 | 5/0/1/1 | `0x400013B0` (statically reached) |

Cacheability note (T-051 A3, re-cited): `SCTLR.TRE=0` and `TEX[2]=1` route the memory type through
`PRRR`/`NMRR`, which neither image programs in-slice. The **address and AP bits are PASS**; the
Normal-vs-Device memory type is **INCONCLUSIVE**.

### 3.4 The identity convention is independently corroborated (statically reached builder)

`0x400013B0` is the sibling section writer, called from a live init/control function
(`0x40003200`, itself called from `0x400080D4`/`0x40008414`) at `0x40003044`, `0x40003330` and
`0x40003344`. It writes L1 `[0x400+r0 .. 0x400+r0+r1-1]` with `desc = ((0x400+r0+i)<<20) | r2` —
the **same `index<<20` identity base**. Its callers load the partition fields:

```
0x40003324  ldr r1,[r4]        ; field0
0x40003328  ldr r0,[r4,#4]     ; field1
0x4000332C  ldr r2,=0x1D406    ; Linux window: RO
0x40003330  bl  0x400013B0
0x40003338  ldm r4,{r0,r1}     ; field0, field1
0x4000333C  add r0,r0,r1       ; field0+field1
0x40003340  ldr r1,[r4,#8]     ; field2 (sharemem)
0x40003344  bl  0x400013B0     ; sharemem window: RW (0x15406)
```

The APP's own command block is computed as
`((field0 + field1) << 20) + 0x40000000 + 0x4000` (`0x400014C0..0x400014D0`) — i.e. the APP treats
the region above `iCatos + Linux` as sharemem and maps it identity at VA `0x7FC00000`. This proves
the **identity convention for the adjacent region** and the **partition arithmetic** from the APP
side, independently of the kernel.

### 3.5 Effective vs static partition values

| Field | Static file value at `0x40D5DC40` | CPU0 boot override (`0x4000103C`) |
|---|---:|---:|
| field0 (`mem=`) | 252 MB | **124 MB** (`0x7C`) |
| field1 (`icatmem=`) | 256 MB | **896 MB** (`0x380`) |
| field2 (`sharemem=`) | 4 MB | **4 MB** |

`0x4000103C` (called from the CPU0 boot path at `0x4000102C`, after the MIDR gate; T-018) calls the
three setters `0x40002B24/54/84` with `0x7C/0x380/4`, overwriting the static defaults **before**
`amp_boot_main` builds the Linux cmdline (`0x4000156C/74`). The cmdline shim
`0x400015E4 → 0x40007240 → vsnprintf` puts them in `mem=%dM icatmem=%dM sharemem=%dM` order. The
runtime cmdline is therefore `mem=124M icatmem=896M sharemem=4M` (sum 1024 MB = 1 GB DRAM).

**The cmdline reaches the kernel.** The ATAG list (`ATAG_CORE 0x54410001`, `ATAG_CMDLINE 0x54410009`)
is built at `[0x40E37C5C]+0x1000000`; at the kernel jump `0x40001758 blx r6` the ABI registers are
`r0=0`, `r1=machine type 0xD0B` (`[area+0x40]`), `r2=ATAG start` (`[area+0x44]`) — so the kernel
parses the `mem=124M icatmem=896M sharemem=4M` string (T-018 path, re-checked at the ABI registers).

**Robustness:** the cmdline order fixes field0=`mem`, field1=`icatmem`; but the coverage verdict is
insensitive to which of the two is iCatos, because the *smaller* candidate (124 MB) still exceeds S2's
19.56 MB offset. The sharemem base depends only on the sum (124+896 = 1020 MB → index `0x7FC`).

---

## 4. (b) The kernel's window census

### 4.1 `spca6500_amp_map` (3 × `map_desc` at `0x9033CD6C`)

| # | virtual | pfn (static) | length (static) | type | Installed by | Effective mapping |
|---:|---:|---:|---:|---:|---|---|
| 0 | `0xA0000000` | `0x00040000` (PA `0x40000000`) | 0 | `0x0B` | `icatos_memsize_setup` (`0x9031F374`, `__setup("icatmem=")`) | **VA `0xA0000000` → PA `0x40000000`, length = `icatmem` (896 MB; min 124 MB)** |
| 1 | `0xF1100000` | 0 | 0 | `0x0A` | `share_memsize_setup` (`0x9031F430`, `__setup("sharemem=")`) | VA `0xF1100000` → PA `0x40000000+icatmem+mem` = **`0x7FC00000`**, length = 4 MB |
| 2 | `0xF1500000` | 0 | `0x01000000` | `0x0A` | `fastboot_memory_base_setup` (`0x9031F3B0`, `__setup("fastbootmem=")`) | **not installed**: the shipped cmdline has no `fastbootmem=` |

`icatos_memsize_setup`: `sscanf(arg,"%dM",&v); v<<=20; spca6500_icatos_memory_size=v;
entry0.length=v; iotable_init(entry0,1)`.
`share_memsize_setup`: `entry1.pfn=(icatos_get()+linux_get()+0x40000000)>>12; entry1.length=v;
iotable_init(entry1,1)`. The three `__setup` handlers run in **cmdline order** (the format puts
`mem=` before `icatmem=` before `sharemem=`), so the sharemem handler sees both sizes.

### 4.2 `spca6500_internal_map` (2 × `map_desc` at `0x9032C304`)

| # | virtual | pfn | PA | length | type |
|---:|---:|---:|---:|---:|---:|
| 0 | `0xF0000000` | `0x00010000` | `0x10000000` | 16 MB | 0 (`MT_DEVICE`) |
| 1 | `0xF1000000` | `0x0003F000` | `0x3F000000` | 64 KB | `0x0A` |

Installed by `spca6500_map_io` (`0x9031F2F8`) → `iotable_init(...,2)` (T-134 validated the alias).

### 4.3 Attributes and `create_mapping`

`mem_types` at `0x9033C95C` (16 × 0x14: `prot_pte, prot_pte_s2, prot_l1, prot_sect, domain`):

| type | prot_pte | prot_l1 | prot_sect | domain |
|---:|---:|---:|---:|---:|
| `0x0A` | `0x243` | 1 | `0x402` | 0 |
| `0x0B` | 0 | 0 | **`0x2`** | 0 |

`create_mapping` (`0x9031E3BC`) chooses the section path when `prot_sect != 0` and writes
`phys | prot_sect` (`0x9031E526 ldr r2,[mem_type,#0xc]`; `0x9031E52E str r2,[r1],#4`). For the iCatos
window the descriptor is **`0x40000002`**: section, `AP[2:0]=000` (**PL1 RW**, PL0 no access),
`TEX=0 C=0 B=0` (**strongly ordered**), `XN=0`. For the sharemem window it is `phys | 0x402`
(`AP=001`, PL1 RW).

The iCatos window VA range (`0xA0000000..0xD8000000` for 896 MB) lies **below** `vmalloc_min`
(`0xEF800000`, static default at `0x9032C260`), so it is a dedicated static-mapping range, not a
vmalloc collision. `create_mapping`'s `high_memory` warning path (`0x9031E3F0..0x9031E414`) is a
printk, not a rejection; for `0xA138E5C4` it is skipped.

### 4.4 `/dev/icatmem` and `/dev/sharemem`

`ipc_drv_init` (`0x9001FE24`, `__initcall_ipc_drv_init6`) registers the devices. `icatmem_fops`
(`0x9033DA64`): ioctl `0x90020061`, **mmap `0x9001F899`** (`icatmem_dev_mmap`), open/release
`0x9001F631/635`. The mmap body:

```
0x9001F898  push {r0,r1,r4,lr}
0x9001F89A  mov  r0,r1            ; vma
0x9001F89C  ldr  r2,[r0,#0x24]    ; vm_page_prot (offset control: dma_common_mmap bics [vma+0x24])
0x9001F89E  ldm  r1,{r1,r3}       ; vm_start, vm_end
0x9001F8A2  subs r3,r3,r1         ; size
0x9001F8A4  mov.w r2,#0x40000     ; pfn = PA 0x40000000
0x9001F8A8  bl   remap_pfn_range
```

The fops ioctl `0x8207` (`icatmem_ioctl`, `0x90020060`) returns the icatos size, giving userspace the
length to map. The node is created by `device_create` with no driver mode; the devtmpfs default is
0600 root (T-130 §6.2; runtime policy is a userspace fact). `sharemem_fops` (`0x9033DB4C`) instead
maps the sharemem window (`0x9001F828` computes `0x40000000+icatos+linux`).

### 4.5 Coverage comparison

| Window | VA range | PA range | Covers S2 (`0x4138E5C4`)? |
|---|---|---|---|
| **iCatos AMP** (`amp_map[0]`, type `0x0B`) | `0xA0000000..0xD8000000` | **`0x40000000..0x78000000`** (896 MB) | **YES** — S2 PA → kernel VA `0xA138E5C4` |
| iCatos (minimum role-split) | `0xA0000000..0xA7C00000` | `0x40000000..0x47C00000` (124 MB) | **YES** — `0x4138E5C4` < `0x47C00000` |
| sharemem (`amp_map[1]`, `0x0A`) | `0xF1100000..0xF1500000` | `0x7FC00000..0x80000000` (4 MB) | no (PA base above S2) |
| mailbox (`internal_map[1]`) | `0xF1000000..0xF100FFFF` | `0x3F000000..0x3F010000` | no (PA base below S2) |
| peripheral (`internal_map[0]`) | `0xF0000000..0xF1000000` | `0x10000000..0x11000000` | no |
| fastboot (`amp_map[2]`) | `0xF1500000` (if installed) | runtime parameter, 16 MB | not installed on the shipped cmdline |
| userspace `/dev/icatmem` | user-chosen | **from PA `0x40000000`**, user length | **YES** at mapping offset `0x0138E5C4` |

---

## 5. Claim index

| ID | Claim | Verdict |
|---|---|---|
| **T201-C0** | Provenance: APP/zImage/Image hashes, index hash, decompression, determinism, exit status | **PASS** |
| **T201-C1** | APP partition block: static `{252,256,4}` MB, overwritten on CPU0 boot by `{124,896,4}` MB (`0x4000103C` → setters `0x40002B24/54/84`); cmdline order `mem/icatmem/sharemem` | **PASS** |
| **T201-C2** | APP descriptor census: the reachable reset builder maps only VA 0/`0x3F000000`; the image's only `0x40000000`-region encoding is the identity sections `0x41315406` (`AP=001`, `XN=0`, `TEX5/C0/B1/S1`) from the unreferenced full builder; its N=896 span (`0x400..0x77F` identity, `0x780..0x7FF` zero) matches the effective partition; S2 VA → PA `0x4138E5C4` | **PASS (bits) / PROVISIONAL (runtime table)** |
| **T201-C3** | Identity/partition corroboration from the statically reached sibling writer: `desc=(index<<20)\|attr`; APP computes sharemem at `0x7FC00000` from the `mem+icatmem` sum | **PASS** |
| **T201-C4** | Kernel window census: `spca6500_amp_map` (3), `spca6500_internal_map` (2), `__setup` handlers, `mem_types[0x0A/0x0B]`, `create_mapping` section path, `vmalloc_min` | **PASS** |
| **T201-C5** | Coverage: iCatos window PA `0x40000000..` (≥124 MB) covers S2; peer VA `0xA138E5C4`; kernel descriptor `0x40000002` is PL1 RW | **PASS** (conditional on identity, T201-C2) |
| **T201-C6** | `/dev/icatmem` mmap: fops slot, `remap_pfn_range(pfn=0x40000)`, `vm_page_prot` offset, root-only default | **PASS (interface) / runtime permissions** |
| **T201-C7** | Other windows do not cover S2; no held-image reference to S2 / `0xA138E5C4`; no `fastbootmem=` on the shipped cmdline | **PASS (scoped)** |
| **T201-C8** | Fork verdict **`PASS-shared-window`**; residual = interface present, no held user | **PASS (verdict applied)** |

---

## 6. (c) Verdict

**`PASS-shared-window`.**

* **The window:** `spca6500_amp_map[0]` — kernel VA `0xA0000000`, PA **`0x40000000`**, length =
  `icatmem` (896 MB in the effective partition; at least 124 MB under either role assignment),
  type `0x0B`, installed at boot by `icatos_memsize_setup` from the APP's `icatmem=` cmdline.
* **S2's peer address:** `0xA0000000 + (0x4138E5C4 − 0x40000000) = 0xA138E5C4`, inside
  `[0xA0000000,0xD8000000)` and inside the 124 MB minimum window `[0xA0000000,0xA7C00000)`.
* **Second interface:** `/dev/icatmem` mmap remaps from PA `0x40000000` (pfn `0x40000`) for a
  user-chosen length; S2 is at mapping offset `0x0138E5C4`. Root-only by devtmpfs default; the
  kernel mapping itself is the load-bearing interface.
* **Consequence for T-198:** the dispatcher arc does **not** close outright. A peer writer can store
  `S2+0x20` without calling `0x4038DDB0`, so the residual is **INCONCLUSIVE-with-interface** — the
  interface is named and reachable, but **no held code writes S2** (0 aligned words in the kernel
  reference S2 or `0xA138E5C4`), and the APP's designed peer lanes remain the `0x3F00x000` mailboxes
  and the `0x7FC0x000` sharemem window, not the iCatos RAM mapping.

**Why this is not `PASS-no-shared-mapping`:** the kernel deliberately maps the entire iCatos/ThreadX
partition, not just the 64 KB mailbox page. The address is inside that mapping, and the APP's own
image encodes the same identity VA→PA. The unheld-image residual therefore has a concrete memory
interface; what is missing is a **user** of it, not the mapping.

---

## 7. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | The reachable APP builder does not encode VA `0x40000000` | `0x400010A0` extent; its two L1 stores | an earlier-stage table (the actual runtime content is not in the artifact) |
| N2 | The only in-image `0x40000000`-region encoding is the identity `(index<<20)\|0x15406` writer | whole 14.9 MB slice; A32 `ORR #0x15400` scan (1 hit) | an unrecognised descriptor-write form; runtime-patched code |
| N3 | S2 VA → PA `0x4138E5C4` (identity) | in-image descriptor + statically reached sibling writer + peer partition + DMA-bic convention | a non-identity earlier-stage table (falsifier: read L1 `0x413` at runtime) |
| N4 | The kernel static `map_desc` arrays place the iCatos window at PA `0x40000000` | `spca6500_amp_map`, `spca6500_internal_map`; whole Image for the arrays | `dma_contiguous_remap` (dynamic CMA array); other drivers' `ioremap`/`vmalloc` (no static PA `0x40000000` reference found) |
| N5 | No held kernel code references S2 or `0xA138E5C4` | aligned 32-bit words over the 3.49 MB Image | a computed offset (`base + field`) cannot be excluded by a constant scan |
| N6 | The sharemem/mailbox/peripheral/fastboot windows do not cover S2 | the three static arrays and the shipped cmdline | runtime-rebuilt mappings; `fastbootmem=` if supplied by a different boot path |
| N7 | The userspace path is named, not proven reachable | fops + mmap code + initcall | device-node mode/policy (devtmpfs default 0600 root), SELinux/`/dev` overrides (rootfs, not in the zImage) |

**Additional blind spots:** the runtime page tables of both cores (the APP's L1 `0x413` and the
kernel's post-boot tables) are runtime facts; cache coherency of a peer write to a page the APP may
map Normal-cacheable is unproven (the kernel window is strongly ordered); DMA and other bus masters
are out of scope; the peer's internal ThreadX handler for any such write is a ThreadX-side question.

---

## 8. Alternatives considered

| Alternative | Assessment |
|---|---|
| **"S2 is in Linux's linear map, not a special window."** | Possible only if `PHYS_OFFSET = 0x40000000`; the vendor's partition arithmetic (`icatmem`/`mem` from PA `0x40000000`) and the kernel's `mem=` bank make the linear map start at `0x40000000+icatmem` (`0x78000000` under 896/124). Either way S2 is covered; the iCatos `map_desc` is the *direct* window. **Not needed, not excluded.** |
| **"The iCatos window is a debug map nothing uses."** | True of the held code (0 references), but it is a static boot mapping and the `/dev/icatmem` mmap exists. "Unused by held code" ≠ "not mappable". |
| **"The effective partition is 252/256/4 (the static block)."** | Refuted for the shipped path: `0x4000103C` on CPU0 overwrites the block with 124/896/4 before `amp_boot_main` builds the cmdline. Both partitions cover S2, so the verdict is insensitive. |
| **"S2's PA is `0x0138E5C4` (image at PA 0)."** | The image's own identity descriptors, the peer's iCatos partition at PA `0x40000000`, and the DMA `bic #0x40000000` all point to identity. The alternative is the named falsifier, not the supported reading. |
| **"The dispatcher arc closes because no `0x401` producer exists."** | T-198's producer result stands, but the *memory* route is independent of the producer: a peer can store the slot directly. The arc closes outright only if no peer-mappable window covers S2 — which is false here. |
| **"The sharemem window (`0xF1100000`) is the only peer window."** | It is one window; it does not cover S2. The iCatos window is a separate, larger mapping and *does* cover S2. |

---

## 9. Single best next experiment

**Question:** does any *held* Linux-side code actually use the `/dev/icatmem` / iCatos window to write
ThreadX structures — i.e., is the named interface exercised, or merely present?

**Method (static, bounded, separate approval):** decompress the approved SquashFS rootfs (the
T-125/T-130 slice; extraction approval required, as for T-169) and census userspace for
`/dev/icatmem`, `icatmem`, ioctl `0x8207`, `ipcIcatmemMap`, and any constant `0x4138E5C4` /
`0x138E5C4`; then check the kernel's `/dev/icatmem` consumers. Expected: no writer derives S2 from the
window; the interface is present but unused. If a consumer is found, name its offset arithmetic and
promote the residual from "interface" to "named user". **Stop condition:** a writer that reaches
offset `0x0138E5C4` (PASS-user), or a completed census with none (PASS-interface-only, residual
necessarily INCONCLUSIVE for unheld/dynamic code).

**Alternative to settle identity (owner-gated, hardware):** read ThreadX `L1[0x413]` (or the APP's
physical load address) at runtime. That converts T201-C2's PROVISIONAL runtime qualifier to CONFIRMED;
it is a device step and out of this task's scope.

---

## 10. Reproduction

```sh
python3 scripts/disassembly/t201_s2_shared_window.py            # 95 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t201_s2_shared_window.py -v         # per-claim evidence
python3 scripts/disassembly/t201_s2_shared_window.py --json     # machine-readable check list
```

The script re-hashes the APP slice, the function index, the zImage and the decompressed Image before
the first query; it decompresses the Image **in memory only**, writes nothing, exits **2** on any
artifact/hash/tool failure and **1** on any failed assertion. Two runs are byte-identical.

**Script SHA-256:** `d645b436d13c74862596e0bc063899b8d60b4d17ae89ae1d782bddf24b627af8`
(re-check with `shasum -a 256 scripts/disassembly/t201_s2_shared_window.py`).

---

## 11. Explicit non-claims

This report does not establish: that any peer code executes a write to S2; that the runtime ThreadX
L1 table on silicon equals the in-image builder's output; that the effective cmdline reaches Linux on
a device; that the kernel's mappings are installed on a running system (they are static code/data
facts); that `/dev/icatmem` is reachable from a non-root process; that a peer write would be cache-
coherent with the APP's view; or anything about the UPD slice, DMA masters or the actual mappings at
runtime. No canonical grade is changed here — the lead promotes after independent validation.

---

## 12. Validator focus

1. Re-derive `0x41315406` from `0x40001240` (slot `0x3F004000+4·0x413`, `(slot<<18)|0x15406`) and
   confirm the base field equals the VA index.
2. Confirm the reachable reset path (`0x40000EF0 → 0x40001180 → 0x400010A0`) writes only L1 `0` and
   L1 `0x3F0`; confirm the full builder `0x400012D4` is unreferenced in-slice (T-051/T-134).
3. Re-read the partition block `0x40D5DC40` (static `252/256/4`) and the CPU0 boot override
   `0x4000103C` (`124/896/4` via setters `0x40002B24/54/84`); confirm the cmdline vararg order.
4. Re-derive `spca6500_amp_map[0] = {0xA0000000, 0x00040000, 0, 0x0B}`, `icatos_memsize_setup`'s
   `entry0.length=icatmem` and `iotable_init(entry0,1)`; confirm `mem_types[0x0B].prot_sect=2`
   (AP=000, PL1 RW) and `create_mapping`'s section store.
5. Confirm S2 `0x4138E5C4` lies in `[0x40000000,0x40000000+0x38000000)` and at kernel VA
   `0xA138E5C4`; re-run the falsification controls (PA `0x0138E5C4`, base `0x50000000`).
6. Re-read `icatmem_fops` mmap `0x9001F899`, the `pfn=0x40000` constant and the
   `remap_pfn_range` call; confirm `[vma+0x24]` is `vm_page_prot` from `dma_common_mmap`.
7. Check the scoping of §7: the runtime table, coherency, userspace permissions and computed-offset
   blind spots are not claimed.
