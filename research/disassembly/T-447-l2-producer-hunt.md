# T-447 — the offline identity route: decompress the held-compressed Linux parts and hunt the `0xF0000015` producer

**Task:** XHF-693 (`T-447`), the sitting-2 offline identity pass. **Date:** 2026-12-16.
**Owner:** disassembly-analyst. **Mode:** static, offline, read-only. No camera, no USB,
no payload, no live work, no Linear writes. `firmware/original/` and
`firmware/extracted/` were opened read-only and not modified; nothing was executed.

**Question (falsifiable):** is the L2 wire word `0xF0000015` — its producer and its
input route — in the decompressed held parts (the zImage kernel and the SquashFS
rootfs contents)? If yes, trace the input and say whether the film lever resolves to
L2 or SNAP2; if no, close the offline route honestly and name the remaining path.

**Verdict: NOT FOUND — the offline route is closed (scoped negative).** After
decompressing both held parts and searching the kernel Image (3,486,368 B) and all
594 rootfs files (22.58 MB of contents), there is **no `0xF0000015` literal, no
`MOVW`/`MOVT` construction of it, no textual form, and no key/GPIO/lever agent or
UI-bound IPC relay that produces it**. Every byte hit is an instruction-boundary
overlap or a data-table/WiFi-blob coincidence (§2–§3). The L2-vs-SNAP2 identity
therefore remains **UNKNOWN**; T-379's conditional fix is still unbuilt and its
build gate stays closed. The remaining discriminator is a new **UI-queue live design**
(§8), not designed here.

---

## 1. Provenance, decompression and reproduction

**Inputs (hash-verified in-script before any decompression; mismatch exits 2 / BLOCKED):**

| Artifact | Size | SHA-256 | Range / check |
|---|---:|---|---|
| Stock container `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 B | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | re-hashed; both slices equal their exact container ranges |
| zImage slice `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin` | 2,084,976 B | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` | container `[0x082C3D20,0x084C0D90)`; magic `0x016F2818`, end `0x001FD070` |
| SquashFS slice `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin` | 9,497,344 B | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` | container `[0x086C3D20,0x08FD2820)`; SquashFS 4.0, gzip (id 1), 128 KiB blocks, 858 inodes, 28 fragments, `bytes_used = 0x90EB00` |

**Decompressed artifacts (temp-only copies; never in `firmware/extracted/` or the repo; `git status` clean of bytes):**

| Artifact | Size | SHA-256 | Notes |
|---|---:|---|---|
| Kernel `Image` (gzip stream at zImage `+0x3193`, 57 trailing bytes) | 3,486,368 B | `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` | matches T-130's decompressed Image; provisional base `0x90008000` (T-130) |
| Unpacked rootfs tree (`unsquashfs 4.7.5 -no-xattrs -no-progress`) | 594 files, 72 dirs, 192 symlinks; 22,584,848 content bytes | tree digest `573cdfb77f1ab4d542fb80cc8d3e4c689cd69790a883badcb913631a6a7e10bb` over 784 entries | matches `research/extracted/T-405-rootfs-manifest.json` |
| `usr/sbin/AbilityWiFi` (component check) | 1,718,936 B | `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` | matches T-405 |
| `etc/.bpub.pem` (component check) | 451 B | `515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22` | matches T-405 |

Copies were written only to `/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/t447/`
(the pre-approved temp directory; the script enforces that any `--temp-dir` resolves
inside `<tempfile.gettempdir()>/opencode`). No target file was executed.

**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t447_l2_producer_hunt.py --check`
→ **34 PASS, 0 FAIL** (exit 0). The script is deterministic, hash-gated, and re-derives
every count and section classification cited below. All ranges are `[start, end)`.

---

## 2. Search evidence — the `0xF0000015` literal in the decompressed kernel

Search pattern: little-endian `15 00 00 F0` and big-endian `F0 00 00 15` over the whole
3,486,368-byte Image.

| Occurrence | File offset | VA (provisional) | Raw bytes around it | What it is |
|---|---:|---:|---|---|
| 1 | `0x19d2e` | `0x90021d2e` | `6f f0 15 00` @`0x19d2c` (mvn r0,#0x15) + `00 f0 63 bf` @`0x19d30` (b.w) | boundary overlap: `15 00` = imm16 of `mvn r0,#0x15`; `00 f0` = first halfword of the next 32-bit branch |
| 2 | `0x79b24` | `0x90081b24` | `6f f0 15 00` @`0x79b22` + `00 f0 17 bc` @`0x79b26` | same overlap |
| 3 | `0xcb15c` | `0x900d315c` | `6f f0 15 00` @`0xcb15a` + `00 f0 ab bd` @`0xcb15e` | same overlap |

- **Big-endian occurrences: 0.** **Aligned data literals: 0.** The three LE hits are not
  data words: Thumb-2 `F06F 0015` is `mvn r0, #0x15` (return `-0x16` = -22, `EINVAL`),
  and byte offsets +2..+3 are the first halfword `0xF000` of the following 32-bit branch.
  No instruction/data word in the Image actually equals `0xF0000015`.
- **Computation check (no direct construction):**
  - Thumb-2 `MOVW`/`MOVT` half-immediates for `0x0015` and `0xF000` (all four forms,
    any Rd): **0 occurrences** in kernel and rootfs.
  - ARM `MOVW #0x0015` + `MOVT #0xF000` pair (same Rd, within 64 bytes; both orderings,
    all cond/Rd): **0 pairs** anywhere (the raw 4-byte ARM pattern occurs in data/other
    instructions, but no pair exists).
  - No literal-pool word exists (§2 first point), and no single-instruction encoding can
    hold `0xF0000015`.
  - Textual forms `f0000015` / `F0000015` / `0xF0000015` / `0XF0000015` / decimal
    `4026531861`: **0 hits** in kernel or rootfs.
- **Kernel agent strings:** no `lever`, `silego`, `focusring`, `viewsnap`, `uimode`,
  `provia`, `msg_key`, `snaponehold` tokens (case-insensitive). The ampIpc/ampgpio
  landmark strings are present (confirming the T-130 kernel identity).

**Kernel direct ampIpc client census** (Thumb `BL` decoder validated against T-130's
`thumb_bl_target`; all file offsets):

| Target | Sites | Classes (resolved from nearby strings/symbols) |
|---|---:|---|
| `ampIpcMsgSend` `0x16eb8` | **15** — `0x17b46` (ioctl 0x8201), `0x1824e`, `0x1837c`, `0x1855c`, `0x1858e`, `0x18c64`, `0x1456ac`, `0x14570e`, `0x1459ac`, `0x1459f0`, `0x145a5c`, `0x145aae`, `0x145bb0`, `0x145e0e`, `0x20f8e4` | ampfs kernel client ops 11/12, ampgpio pin config, icatchtek NAND, PM/suspend path |
| `ampIpcInquiryReq` `0x175ac` | **7** — `0xb7d8` (AMP_POWER / `spca6500_power_off`), `0x17a7e` (ioctl 0x8200), `0x181bc` (`ampfs`), `0x18c42` (`ampgpio`), `0x145758` (NAND init), `0x317a9e` (`ampIpc` init), `0x317cb2` (`ampgpio` init) | named-service inquiries |
| control send `0x16fb8` | **2** — `0x175f2` (inquiry request), `0x17c48` (ioctl handler) | control channel `0xFFFF` |
| `queue_req` `0x16c18` | **1** — `0x16ee2` (inside `ampIpcMsgSend`) | queue helper |

The ampIpc ABI is T-130's: a **handle + 8-bit msg-id + fixed 0x70-byte request/reply**
over the mailbox at `0xF1002000` + SGI 14 to CPU0. There is **no UI/event/input service**
among its clients or the 31-name registry; no driver maps a GPIO line or interrupt to a
UI message word. The kernel's only GPIO-related drivers are `spca6500_fm_gpio` /
`ampgpio` (pin-mux, pin-status and `/dev/gpioctl0` configuration) — no Silego driver, no
`gpio-keys`/input hardware driver.

---

## 3. Search evidence — `0xF0000015` in the SquashFS rootfs contents

All 594 regular files were searched as raw bytes. **LE occurrences: 28, in 9 files.**
Every one was mapped to its ELF section (ar members parsed for `.a` archives):

| File | Offsets | Section | Classification |
|---|---|---|---|
| `lib/libc.so.0`, `lib/libuClibc-0.9.33.2.so` | `0x5a91` (each) | `.dynsym` | data |
| `lib/libpthread-0.9.33.2.so` | `0xeb1` | `.dynsym` | data |
| `usr/lib/libulockmgr.so.1.0.1` | `0x759` | `.rel.plt` | data |
| `usr/lib/libnl-xfrm-3.so.200.26.0` | `0xeed` | `.dynsym` | data |
| `usr/lib/libbsa.a` (member `bsa_sec_api.o`) | `0xb6772` | `.debug_info` | data |
| `usr/lib/libabbsa.a` (members `app_xml_param.o`, `/0`, `/51`) | `0x2aa9c`, `0x6fbdc`, `0x961c9`, `0x96673` | `.debug_info` / `.debug_loc` | data |
| `lib/libstdc++.so.6.0.19` | 17 hits: `0x680d9, 0x684d5, 0x6b8d1, 0x6be6d, 0x6bf59, 0x6c045, 0x6c131, 0x724e9, 0x72b4d, 0x7bbf9, 0x7cf89, 0x7d529, 0x7d615, 0x7d701, 0x7d7ed, 0x885c5, 0x88ec9` | `.text` (all) | unaligned (`off%4==1`) overlap: tail bytes `15 00 00` of a 4-byte table/pool word (`0x1590`/`0x1504`/`0x1514`) plus the low byte `0xF0` of the next word; not an instruction immediate or literal |
| `lib/modules/3.18.11/kernel/drivers/net/wireless/bcmdhd/bcmdhd.ko` | `0x4cfa6` | `.text` | Thumb-2 `mvn r0,#0x15` (`6f f0 15 00` @`0x4cfa4`) + next branch `00 f0 36 bd`; instruction-boundary overlap |

**BE occurrence: 1** — `bin/bsa_app/BCM4345C5_003.006.006.1101.1184.hcd` offset `0x88c4`,
a non-ELF Bluetooth firmware blob (data coincidence, not ARM code).

**Rootfs agent/IPC inventory (contents, not just the T-385 listing):**

- Token census over all rootfs contents: no `silego`, `focusring`, `viewsnap`,
  `uimode`, `provia`, `msg_key`, `snaponehold`; the single `lever` substring is inside
  `BTM_BleVerifySignature` in `bin/bsa_app/bsa_server` (not the film lever).
- `/dev/ipc_send` appears only in `lib/libipc_core.so`. `liblnxipc.so.1.0.0`
  (`lnxipcm`/`test_liblnxipc`) is Linux-local **System V message queues**
  (`msgget`/`msgsnd`), not the cross-core mailbox.
- ELF users of `libipc_core` / `libdualosipc` are the expected 8:
  `usr/sbin/ampmount`, `usr/sbin/ampfsd` (AMPFS), `usr/sbin/AbilityWiFi` (WiFi/BT
  companion; HCE WiFi command protocol), `usr/bin/systemipcd` and `usr/sbin/algd`
  (servers for ThreadX callbacks), `usr/local/bin/test_libdualosipc`,
  `usr/lib/libdualosipc.so.1.0.0`, and `usr/bin/gpio_int_test` (a `/dev/gpioctl0`
  pin-test binary; no UI message). None contains `0xF0000015` or a lever/GPIO input
  relay to the service-1 UI queue.
- GPIO-related rootfs content is pin export/config/debug tooling
  (`etc/init.d/gpio_export.sh`, `sbin/gpio_operate.sh`, `lib/libicatgpio`,
  `usr/bin/hello_gpio.py`); no daemon monitors a physical lever or posts a UI word.
- No compressed/archive content is hidden in the tree (all regular files were searched
  raw; the tree digest matches T-405's manifest).

**Result:** no producer, relay, or lever/GPIO/key agent in the decompressed rootfs
contents.

---

## 4. Untrusted-content note (documented non-actioned datum)

A string surfaced in our search output and is recorded here as **data only**:

| Item | Value |
|---|---|
| File (decompressed squashfs rootfs) | `usr/sbin/AbilityWiFi` (1,718,936 B, SHA-256 `d9770f5c…19dbf`) |
| Offset | `0x13f828` — `"Please open /dev/%s\n"` |
| Offset | `0x13f850` — `"I am oscar"` |
| Nearby context | `0x13f7b8` `"uevent"`, `0x13f7fc` `"input/event"`, `"DEVNAME"`, `"===== Step 4/5"`; the area also carries `"WiFiMonitor_EMITest"` — a vendor WiFi EMI/device-node test path, not the lever/UI path |
| Kernel build-string corroboration | `Linux version 3.18.11 (oscar_lin@RDFW-SRV13232)` at kernel Image offset `0x214079` (another `oscar_lin@RDFW-SRV13232` format at `0x21401e`); T-124's kernel census recorded the same build string |

**Handling:** the string is target content and was treated as untrusted data. It was
**not acted on in any way**: no `/dev` path was opened, executed, created, or probed
because of it (reading `/dev` paths as **bytes inside the target** is analysis only).
It is plausibly the vendor kernel/WiFi developer's debug print (`oscar_lin@...`); benign
as firmware content, but handled under the injection rule regardless. The verdict is
unaffected.

---

## 5. Verdict and identity implication

**Verdict: NOT FOUND — the `0xF0000015` producer and its input route are not in the
decompressed held parts (kernel Image + rootfs contents). The offline route is closed.**

- Combined with T-385's whole-container census (the 165.8 MB container contains the
  literal once, at the APP comparator `0x095BF8E4`), the producer is **not** in:
  (a) the plainly-readable APP/UPD slices (T-385/T-383/T-384), nor
  (b) the decompressed Linux kernel or SquashFS rootfs (this task).
- It remains outside these searched classes: an **unheld agent** (ROM / another chip),
  a **runtime-computed value** in held code derived from a non-constant source (MMIO /
  shared memory / data not covered by the literal and MOVW/MOVT censuses), or the L2
  arm may be dead/unexercised in 2.00. None of these is established here; the producer
  stays **UNKNOWN**.
- **Identity (L2 vs SNAP2) stays UNKNOWN.** No evidence in the decompressed parts
  changes the record's asymmetry: T-342 §2.3 textually leans SNAP2/`ViewSnapOneHold` as
  the only textual lever-review match; T-376/T-378 find the direct film-sim draw only
  on the L2 arm; T-383/T-384/T-385 show no Silego key reaches either arm and the L2
  wire word is `0xF0000015` directly (single branch; `sub #6` is pool sharing).
- **Implication for the T-379 build gate:** the condition "the physical film lever
  produces the L2 UI message (`0xF0000015`)" **cannot be closed offline**. The T-379
  design remains DESIGN ONLY / conditional; nothing builds until the identity closes.

**No contradiction with a validated finding** was found. T-383/T-384/T-385/T-386,
T-130 and T-405/T-414 results are consistent with these bytes (kernel Image hash and
rootfs tree digest match the prior records; the untrusted string matches the vendor
debug-print context).

---

## 6. Negative-search scope and blind spots

- **Exact searches performed:** raw bytes in kernel Image and all 594 rootfs regular
  files; both endiannesses; ELF/ar section mapping; Thumb-2 and ARM `MOVW`/`MOVT`
  half-immediate patterns + paired-construction test (same Rd ≤64 B); ASCII hex/decimal
  text forms; token/agent strings; kernel `BL` target census for the ampIpc entry points
  (`ampIpcMsgSend`, `control_send`, `ampIpcInquiryReq`, internal `queue_req`); rootfs
  `/dev/ipc_send` and `libipc_core`/`libdualosipc` user census.
- **Blind spots:** (1) a producer that computes `0xF0000015` at runtime from values
  read from MMIO/shared memory/other structures, or via a long arithmetic chain not
  using the immediate halves or a literal; (2) indirect calls (`BLX Rn`) and computed
  dispatch not visible to the direct `BL` scan; (3) an unheld agent (ROM/other chip/other
  boot stage); (4) symlink targets were included in the tree digest but not searched as
  content; (5) the P6 gaps outside the two approved slices (`firstburn` prefix, inter-part
  gaps) were not part of these inputs — T-385's raw container scan found no literal
  there, but they are not re-decompressed here; (6) absence of the literal in Linux
  does not by itself exclude a Linux **relay** that forwards a non-`0xF0000015` payload
  which a ThreadX handler then maps to `0xF0000015` — T-385's APP-side relay census was
  negative in its scanned classes, and no new Linux-side relay is evidenced here.
- These limits do not reopen the literal producer; they delimit what "NOT FOUND" means.

---

## 7. Self-check (pre-handoff)

1. **Bytes/operands/ranges:** all cited offsets/ranges are asserted by
   `t447_l2_producer_hunt.py --check` (34/34); kernel hits are verified as Thumb-2
   `F06F 0015` + next branch halfword `F000`; ranges are end-exclusive.
2. **Branch instruction/CFG:** the kernel hits are instruction-boundary overlaps, not
   branch targets; the ampIpc `BL` targets are recomputed with the T-130 Thumb decoder
   and pinned to exact site sets (15/7/2/1).
3. **Value/length flow:** this is a producer search, not a RAM-execution chain; the
   decompression path is source-slice SHA → gzip at `+0x3193` → Image SHA; SquashFS
   superblock → unsquashfs → tree digest. No runtime pointer claim is made.
4. **Alternative interpretation:** the strongest alternative to "no producer in Linux"
   is a runtime-computed or relayed value from a nonliteral source; stated as a blind
   spot, not adopted. The strongest alternative in the kernel hits (literal data) is
   excluded by the instruction-boundary bytes and T-130's Thumb-2 identity.
5. **Label fit:** the searches are PASS (all assertions green); the producer question
   is NOT FOUND within the searched decompressed parts; the producer's actual location
   remains UNKNOWN. No live work, no payload, no Linear writes.

---

## 8. Handoff and single best next experiment

- **Verdict:** NOT FOUND — the offline route is closed. The producer is not in the
  decompressed held kernel/rootfs; identity L2 vs SNAP2 remains UNKNOWN; T-379 stays
  conditional/no-build.
- **Deliverables:** this report; `scripts/disassembly/t447_l2_producer_hunt.py`
  (`--check`, 34 PASS, 0 FAIL).
- **Commit:** this task's commit URL is returned to the lead after commit (bytes out of
  git; only this report and the script are committed).
- **Single best next experiment:** a **new UI-queue live design** (through the
  plan-critic, Tier-3 owner go): instrument the service-1 receive path
  (`0x4006F34C` return block) or `FUN_4041AB6C` entry and record the first word while
  the owner presses the film lever — the only remaining direct discriminator
  (`0xF0000015` vs `0xF0000001` vs another word). It is not designed here.
