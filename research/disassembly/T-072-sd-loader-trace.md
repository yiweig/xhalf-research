# T-072 — Independent trace of the `boot <file>` SD-loader hypothesis (PR #6)

**Task:** T-072 (Notion task exists; investigator is read-only on Notion).
**Question:** Does the updater image contain a genuine, reachable path that reads arbitrary
bytes from an SD-card file, stages them in DRAM, and transfers instruction execution to
those bytes?
**Final class:** **VALIDATED WITH LIMITATIONS** — for *intra-image* reachability. The
byte-level chain (registered command → VFS open/size/read → RAM buffer → staged descriptor
→ `blx` stub → DMA → `blx` entry) is directly evidenced at every hop. It is **not** shown
reachable on a cold device, and nothing here supports any claim about persistent writes,
reversibility, or "no brick risk".

| Item | Value |
|---|---|
| Artifact | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` |
| SHA-256 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` (verified before every run) |
| Size | 666112 bytes (0xA2A00) |
| Mapping | VA = 0x40000000 + file offset — **PROVISIONAL** link mapping; physical placement UNKNOWN |
| Arch | ARM (A32), little-endian; `dmb/dsb/isb`, `cpsid`, `movw/movt` present ⇒ ARMv7 |
| Date | 2026-11-13 |
| Tools | local Python 3 + capstone 5.0.7 (`scripts/disassembly/t072_*`), read-only |
| Claims source | `research/recovery/sd-loader-path.md` (hypothesis only, not authority) |

All ranges are absolute source-file byte ranges as `[start, end)`, end-exclusive.
File offset `f = VA − 0x40000000`; both are given for consequential sites.

---

## 0. Image and instruction-set baseline

### 0.1 Mapping corroboration (why VA = 0x40000000 + f is credible here)

Not assumed from the SoC family name — three independent in-image checks:

1. File offset 0 holds an ARM exception-vector table (`b 0x40000340`, `b 0x40000248`, …)
   whose targets land on instruction boundaries inside this same image.
2. Every PC-relative literal pool I resolved lands on printable strings or in-image code/data.
3. The image's own cache wrapper converts a cached address to a physical one by
   `bic r0, r4, #0x40000000` (0x4007E8C0, f=0x7E8C0) — i.e. the code itself asserts the
   cached alias base 0x40000000. This is *consistent with* the link mapping, not proof of
   the physical DRAM address.

Physical memory placement, MMU configuration and whether 0x40000000 is cacheable/executable
on device remain **UNKNOWN** (§8).

### 0.2 Architecture / endianness discrimination (my own test, positive and negative)

`scripts/disassembly/t072_arch.py` scores four hypotheses on the same bytes:

| Hypothesis | direct branches | targets in image | PC-relative literals→printable string | vector words 0x00–0x18 that are branches |
|---|---|---|---|---|
| **ARM A32 little-endian** | 30 126 | **96 %** | **4 352** | **7 / 7** |
| ARM A32 big-endian | 7 726 | 31 % | **0** | 0 / 7 |
| Thumb T32 little-endian | 12 | 75 % | **0** | 0 / 7 |
| AArch64 little-endian | 0 | — | 0 | n/a (no 32-bit vector table) |

The literal-pool result is the decisive discriminator: under little-endian A32, 4 352
`ldr/ldrb Rt,[pc,#imm]` sites resolve to a printable string — exactly what a compiled image
with in-line string pools looks like. Big-endian A32 produces a comparable raw branch count
(it is the byte-swapped encoding, so branch-shaped words are common) but **not one** literal
resolves to text; Thumb and A64 produce none. Residual 4 % of LE branch targets fall outside
the image: consistent with interworking/data-in-code, and it does not affect any site used
here (all T-072 anchors were re-derived individually, §10).

Negative evidence against the alternatives is therefore quantitative rather than asserted.

---

## 1. Per-edge verdicts

| # | Edge | Verdict | Anchor |
|---|---|---|---|
| E0 | Region is code, not data | **DIRECT** | vector table + 30 126 branches, 96 % in-image; LE-A32 the only hypothesis with literal→string evidence (§0.2) |
| E1 | `boot` is a registered command | **DIRECT** | node `0x4009D718` in array `0x4009D708`; registered by `0x40009E7C` ← `0x40001150` |
| E1b | Dispatcher + input source | **DIRECT** for dispatch; transport **UNKNOWN** | `0x400099F0` (strcmp over sorted list) ← line reader `0x40009944` |
| E2 | File open / size / read | **DIRECT** (open, size, read); path→device mapping **UNKNOWN** | `0x4004061C`, `0x4004151C`, `0x4004073C` |
| E2b | Read starts at offset 0 | **UNKNOWN** | pre-read `0x40040820` is an argument-rotating stub (§5.4) |
| E3 | File bytes staged in DRAM | **DATA FLOW** | boot struct `0x400A2CB8`, buffer `[+0x10]`, len `[+0x14]`, addr `[+0x18]` |
| E4 | "State 6" arms this path | **FALSIFIED** for `boot <file>` | STRB #6 belongs to a *different* mechanism (§4) |
| E5a | Branch into copied stub | **DIRECT** | `blx r6` @ `0x40012358` (f=0x12358), r6 = DMA-copied stub buffer |
| E5b | Branch into the file bytes | **DIRECT** | stub `blx r4` @ `0x400124C0` (f=0x124C0), r4 = requested address |
| E6 | Destination is executable | **UNKNOWN** | no MMU/cache-attribute trace |
| E7 | Persistent-write side effects | **PARTIAL** — none identified on the plain-file path; `op 0xa` uncharacterized | §6 |

---

## 2. E1 — the command is genuinely registered (not a leftover string)

### 2.1 Node layout

`0x40009134` (f=0x9134) inserts a node into a **sorted singly-linked list**:

```
0x4000915C  r0=[r4] (entry->name) ; r1=[r5] (node->name) ; bl strcmp
0x40009188  bge  → walk/insert after
0x40009190  str r5,[r4,#0xc]        ; entry->next = cur
0x40009194  moveq r7,r4             ; head = entry (insert at head)
0x40009198  strne r4,[r8,#0xc]      ; prev->next = entry
```

⇒ node = `{ char *name; void (*handler)(int,char**); char *help; node *next; }`, 16 bytes,
`next` at +0xc. This resolves the apparent "12-byte entries" in the data region: every node
is 16 bytes with a zero `next` that registration rewrites at run time.

### 2.2 Arrays actually registered

`0x40009C28(ptr)` (f=0x9C28) is the "register this array" entry point. Three arrays are
passed to it in this image:

| Array base | Registered from | Nodes (name string) |
|---|---|---|
| `0x4009D64C` | `0x40008D1C` ← `0x40001194` | io, iodir, iocfg, ioext, ad |
| `0x4009D6C0` | `0x40009C48` (monitor task entry) | help, ver, hwver |
| `0x4009D708` | `0x40009E7C` ← `0x40001188` | **isp, boot** |

The `boot` node:

```
0x4009D718  0x400914F0   ; name  → "boot"  (a *suffix* of the "sdboot" literal at 0x400914EE)
0x4009D71C  0x40009D84   ; handler
0x4009D720  0x40091D16   ; help  → "To boot from card ..."
```

Registration of this array happens in monitor init `0x40001150` → `0x40009E7C`:
`ldr r0,=0x4009D708; b 0x40009C28`. The sibling `isp` node (help "To do isp from card ...")
is in the same array and is a *different* handler (`0x40009DE4` → `0x4000FC70`).

**Negative control** (`t072_tests.py`): exactly one 4-byte-aligned word in
`[0x4009D400,0x4009DA00)` points at the `"boot"` string, and it is 0x4009D718. Help/error
strings (`0x40091BBB`, `0x40091C3A`, `0x40093C90`) are not referenced by any node slot, i.e.
the parser does not accept arbitrary printable strings as commands.

### 2.3 Dispatch and input

`0x400099F0` (f=0x99F0) walks the list with `strcmp`; `strcmp<0` ⇒ "not found",
`==0` ⇒ `handler(argc-1, &argv[1])` via `[node+4]`. Caller: `0x40009ABC` (f=0x9ABC),
which tokenises the line with `0x400092EC` and reads the list head from `[[0x400A29AC]+4]`.

`0x40009B0C` (f=0x9B0C) is the command loop:

```
0x40009B14  bl 0x40009944          ; read one line (blocking)
0x40009B20  bl 0x40009ABC          ; execute
0x40009B30  printf("cmd>")
0x40009B38  memset(0x400A2BBC,0,0x80)
0x40009B48  b  0x40009B14
```

`0x40009944` reads characters through a hook at `[ctx+0x290]` (`0x4007AAB0`) until `\n`.
**The transport (UART vs USB-CDC) is UNKNOWN**: the hook is installed elsewhere. The strings
`PeriUART0/1/2Rx`, `please enter command :`, `cmd>` are consistent with a UART monitor but
are **DETECTED** only.

### 2.4 Reachability of the monitor (see §7 for the caveat)

`0x40009CA0` creates the monitor task (ThreadX `0x40082474`, entry `0x40009C48`,
stack 0x1F00 from `[0x4009D700]`). It is called from two places inside the updater's own
startup flow, both in the low `0x40000xxx` region:

* `0x40000814` — "start monitor, then bring up peripherals, then return"
  (`0x40010C70(0)`, `0x4000F1AC`, `0x4000F028`, `0x40074CB4(1)`).
* `0x4000103C` — inside the card-boot selector, immediately *before* an ISP flash of a
  `*.brn` file.

The boot-selector function at `0x40001388` runs in this order:
`0x40068D7C → 0x400401A4 → 0x400009C4 (attempt boot) → b 0x400007F4 (create monitor)`.
So the monitor is created **as the fallback when no bootable image was taken**, and it does
not require the installed main application. Whether the *updater itself* runs on a cold
device is a separate, earlier-stage question and is NOT answered here.

---

## 3. E2/E3 — file provenance and DRAM staging

`boot <file> [addr]` handler `0x40009D84` (f=0x9D84):

```
argc == 1 → addr = 0x40000000 (default), else addr = strtol(argv[1],0,0)
printf("Boot File %s 0x%x", argv[0], addr)
b 0x4000F270(argv[0] or NULL, addr)        ; tail call, f=0xF270
```

Note the string at `0x40091D40` is only a *usage example* (`boot D:\5000TEST.BIN`); the
implementation does not parse a drive letter itself — the path is handed to the VFS.

### 3.1 `0x4000F270` (f=0xF270) — "sp5k_boot_api.c" card-boot

```
r4 = 0x4001A874(1)                         ; disk device-context (vtable at +0x60)
filename vs ":RAWCBOOT0"..":RAWCBOOT5"     ; pseudo-paths → base 0x10000000..0x60000000
filename vs ":DEF_FW1/:DEF_FW2/:DEF_RAWC/:MB_FW1/:MB_FW2/:MB_RAWC"
if no pseudo-path matched:
    0x4000F3FC  r0 = vfsOpen(filename, 0, 0)          ; 0x4004061C
    0x4000F40C  if (fd == 0) error "…" and return
    0x4000F434  r5 = vfsFileSizeGet(fd)               ; 0x4004151C
```

For the plain-file case `r4 = fd` (small integer; the later `ands r4,#0x70000000` tests are
therefore all zero, which is why the flash-write branches below are *not* taken):

```
0x4000F5F4  if (size == 0) error
0x4000F5FC  [0x400A2CB8+0x0c] = size
0x4000F614  malloc(0x10000)                 ; bufA  → [0x400A2CB8+4]
0x4000F6F4  sb = (size + 0x1FF) & ~0x1FF    ; round up to 0x200
0x4000F708  malloc(sb)                      ; bufB  → [0x400A2CB8+0x10]
0x4000FA40  vfsLseek(...)                   ; argument mapping UNKNOWN, see §5.4
0x4000FA68  r0 = vfsRead(fd, bufB, size)    ; 0x4004073C
0x4000FA6C  fp = (r0 == size) ? 0 : 1       ; short read ⇒ abort, no branch
```

Function identities confirmed by in-image error tags: `"vfsOpen"` (0x400406F4),
`"vfsFileSizeGet"` (0x40041574), `"vfsRead"` (0x4004078C), `"vfsLseek"` (0x4004085C),
`"vfsWrite"` (0x40040814). **No `vfsWrite` call exists on this path.**

### 3.2 The boot struct (BSS at `0x400A2CB8`, past end-of-file)

| Offset | Content | Written at |
|---|---|---|
| +0x00 | pseudo-path base / fd discriminator | 0x4000FB74 |
| +0x04 | bufA (64 KiB work buffer) | 0x4000F678 |
| +0x08 | *(read only in the raw-boot path at 0x4000F218; writer not located)* | — |
| +0x0c | size | 0x4000F5FC |
| +0x10 | **bufB — the file bytes** | 0x4000F714 |
| +0x14 | **length** (= size) | 0x4000FB78 |
| +0x18 | **load/entry address** | 0x4000FB7C |
| +0x1c | semaphore | 0x4000FB90 |
| +0x20 | task id | 0x4000FBB8 |

Then, at `0x4000FB94`, instead of branching inline:

```
str  #0x10000, [sp]              ; stack size
r2 = 0x4000F1B0                  ; entry
r3 = 1                           ; priority
r0 = "boot"                      ; task name
bl   0x40082474                  ; ThreadX task create
str  r0,[0x400A2CB8+0x20]
bl   0x40082868(semaphore)
```

⇒ **`boot` returns immediately**; execution is deferred to a task. The PR's "handler does …
`disp(3,…)`, `STRB #6`" is not what this handler does (§4).

---

## 4. E4 — the `STRB #6` anchor is a *different* mechanism (PR claim falsified)

The PR cites `0x40011EA4` ("`boot Addr = %x`", `disp(3,…)`, `STRB #6`) as the boot handler's
body. It is not. `0x40011EA4` is `ldr r0,=0x40093C46` inside a **USB vendor-request state
machine** (module tag `"vndr/usb_vndr.c"`), and the state byte is `0x4009DD84`:

```
0x40011EA0  ldr r3,=printf
0x40011EA4  ldr r0,="boot Addr = %x"
0x40011EB8  blx 0x4001A22C          ; message-post helper (see below)
0x40011EC0  mov r2,#6
0x40011EC4  strb r2,[0x4009DD84]    ; ← the "state 6" STRB
```

Two independent checks separate it from `boot <file>`:

* The state global `0x4009DD84` is referenced **only** from that USB function
  (code `0x4001162C`, pool `0x40012040`). The `boot` path uses `0x400A2CB8` and never
  touches `0x4009DD84`.
* The USB function's own handoff calls the *same* helper with **its** buffers
  (`0x4001201C`: `p0=[0x400A2EFC+0x1c]`, `p1=[+0x18]`, `p2=[+0x20]`, `p3=[+0x2c]`, 3),
  not with the VFS file buffer.

So the previously documented "state-6 → copy → branch" mechanism and the `boot <file>`
mechanism share **one helper** (`0x4001219C`) but nothing else. `0x4001A22C` is a
message/semaphore post helper (switch on mode 0–4 → message types 5/6/9/0xB/0xD), not a
command dispatcher — the PR's "dispatcher 0x4001A22C" label is a misattribution.

**The `0x3F000200` literal is likewise not on this path.** It appears at pool
`0x400120BC`, used by the USB function (`memset(0x3F000200,0,0x3E00)` at 0x40011D80 and a
`memcpy(0x3F000200, buf, len)`). The `boot <file>` path stages into a *different*
descriptor at `0x3F00D000` (§5). Same 0x3F00_xxxx DRAM window, different structure.

*APP comparison:* deliberately not attempted. The APP slice is linked at a different base,
so equal numeric addresses are not comparable; establishing shared lineage would need a
structural/string comparison of its own, which is outside this task's budget.

---

## 5. E5 — the two-stage branch into the loaded bytes

### 5.1 Helper `0x4001219C` (f=0x1219C) — "load stub, describe, branch"

Called from the boot task as `0x4001219C(bufB, bufA, len, addr, 3)`:

```
0x4001219C  push {r0,r1,r4..sl,lr}
            r8=p0 (image)   r6=p1 (stub area)   r5=p2 (len)   r7=p3 (addr)
            printf("pispBuf = %x", r8) / "pimemBuf = %x" / "pbaseBuf = %x" / "size = %x"
0x400122C4  sb = 0x4007E8CC(bufA, 0x800)   ; cache-op; returns PA = addr & ~0x40000000
0x400122D4  r4 = 0x400123DC                ; ← literal at 0x400123B8 (the ONLY ref)
0x400122E0  r0 = 0x4007E958(bic(r4,#0x3F)) ; PA of the stub page
0x400122EC  r1 = r0 + (r4 & 0x3F)          ; = PA(0x400123DC)
0x400122FC  blx 0x40068ED0                 ; mem-op engine
0x40012310  blx 0x4008202C(bufA, 0x800)    ; I-cache maintenance over the new stub
0x4001231C  cpsid i ; blx 0x4007F5A4   ; IRQ masked across the descriptor write
0x4001233C  [0x3F00D000] = p0              ; image buffer
0x40012340  [0x3F00D004] = p2 rounded even ; length
0x40012344  [0x3F00D008] = p3              ; entry address
0x40012348  [0x3F00D00C] = [0x400A2F20]
0x40012354  [0x3F00D010] = [0x400A2F24]
0x40012358  blx r6                         ; ← branch into the stub buffer
```

The `0x40068ED0` descriptor is `{dst, src, len, flags}` — proven, not assumed:

* `0x40068E44` builds `{r7=arg0, r6=arg1, r4=arg2, r5=arg3}` and calls the mem-op engine.
* The engine's channel programmer `0x40068504` writes **`desc+4` → `[+0x48]`** and
  **`desc+0` → `[+0x4c]`** (0x400685B0 / 0x400685BC), and the stub's own manual DMA uses
  `[+0x48]` as source and `[+0x4c]` as destination (0x40012454 / 0x40012458).
* ⇒ `arg0 = dst = PA(bufA)`, `arg1 = src = PA(0x400123DC)`, `arg2 = 0x800`.

So a **0x800-byte copy of the static template at `0x400123DC` is placed in `bufA`, cache
maintained, and executed**. Corroboration: `0x400123DC` has exactly one 32-bit reference in
the entire image (the literal at 0x400123B8 used here), and the template's first instruction
reads the descriptor this function has just written.

### 5.2 Stub `0x400123DC` (f=0x123DC..0x124C8) — DMA the image, then branch

```
0x400123DC  ldr  r3,=0x3F00D000
0x400123E4  r5 = [r3+4]                  ; length
0x400123E8  r4 = [r3+8]                  ; entry address
0x400123EC  r0 = [r3+0]                  ; image buffer
0x400123F0  r1 = r5 ; blx 0x4007E840     ; clean source, r6 = PA(image)
0x400123FC  r0 = r4 ; r1 = r5 ; blx 0x4007E8CC   ; r0 = PA(entry)
0x40012410  r2 = [0x10000000+0x64] |= 0x40       ; clock/gate for the copy engine
0x40012424  r2 = 0x10003000 ; kick ; loop:
    r3 = min(chunk,0x100000)
    [r2+0x48] = r6   (src)
    [r2+0x4c] = r0   (dst)
    [r2+0x50] = r3-1
    strb #1,[r2] ; wait for completion
    r6 += r3 ; r0 += r3 ; r1 -= r3   while r1 != 0
0x40012494  movw r3,#0xB34 ; blx r3      ; ABSOLUTE call to 0x00000B34 (outside this image -- UNKNOWN)
0x400124A4  mrs/msr  → re-enable IRQ
0x400124B0  if (r4 == 0x40000000) { blx 0x40000200 }
0x400124C0  blx r4                       ; ← EXECUTE the loaded bytes
0x400124C4  b .                          ; never returns
```

⇒ **The file bytes themselves become the instruction stream** at the caller-supplied address.
The `addr == 0x40000000` special case calls `0x40000200` (i.e. file offset 0x200 after the
copy) before `blx r4`; for any other address the first executed byte is `addr + 0`.

Stub size check: the template's code ends at `0x400124C4` (0xE8 bytes) followed by its
literal pool `[0x400124C8,0x400124DC)`. The 0x800-byte copy therefore also carries ~0x718
bytes of *unrelated following code*; harmless (never reached) but worth knowing when
reasoning about "the stub".

### 5.3 Alternative interpretations considered

**A1 (strongest).** The 0x800-byte operation at `0x400122C4–0x400122FC` is *cache
maintenance over two unrelated ranges*, not a copy — in which case `bufA` stays uninitialised
and `blx r6` jumps into heap garbage, making the path non-functional.
*Why it loses:* the mem-op engine's own channel programmer places `desc+4` in the controller's
source register and `desc+0` in its destination register (0x400685B0/0x400685BC), matching the
stub's manual DMA convention (0x40012454/0x40012458); a flush API would not take two
arbitrary addresses from different regions plus a length. The template at `0x400123DC` is
referenced exactly once in the image, and its first instruction reads the descriptor that
`0x4001219C` writes four instructions before the branch — an internally consistent
"load stub, describe, jump" sequence.

**A2.** `boot` with a real filename is dead code; only the `:RAWCBOOTn` pseudo-paths are used.
*Why it loses:* the updater's own startup calls the same function with a *real path* built on
the stack (`0x40001084`, the `*.brn`/boot-file selector), and the command's help text is
written for filenames. The pseudo-path branch is an additional, separate capability.

**A3.** `0x4001219C` is an ISP/DSP "imem" loader, and `blx r6` targets a co-processor.
*Why it loses:* `blx` is an ARM-core branch, the target buffer is ARM code that ends in
`blx r4` to a caller-supplied ARM address, and the sequence re-enables IRQ and writes the ARM
CPSR immediately before the jump. The `pispBuf`/`pimemBuf` print labels are legacy naming.

### 5.4 Ambiguity I could not resolve (bounded)

The pre-read `vfsLseek` at `0x4000FA54` goes through `0x40040820`, which **rotates its
arguments** (`push{r0,r1,r4,lr}; ldr r1,[sp,#0x10]; str r1,[sp]; bl 0x4004B62C`) while the
inner `posix_lseek` treats its offset as a 64-bit `(r1,r2)` pair. Consequently, at this one
site I cannot say whether the read starts at offset 0 or at a small non-zero offset. The
sibling call at `0x4000F7B8` sets `r1 = 0x10` (skip a 16-byte header) and looks intentional,
which favours "the low word is the offset".

Why this does not change the verdict: `0x4000FA6C` requires `read() == size`. A wrong start
offset produces a short read, which prints `"Boot File %s"`-class error text and returns
**before** the helper is ever called. Failure mode is "no execution", not "execution of
garbage". (This is also why a wrong-offset hypothesis is hard to distinguish statically from
a working one without on-device I/O.)

---

## 6. Side effects reachable from `boot <file>` (static, per-operation)

Scope: call graph of `0x40009D84 → 0x4000F270 → task 0x4000F1B0 → 0x4001219C → 0x400123DC`,
plus the device vtable reached through `[0x4001A874(1)+0x60]`. "Reachable" = a call exists on
that graph, not that it executes on every invocation.

| Operation | Site | Grade | Notes |
|---|---|---|---|
| VFS open / lseek / read / close | 0x4004061C, 0x40040820, 0x4004073C, 0x400406FC | **DIRECT** | No `vfsWrite` (0x40040798) call anywhere on this path |
| **Filesystem write / flash write / erase from `boot` itself** | — | **NOT FOUND** (scoped) | `isp`/`nander`/`spier` etc. are separate commands; the flash/ISP function `0x4000FC70` is the *sibling* `.brn` path, not called here |
| Device vtable `op(0xa, bufA+0x800, -1)` | 0x4000FB40 | **REACHED, semantics UNKNOWN** | single indirect call through `[dev + 0x60]`; return value ignored (silent failure). The **same table's op 5 is used as a write** in the `:MB_RAWC` branch, so "op 0xa is harmless" cannot be assumed |
| Device vtable `op(5, buf, len, dev, addr)` | 0x4000F948 | **CONDITIONAL** | only when `r4 & 0x7000000 != 0`, i.e. only for the `:MB_RAWC`/`:DEF_RAWC` pseudo-paths; write-shaped (buf, len, device, address) |
| Device vtable `op(0x17, …)` | 0x4000F8A0 | **CONDITIONAL** | only on the `:MB_RAWC` branch |
| Clock/power/peripheral setup | 0x40066558, 0x40067A4C(5), 0x40066B34, 0x4006A340(1), 0x400662B0, 0x400662D8, 0x4006B1A4(0x80/0x82), 0x4006B108/0x4006B130, 0x400745E8(1), 0x4007F5A4 | **REACHED, semantics UNKNOWN** | no flash-erase verbs identified among them |
| Global cache invalidate | 0x400007C0: `str 0x0001D406,[0x3F004000]`; `mcr p15,0,r3,c8,c7,1`; `mcr p15,0,r3,c7,c5,6` | **DIRECT** | invalidates I-cache/branch predictors for the whole core — **affects the running updater**, not just the new image |
| `cpsid i` + CPSR write | 0x4001231C, 0x400124A4 | **DIRECT** | interrupts masked across the copy, re-enabled before the jump |
| Write to `0x3F004000` | 0x400007C0 | **DIRECT** | single word in the 0x3F00_xxxx staging window |
| Copy-engine clock gate `[0x10000000+0x64] |= 0x40`, `[0x10003000]` regs | 0x40012410..0x4001248C | **DIRECT** | SoC DMA controller programming |

**BootInfo note:** `BootInfo Set/clear` and `BootInfo priority` exist only as *separate*
commands (their own node arrays, e.g. `0x4009D738`); no `boot`-reachable call to a BootInfo
setter/eraser was found. `RawCBootGet` (`0x4001C78C`) is called only on the `:RAWCBOOTn`
pseudo-path and is read-shaped on this evidence.

**Explicitly NOT claimed:** that this path performs no NAND/SPI/eMMC programming. One
unclassified indirect call (`op 0xa`) sits on the unconditional path, and I did not trace the
device vtable's target. Nor is anything claimed about power-cycle reversibility.

---

## 7. Preconditions (what must hold before any byte is executed)

1. **The updater must be running and reach `0x40001388`.** How the updater is selected is
   outside this image (BootROM/U-Boot/earlier stage) — see `cold-recovery-surface.md`.
   UNKNOWN.
2. **A command monitor must exist.** `0x40009CA0` creates it from `0x40000814` and
   `0x4000103C` inside that same startup flow. The gate byte `0x4009D6B0` is `0x01` in the
   image's `.data` (a build-time default), so the monitor is enabled by construction — but
   `0x40009058` also mirrors that byte to `0x10000A30`, so run-time configuration of the
   console is possible.
3. **A console must deliver lines** to the hook at `[ctx+0x290]`. Transport UNKNOWN.
4. **A mounted filesystem must resolve the path.** `vfsOpen` is called with the literal
   string the operator typed; the drive-letter→device mapping happens inside the VFS and was
   not traced.
5. **The read must return exactly the file size** (else abort before the helper).
6. **The DMA/clock block at 0x4000F738 must succeed**; `bufA`/`bufB` allocations must
   succeed (both checked, both error out cleanly).
7. **The destination address is operator-controlled and unvalidated.** I found no range,
   alignment or overlap check between `addr` and the running updater before the DMA. Because
   the default address is `0x40000000` (the running image's own base), the default
   `boot <file>` overwrites the code that is executing. The only mitigation is that the stub
   runs from `bufA` (heap) after the copy, so it can survive overwriting 0x40000000.

---

## 8. Remaining UNKNOWNs

* Physical address / MMU attributes / executability of the destination; whether the
  destination window is cacheable or device memory.
* Console transport (UART index? USB CDC?) and whether it is available without the main app.
* `vfsLseek` offset at `0x4000FA54` (§5.4).
* Device vtable `op 0xa` semantics and whether it can write persistent storage.
* Ownership of `bufA`/`bufB` beyond the call (they are never freed on the success path —
  the task never returns).
* Whether anything *else* (`0x4000B8A4` registers a 4th array at `0x4009D738`) adds another
  boot-like verb; not traced.
* APP-side "state 6" equivalence (deliberately not attempted; different link base).
* What lives at `0x00000B34`, called by the stub at `0x40012494` just before the entry branch;
  it is outside this image and may be a low-memory/ROM trampoline.

---

## 9. Function index (this trace)

| Address | f-offset | Tentative role | Evidence | Conf | Xrefs |
|---|---|---|---|---|---|
| 0x40000200 | 0x200 | vector-region hold/reset helper | hardware poll then either loop or write 0x88888888 | MED | 1 (stub) |
| 0x400007C0 | 0x7C0 | global cache invalidate + 0x3F004000 write | CP15 mcr c8/c7/1, c7/c5/6 | HIGH | 1 |
| 0x400007F4 | 0x7F4 | create monitor, then peripheral bring-up | calls 0x40009CA0 | MED | 1 |
| 0x400009C4 | 0x9C4 | boot selector (builds `:RAWCBOOTn`) | strb mutation of last char, calls 0x4000F270 | HIGH | 1 |
| 0x40001150 | 0x1150 | monitor init: banner + register all arrays | 6× register calls incl. 0x40009E7C | HIGH | 1 |
| 0x40009058 | 0x9058 | console gate/mirror to 0x10000A30 | reads 0x4009D6B0 | MED | 1 ptr |
| 0x40009134 | 0x9134 | register node into sorted list | strcmp + next-at-0xc | HIGH | 2 |
| 0x400092EC | 0x92EC | command-line tokeniser | char-class table 0x400A2518 | MED | 1 |
| 0x40009944 | 0x9944 | console line reader | getc hook [ctx+0x290], stops at `\n` | HIGH | 1 |
| 0x400099F0 | 0x99F0 | command dispatcher | strcmp walk, `handler(argc-1,argv+1)` | HIGH | 2 |
| 0x40009ABC | 0x9ABC | tokenise + dispatch + fallback | — | HIGH | 2 |
| 0x40009B0C | 0x9B0C | command monitor loop (`cmd>`) | read/execute/memset loop | HIGH | 2 |
| 0x40009C48 | 0x9C48 | monitor task entry | registers 0x4009D6C0, calls 0x40001150 | HIGH | 1 ptr |
| 0x40009CA0 | 0x9CA0 | create monitor task | ThreadX create, name from 0x400954EF | HIGH | 2 |
| 0x40009E7C | 0x9E7C | register `isp`+`boot` array | `ldr r0,=0x4009D708; b 0x40009C28` | HIGH | 1 |
| **0x40009D84** | 0x9D84 | **`boot` handler** | "Boot File %s 0x%x" | HIGH | 1 ptr (node) |
| **0x4000F270** | 0xF270 | **card-boot: open/size/read/task** | `sp5k_boot_api.c` tags | HIGH | 4 |
| **0x4000F1B0** | 0xF1B0 | **"boot" task body** | reads struct, calls 0x4001219C | HIGH | 1 ptr |
| **0x4001219C** | 0x1219C | **copy stub + build descriptor + branch** | `blx r6`, descriptor 0x3F00D000 | HIGH | 2 |
| **0x400123DC** | 0x123DC | **stub: DMA image → entry, `blx`** | 4-word descriptor consumer | HIGH | 1 |
| 0x4004061C | 0x4061C | `vfsOpen` | error tag | HIGH | many |
| 0x4004073C | 0x4073C | `vfsRead` | error tag | HIGH | 13 |
| 0x40040820 | 0x40820 | `vfsLseek` (arg-rotating stub) | error tag | HIGH (semantics of args: LOW) | 13 |
| 0x4004151C | 0x4151C | `vfsFileSizeGet` | error tag | HIGH | — |
| 0x40068504 | 0x68504 | DMA channel program (desc→regs) | desc+4→+0x48, desc+0→+0x4c | HIGH | 2 |
| 0x40068ED0 | 0x68ED0 | mem-op: DMA copy `{dst,src,len}` | flags `0x10` ⇒ DMA path | MED-HIGH | 1 |

Cross-check of the PR's anchors:

| PR anchor | Re-derived result |
|---|---|
| "dispatcher `0x4001A22C`" | message/semaphore post helper (mode→type 5/6/9/0xB/0xD), **not** a command dispatcher |
| "`0x3F000200` at pool 0x40012090/0x400120BC" | literal is at 0x400120BC only; used by the **USB** path, not by `boot` |
| "state-6 STRB in handler near 0x40011EA4" | real, but in the USB vendor handler; state global `0x4009DD84` |
| "`blx r6` at f=0x12358 into a malloc'd stub buffer" | **confirmed**, and the stub copy is a DMA copy of 0x400123DC |
| "stub copies pispBuf→pbaseBuf and branches" | confirmed as `{src=p0, len, dst=p3}` descriptor + DMA + `blx` |

---

## 10. Artifacts / reproduction

```sh
cd scripts/disassembly
python3 t072_tests.py                 # assertions + negative controls; exit 0
python3 t072_strings.py 'boot|isp'    # strings with VA
python3 t072_xref.py 0x400914F0       # 32-bit literal refs to a string/address
python3 t072_cfg.py --callers 0x4001219C 0x4000F270 0x4000F1B0
python3 t072_dis2.py 0x4000F1B0 0x4000F270   # annotated disassembly
python3 t072_dis2.py 0x4001219C 0x40012380
python3 t072_dis2.py 0x400123DC 0x400124E0
```

* `t072_common.py` — hash-verified loader, VA↔file-offset, no writes.
* `t072_dis.py` / `t072_dis2.py` — ARM disassembly; `_dis2` resolves PC-relative literals
  (PC = ins+8), prints resolved string, and dumps PC-relative jump tables.
* `t072_strings.py`, `t072_xref.py` — address-annotated strings / u32 literal xrefs.
* `t072_cfg.py` — B/BL/**BLX-imm** target scanner (H-bit handled) + literal-ptr xrefs.
* `t072_arch.py` — four-hypothesis architecture/endianness scoring (§0.2).
* `t072_tests.py` — 32 assertions, exit code 0/1 (see §11).

Independent-decoder cross-check: my branch decoder now agrees with capstone on **222 of 222**
direct-branch targets over `[0x40000200,0x400A2C00)`, including conditional aliases
(`blo`/`bhs`) and BLX-immediate with H=1.

---

## 11. Failures and corrections during this task

1. **Two bugs in my own first-pass tooling, caught by the negative controls** (both fixed):
   * the branch cross-check rejected conditional aliases (`bne`, `blo`) as "not a branch",
     producing a false mismatch;
   * the table parser assumed one contiguous 16-byte grid, which is wrong — this image has
     **three** separately registered arrays with independent bases, and a global grid scan is
     ill-posed. Replaced with "exactly one word points at the `boot` string".
2. **BLX-immediate H-bit bug (real, and the class of trap the task warned about):** my first
   decoder treated bit 24 of `1111 101H` as a link bit and dropped `0xFBxxxxxx`. Fixed in
   both `t072_cfg.py` and `t072_tests.py`; all caller scans were re-run afterwards and the
   caller sets were unchanged (so no conclusion depended on the bug).
3. **REA could not decompile:** `analyze_function` returned `provider_unavailable` —
   no Ghidra (`GHIDRA_INSTALL_DIR` unset), Hopper/IDA/kuna reject headerless raw binaries.
   The target was opened and closed; **no REA-derived evidence is used**. Everything here is
   from local byte-level tooling.
4. **Mis-reading I corrected mid-task:** I initially read the "12-byte command entries" in
   the data region as the command table. They are 16-byte nodes whose `next` pointer is
   populated at run time by `0x40009134`; the zero `next` in the image is not a terminator.
   The `0x4009D2E8` word I first suspected as a table header is an unrelated global
   (an SD-device count, used as `mla r4,#0x98,r4,#0x400A3AC0` at 0x40004484).
5. **PR claim falsified** (not a failure of this task): the `disp(3,…)` / `STRB #6` /
   `0x3F000200` sequence is a USB vendor-request mechanism, not part of `boot <file>`.

---

## 12. Final classification and what T-073 should re-derive

**VALIDATED WITH LIMITATIONS.**

Within this image, `boot <file> [addr]` is a registered command whose plain-file branch opens
a VFS path, reads exactly `filesize` bytes into a heap buffer, and hands that buffer to a
helper that (a) DMA-copies a 0x800-byte static stub into a second heap buffer, (b) publishes
`{image, len, entry}` at `0x3F00D000`, (c) branches into the stub, and (d) lets the stub DMA
the image to `entry` and `blx entry`. The two branches are direct instructions at
`0x40012358` and `0x400124C0`.

The limitations are the boundaries of the claim: on-device reachability of the updater,
console transport, MMU/executability of the destination, the pre-read seek offset, and the
semantics of device-vtable `op 0xa`. **This is not a demonstration of safe, reversible,
NAND-neutral execution.**

### Exactly what T-073 should independently re-derive (highest value first)

1. **`0x400685B0` / `0x400685BC`** — that `desc+4`→`[+0x48]` and `desc+0`→`[+0x4c]`, and that
   `[+0x48]`/`[+0x4c]` are source/destination in the stub's own DMA (0x40012454/0x40012458).
   This single fact decides whether `0x400123DC` is copied **into** `bufA` (as I claim) or the
   reverse.
2. **`0x400122D4` → literal `0x400123B8` → `0x400123DC`**, and that `0x400123DC` has exactly
   one 32-bit reference in the image.
3. **`0x4000F238` / `0x4000F244` / `0x4000F240`** — offsets `+0x14` (length), `+0x18`
   (entry), `+0x10` (image) of the boot struct, and `0x4000FB78/0x4000FB7C/0x4000F714` as
   their writers.
4. **`0x4009D708` array registration** (`0x40009E7C` → `0x40009C28`) and the `boot` node at
   `0x4009D718` = `{0x400914F0, 0x40009D84, 0x40091D16}` on a 16-byte stride with `next` at
   +0xc. Negative control: that 0x400914F0 is *not* the start of a string but the 3rd byte of
   `"sdboot"`.
5. **`0x4001162C`/`0x40012040` vs `0x4009DD84`** — that the state-6 STRB writes `0x4009DD84`
   and that no instruction on the `0x4000F270`→`0x400123DC` path references it.
6. **`0x4000FA6C`** — that a short read aborts before `0x4000F248` (i.e. the read-length check
   is what makes a wrong seek offset safe).
7. Independent opinion on `0x40040820`'s argument rotation (§5.4) — treat as unresolved
   unless you can show the offset is 0 by another route.

---

## 13. Single best next experiment

**Static, offline:** decode the device vtable target at `[0x4001A874(1)+0x60]` and identify
`op 0xa` and `op 5`. That is the only remaining obstacle to a clean "no persistent write on
the plain-file path" statement, and it is cheap: one pointer load from the descriptor table
at `[0x4009DE2C] + 1*0x64 + 0x60`, then a bounded read of the target. If `op 0xa` turns out
to be a read/refresh, the side-effect table collapses to "VFS reads + SoC clock/DMA setup",
which is what a RAM-only ingress needs. **No hardware work is justified by this report.**
