# T-018 — ThreadX/RTOS, scheduler, initial task, and AMP Linux boot at the four legacy entry hypotheses

**Task:** T-018 on `research/task-board.md` (owner-authorized 2026-11-11: read-only, offline static
analysis of the already-extracted 2.00 executables). **Date:** 2026-11-11.
**Author:** disassembly-analyst.

**Binary under analysis (B):** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`,
14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`
— **re-verified at the start of this task** with `shasum -a 256` and inside
`scripts/disassembly/t018_rtos_amp.py` (the script exits 2 on mismatch).
**Context file:** `firmware/original/2.00/FPUPDATE.DAT` (165,795,434 B, SHA-256
`3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`) — opened read-only,
only for the zImage header fields.
**Constraints observed:** no extraction, no execution/emulation, no device/USB/flashing work;
`firmware/original/` and `firmware/extracted/` were not written; `findings/validation.md` was not
read or modified; no shared findings were edited. Only this report and new
`scripts/disassembly/t018_*` files were written.

**Address convention.** `VA = 0x40000000 + file_offset` is the link-time/virtual mapping
(PROVISIONAL (strong), anchored on the `VBAR = 0x40000000` write; T-015/T-016/T-017). **The physical
load address is UNKNOWN.** Every address below is given as runtime/VA and file offset; the file
offset is arithmetic within this image, not a claim about flash or physical RAM.

**Tools and settings actually used.**
- REA MCP `rea` (server 6.7.0) → **Ghidra 12.1.4**, provider `ghidra`, language
  **`ARM:LE:32:v7`**, `format: "raw-binary"`, `architecture: "arm"`,
  `entry_point: "0x40000000"`; mapping `[0x40000000, 0x40E38400)`; digest re-checked equal.
  Session operations used: `open_binary`, `binary_overview`, `address_name`,
  `resolve_containing_procedure`, `procedure_info`, `procedure_pseudo_code`, `xrefs`,
  `read_bytes`, `inspect_native_instruction` (not needed for the final claims), `close_binary`.
- **Capstone 5.0.7**, `CS_ARCH_ARM`, `CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN` (v8-superset A32),
  Python 3.14.6, for forced per-word decode where Ghidra has no procedure.
- Ghidra's documented banked-MSR gap is inherited and **not re-investigated** (T-015/T-016/T-017).

**What this task does not cover:** the whole 14.9 MB image, physical memory mapping, the updater
binary A beyond one cross-check that was *not* needed for a claim, decompression of the zImage,
Linux kernel internals, or any runtime execution. Roles below are **tentative labels**, not symbol
names.

---

## 1. Claim table

| ID | Claim | Verdict | Instruction-level evidence (VA / file) | Tool / setting |
|---|---|---|---|---|
| **T018-1** | Input matches the recorded size/SHA-256; nothing under `firmware/` changed | **PASS** | `shasum -a 256` before and after analysis: main app `80350bd2…`, original `3c1c6629…`, both unchanged; script re-hashes and exits 2 on mismatch | `shasum`, Python `hashlib` |
| **T018-2** | The main application contains a **ThreadX** kernel: `FUN_4001F908` initializes a ThreadX-shaped TCB and writes `TX_THREAD_ID = 0x54485244` | **PASS (function-level)** | `0x4001F9DC ldr r3,[pc,#0xDC]` → pool `0x4001FAC0 = 0x54485244`; `0x4001F9E0 str r3,[r4]`; TCB fields at +0xC/+0x10/+0x14/+0x28/+0x2C/+0x30/+0x3C/+0x44/+0x48/+0x88/+0x8C; `0x4001F9D4 cpsid i`; `0x4001FA70 msr cpsr_c,r2`; `0x4001FA78 bl 0x40049E20` | Capstone + REA pseudocode; verified against instructions |
| **T018-3** | A scheduler start exists at `0x40049D88`: it calls the OS init, creates the first worker/app paths, and jumps to the exception/launch return at `0x40001A10` (never returns to the boot caller) | **PASS** | `0x40049D8C ldr r3,=0x40D5DC58`; `0x40049DB0 bl 0x40021784`; `0x40049DB4 ldr r3,=0x40E4AF04`; `0x40049DB8 ldr r0,[r3]`; `0x40049DBC bl 0x4001F8DC`; `0x40049DD4 b 0x40001A10` | Capstone; REA `procedure_pseudo_code` used only as a cross-check (see §9 for its tail-call-fold defect) |
| **T018-4** | The ThreadX OS-init path (`0x40021784`) creates the **"System Timer Thread"** first (TCB `0x40E385D4`, entry `0x4001FAD8`, stack `0x40E381CC`, size `0x400`, arg `0x4154494D`) | **PASS** | `0x40003C60 ldr r0,[pc,#0x24]`→`0x40E385D4`; `0x40003C64 ldr r1,[pc,#0x24]`→`0x40ADA838 "System Timer Thread"`; `0x40003C68 ldr r2,[pc,#0x24]`→`0x4001FAD8`; `0x40003C6C ldr r3,[pc,#0x24]`→`0x4154494D`; `0x40003C48 stm sp,{r2,r3,r5}`; `0x40003C74 bl 0x4001F908` | Capstone; string xref via REA `xrefs(0x40ADA838)` = `0x40003C64` |
| **T018-5** | The initial **application entry** is `0x40003498` (`sysAppInit`); it is not given its own TCB in the observed path — it is queued as a job to the **"BK"** thread (entry `0x4001C40C`, stack `0x1000`, auto-start `1`) and invoked at `0x4001C434 blx r3` | **PASS** | `0x40003B40 ldr r0,[pc,#0x38]`→`0x40003B80 = 0x40003498`; `0x40003B48 b 0x4001F8CC`; `0x4001F8CC ldr r3,=0x40E4AEB4; str r0,[r3]; b 0x40049D88`; `0x4001F8F0 ldr r0,[r3]`; `0x4001F8F4 bl 0x4001C544`; `0x4001C534 bl 0x4002A3A4`; `0x4001C40C … 0x4001C420 bl 0x4002A3CC`; `0x4001C434 blx r3` | Capstone; REA pseudocode for `0x4001C40C`, `0x4001C504`, `0x4002A3A4` verified against instructions |
| **T018-6** | `0x4000148C` is the CPU1-side **AMP Linux boot entry** (`[CPU1]amp_boot_main`), not the main RTOS entry | **PASS** | prologue `push {r4,r5,r6,r7,r8,sl,lr}`; `0x400014AC ldr r0,[pc,#0x2C0]`→`0x40ADA53D "[CPU1]amp_boot_main"`; `0x40001510`→`"[CPU1]AMP BOOT ..."`; `0x40001528`→`"[CPU1]wait cpu0 wakeup cpu1 to power on ..."`; MIDR gate at `0x40001494/0x40001498` | Capstone; REA `xrefs` on the three strings returns `0x400014AC/0x40001510/0x40001528` |
| **T018-7** | `0x4000148C` constructs **ATAG_CORE** and **ATAG_CMDLINE** with Linux `bootargs` (`console=ttyS0,115200`, `no_console_suspend=1`, `mem=… icatmem=… sharemem=…`) | **PASS** | `0x400015F4 ldr ip,[pc,#0x19C]`→`0x54410001`; `0x40001600 stm r4,{r3,ip}` (size 5); `0x40001638 ldr r3,[pc,#0x15C]`→`0x54410009`; `0x40001640 str r3,[r4,#0x18]`; `0x400015C0`→`"console=ttyS0,115200"`; `0x400015AC`→`"no_console_suspend=1"`; `0x400015E4`→format `%s %s %s mem=%dM icatmem=%dM  sharemem=%dM`; `0x40001644 bl 0x40008CAC` (strlen); `0x40001664 bl 0x40008D10` (copy) | Capstone; REA `xrefs` on the strings; Ghidra pseudocode independently shows the ATAG writes |
| **T018-8** | `0x4000148C` disables the MMU/D-cache and **executes** a computed branch to the Linux kernel entry `[0x40E37C5C] + 0x8000` — it enters, not merely prepares data | **PASS (instruction content) / INCONCLUSIVE (numeric base)** | `0x400016E4 cpsid if`; `0x40001704 str r2,[r3]` (status 0x300); `0x4000170C mrc p15,0,r0,c1,c0,0`; `0x40001710 bic r0,r0,#5`; `0x40001714 mcr p15,0,r0,c1,c0,0`; `0x40001718 dsb`; `0x4000171C isb`; `0x40001724 mov sp,sl`; `0x40001734-0x40001740 msr sp_irq/fiq/abt/und`; `0x40001758 blx r6`; `r6 = [0x40E37C5C] + 0x8000` (`0x400016B4 ldr r6,[r2]`, `0x400016C8 add r6,r6,#0x8000`) | Capstone; REA pseudocode agrees; base word not resolvable (see T018-10) |
| **T018-9** | A separate `ipc_power` handler writes the CPU1 entry `0x4000148C` into the control block at `0x3F004000` and raises a release flag (`str`, `sev`, `dsb`) — direct evidence of core release | **PASS** | `0x40301188 ldr r1,[pc,#0x10C]`→`0x4000148C`; `0x4030118C ldr r4,[pc,#0x10C]`→`0x3F004000`; `0x4030119C str r1,[r4,#2]`; `0x403011A0 strb r6,[r4]` (=1); `0x403011A4 strb r5,[r4,#1]` (=0); `0x40301274/78` clear flags; `0x4030127C sev`; `0x40301280 dsb sy`; table entry `0x40DF9234 "ipc_power"` → `0x40301184` | Capstone; word-ref table scan; REA has no procedure here (see §9), so forced per-word decode |
| **T018-10** | The exact zImage load/entry address can be derived from static data in this binary | **INCONCLUSIVE / FAIL** | zImage header `+0x24 = 0x016F2818`, `+0x28 = 0`, `+0x2C = 0x001FD070`, `+0x30 = 0x04030201`; no load/entry field. `[0x40E37C5C]` is the shared base word; file value `0xE59F300C` (encodes `ldr r3,[pc,#12]`), **no static writer found by the targeted scan**; seven word occurrences at `0x40001788/0x40003100/0x400031F0/0x40003408/0x400077BC/0x40007D68/0x40008B7C` | Capstone + read-only header read; negative result stated |
| **T018-11** | `0x400037E8` is a real function entry and spans `[0x400037E8,0x40003B4C)`; its role is **board/hardware init + scheduler handoff**, not the scheduler entry | **PASS (boundaries/role) / over-interpreted if named "the RTOS entry"** | prologue `0x400037E8 e92d4ff8 push {r3,r4,r5,r6,r7,r8,sb,sl,fp,lr}`; matching epilogue `0x40003B44 e8bd4ff8 pop {r3,r4,r5,r6,r7,r8,sb,sl,fp,lr}`; `0x40003B48 b 0x4001F8CC`; branch target of `0x40001034 b 0x400037E8`; Ghidra has **no** procedure here | Capstone; REA `resolve_containing_procedure` returns `not_in_procedure` |
| **T018-12** | `0x40003498` is a real function (`sysAppInit`, Ghidra body `[0x40003498,0x4000374B)`) and is the initial application initialization routine, not a scheduler | **PASS** | `0x40003498 push {r3,r4,r5,lr}`; `0x400034B0 ldr r1,[pc,#0x298]`→`0x40ADA718 "sysAppInit: %x"`; `0x400034E0 ldr r0,[pc,#0x270]`→`0x40ADA727 "main.c"`; `0x40003514 ldrh r3,[r5,r4]` (0x10000324); `0x40003518 cmp r3,#0xD8`; calls `0x4000B6D4`, `0x4000DFF4`, `0x400043D8`, `0x4000E164`, `0x4000E2E8`, `0x4000EF40`, `0x4000F39C`, `0x4000F5B8`, `0x40012DA0`, `0x40013638`, `0x400189BC`, `0x4001B17C`, `0x4001C4E4`, `0x4001CD00`; tail `0x40003748 b 0x4000F51C` with `r0=0x20` | Capstone; REA `procedure_info`/pseudocode agree |
| **T018-13** | The `0x40003B80` "pointer slot" is a **literal-pool word** (`0x40003498`), loaded by `0x40003B40 ldr r0,[pc,#0x38]`; it is not a writable table slot and has no second dereference | **PASS** | `0x40003B40 e59f0038 ldr r0,[pc,#0x38]`; effective pool `0x40003B48 + 0x38 = 0x40003B80`; word at `0x40003B80 = 0x40003498`; no `str`/word writer and no other code reference | Capstone; word-ref scan; consistent with T-017's "only static reference" |
| **T018-14** | `0x4001F8CC` is a 3-instruction handoff veneer (`ldr r3,=0x40E4AEB4; str r0,[r3]; b 0x40049D88`), not a function entry or the RTOS scheduler entry | **PASS** | `0x4001F8CC e59f3004 ldr r3,[pc,#4]`; `0x4001F8D0 e5830000 str r0,[r3]`; `0x4001F8D4 ea00a92b b 0x40049D88`; preceded by `0x4001F8C8 b 0x40049924`; followed by literal `0x40E4AEB4`; no prologue/return; only incoming edge is `0x40003B48 b` | Capstone; REA has no procedure at `0x4001F8CC`; `xrefs` empty |
| **T018-15** | The Q4 edge list below is the complete set of **static** connections among the reset path, the four addresses, scheduler/task structures, and the Linux handoff, within the searched scope | **PASS (bounded)** | §6; direct-branch, literal-chain, pointer, and word-ref scans; absent edges listed explicitly | Capstone + REA `xrefs` |
| **T018-16** | Which reset path (AMP Linux vs ThreadX app) actually runs on the camera is established by static analysis | **INCONCLUSIVE** | both paths are present and mutually exclusive at the MIDR[1:0] gate (`0x40000F40/0x40000F44` vs `0x40000F4C/0x40000F58` vs `0x40000F48/0x40001034`); no MPIDR read in the analysed reset path and no loader/partition evidence in this image | Capstone; no execution |

No claim in this task is based on a string alone. The ThreadX version banner is **DETECTED-only
corroboration**; the verdict rests on the `0x54485244` TCB magic and TCB field layout in executed
code. The `[CPU1]`/`bootm_linux` strings are corroboration for the ATAG and boot-manager code; the
ATAG magic writes and the `bootm_linux`/`amp_boot_main` control-flow are the evidence.

---

## 2. Q1 — Does the main application use ThreadX (or another RTOS), and can a scheduler and an initial application task be identified?

### 2.1 The ThreadX TCB identity is in executable code, not in a string

`FUN_4001F908` (Ghidra body `[0x4001F908,0x4001FAB0)`, 424 B) is a **thread-create-shaped**
routine. Its argument list is the ThreadX `tx_thread_create` shape: `(TCB, name, entry, entry_arg,
stack_start, stack_size, priority, preempt_threshold, time_slice, auto_start)`. The decisive
instructions:

```
0x4001F9D4 f=0x1F9D4  f10c0080  cpsid    i
0x4001F9DC f=0x1F9DC  e59f30dc  ldr      r3, [pc, #0xDC]      ; pool 0x4001FAC0 = 0x54485244
0x4001F9E0 f=0x1F9E0  e5843000  str      r3, [r4]             ; TCB+0x00 = TX_THREAD_ID
0x4001F9E4 f=0x1F9E4  e5913000  ldr      r3, [r1]             ; created-list count at 0x40E38114
0x4001F9F0 f=0x1F9F0  e59f30cc  ldr      r3, [pc, #0xCC]      ; 0x40E38110 = created-list head
0x4001FA00 f=0x1FA00  1593108c  ldrne    r1, [r3, #0x8C]      ; old list link (non-empty list)
0x4001FA04 f=0x1FA04  1583408c  strne    r4, [r3, #0x8C]      ; head link = new TCB
0x4001FA08 f=0x1FA08  15814088  strne    r4, [r1, #0x88]      ; old link = new TCB
0x4001FA0C f=0x1FA0C  15843088  strne    r3, [r4, #0x88]      ; new TCB +0x88 = head
0x4001FA14 f=0x1FA14  1584108c  strne    r1, [r4, #0x8C]      ; new TCB +0x8C = old link
0x4001FA70 f=0x1FA70  e121f002  msr      cpsr_c, r2           ; restore IRQ state
0x4001FA78 f=0x1FA78  eb00a8e8  bl       0x40049E20           ; resume/insert
```

The TCB fields written immediately before the magic are consistent with the documented ThreadX
`TX_THREAD` layout (field offsets are evidence, not a symbol claim):

| TCB offset | Instruction | Source register | ThreadX-shaped field |
|---:|---|---|---|
| `+0x00` | `0x4001F9E0 str r3,[r4]` | `0x54485244` | `tx_thread_id` (`TX_THREAD_ID`) |
| `+0x0C` | `0x4001F990 str r0,[r4,#0xC]` | stack start | `tx_thread_stack_start` |
| `+0x10` | `0x4001F99C str r0,[r4,#0x10]` | stack end | `tx_thread_stack_end` |
| `+0x14` | `0x4001F980 str lr,[r4,#0x14]` | stack size | `tx_thread_stack_size` |
| `+0x18` / `+0x1C` | `0x4001F9AC/0x4001F9B0` | time slice | `tx_thread_time_slice` / `tx_thread_new_time_slice` |
| `+0x28` | `0x4001F998 str r1,[r4,#0x28]` | name pointer | `tx_thread_name` |
| `+0x2C` | `0x4001F9A4 str r7,[r4,#0x2C]` | priority | `tx_thread_priority` |
| `+0x30` | `0x4001F984 str r3,[r4,#0x30]` | `3` | `tx_thread_state` |
| `+0x3C` | `0x4001F9B4 str r5,[r4,#0x3C]` | threshold | `tx_thread_preempt_threshold` |
| `+0x44` | `0x4001F9A0 str r2,[r4,#0x44]` | entry | `tx_thread_entry` |
| `+0x48` | `0x4001F970 str r3,[r4,#0x48]` | entry arg | `tx_thread_entry_parameter` |
| `+0x88` / `+0x8C` | `0x4001FA08/0x4001FA14` | list links | created-thread list |

`0x4001F9C8 ldr r1,[pc,#0xE8]` → `0x4004A06C`; `0x4001F9CC bl 0x40049DE4` builds the initial
stack frame:

```
0x40049DE4 f=0x49DE4  e590c010  ldr      ip, [r0, #0x10]     ; stack end
0x40049DF0 f=0x49DF0  e28cc001  add      ip, ip, #1
0x40049DF4 f=0x49DF4  e3ccc007  bic      ip, ip, #7
0x40049DF8 f=0x49DF8  e52c1004  str      r1, [ip, #-4]!       ; return/entry frame
0x40049DFC f=0x49DFC  e590100c  ldr      r1, [r0, #0xC]      ; stack start
0x40049E00 f=0x49E00  e92c000e  stmdb    ip!, {r1, r2, r3}
0x40049E10 f=0x49E10  e3a0301f  mov      r3, #0x1F            ; SVC mode
0x40049E14 f=0x49E14  e92c000c  stmdb    ip!, {r2, r3}
0x40049E18 f=0x49E18  e580c008  str      ip, [r0, #8]        ; tx_thread_stack_ptr
```

`0x40049E20` (the resume/insert routine) begins `push {r3,r4,r5,lr}; mrs r5,apsr; cpsid i` and
manipulates the TCB at `+0x4C`, `+0x64`, `+0x38`. This is function-level ThreadX scheduler
machinery, not a string match.

### 2.2 Scheduler initialization and start

`FUN_40003B84` initializes a scheduler data structure at `0x40E3807C`; its 32-entry array begins at
`+0x14` (`0x40E38090`) and is zeroed (0x80 bytes), with `0x20` at `+0x10` and bitmap bits at
`+0xA4`:

```
0x40003B84 f=0x3B84  e59f305c  ldr      r3, [pc, #0x5C]      ; 0x40E3807C
0x40003B88 f=0x3B88  e3a02000  mov      r2, #0
0x40003B8C f=0x3B8C  e3a01020  mov      r1, #0x20            ; 32 priorities
0x40003B90 f=0x3B90  e5832000  str      r2, [r3]
0x40003B94 f=0x3B94  e5832004  str      r2, [r3, #4]
0x40003B98 f=0x3B98  e5832008  str      r2, [r3, #8]
0x40003B9C f=0x3B9C  e583200c  str      r2, [r3, #0xC]
0x40003BA0 f=0x3BA0  e5831010  str      r1, [r3, #0x10]
0x40003BB4 f=0x3BB4  e782c000  str      ip, [r2, r0]         ; zero 0x80 bytes from +0x14
0x40003BBC f=0x3BBC  e3520080  cmp      r2, #0x80
0x40003BC0 f=0x3BC0  1afffff8  bne      0x40003BA8
0x40003BC4 f=0x3BC4  e59320a4  ldr      r2, [r3, #0xA4]
0x40003BCC f=0x3BCC  e3822401  orr      r2, r2, #0x1000000
0x40003BD0 f=0x3BD0  e3822802  orr      r2, r2, #0x20000
0x40003BE0 f=0x3BE0  e58320a4  str      r2, [r3, #0xA4]
```

`FUN_40021784` (called by `0x40049DB0 bl 0x40021784`) runs `FUN_40003B84` and then
`FUN_40003BEC`:

```
0x40021784 f=0x21784  e92d4008  push     {r3, lr}
0x40021788 f=0x21788  ebff88fd  bl       0x40003B84
0x4002178C f=0x2178C  ebff8916  bl       0x40003BEC
...
```

`0x40003BEC` creates the **"System Timer Thread"** with the TCB/entry/stack quoted in T018-4.
`0x40049D88` is the scheduler start: it clears the system-state word at `0x40D5DC58`, calls
`0x40021784`, calls `0x4001F8DC`, resets the word, and jumps to `0x40001A10` (the context-return /
launch path) — it does not return to `0x400037E8`. REA's pseudocode for `0x40049D88` additionally
shows VFP register saves to `[0x40E38AF4+0x98..0x190]` and a `0xE8BD8FF8`
(`pop {r3,r4,r5,r6,r7,r8,sb,sl,fp,pc}`) word written to `0x40E3807C` — context-switch/return
machinery. The pseudocode is a cross-check only; the start and return instructions quoted above
are the evidence.

### 2.3 Initial application task

The application entry is **`0x40003498`**, loaded by the boot function at `0x40003B40`:

```
0x40003B40 f=0x3B40  e59f0038  ldr      r0, [pc, #0x38]      ; pool 0x40003B80 = 0x40003498
0x40003B44 f=0x3B44  e8bd4ff8  pop      {r3,r4,r5,r6,r7,r8,sb,sl,fp,lr}
0x40003B48 f=0x3B48  ea006f5f  b        0x4001F8CC
0x4001F8CC f=0x1F8CC  e59f3004  ldr      r3, [pc, #4]         ; 0x40E4AEB4
0x4001F8D0 f=0x1F8D0  e5830000  str      r0, [r3]             ; [0x40E4AEB4] = 0x40003498
0x4001F8D4 f=0x1F8D4  ea00a92b  b        0x40049D88
```

The scheduler start calls `0x4001F8DC`, which creates the "BK" worker and posts the app entry as a
job:

```
0x4001F8E0 f=0x1F8E0  ebfff2dd  bl       0x4001C45C           ; create "BK" thread + queue
0x4001F8E4 f=0x1F8E4  e59f3018  ldr      r3, [pc, #0x18]      ; 0x40E4AEB4
0x4001F8F0 f=0x1F8F0  e5930000  ldr      r0, [r3]             ; 0x40003498
0x4001F8F4 f=0x1F8F4  ebfff312  bl       0x4001C544           ; post job
0x4001C544 f=0x1C544  e3a02000  mov      r2, #0
0x4001C548 f=0x1C548  eaffffed  b        0x4001C504
0x4001C504 f=0x1C504  e92d4007  push     {r0,r1,r2,lr}
0x4001C50C f=0x1C50C  e59f202c  ldr      r2, [pc, #0x2C]      ; 0x40E4AE48 (queue)
0x4001C514 f=0x1C514  e5920000  ldr      r0, [r2]
0x4001C524 f=0x1C524  e58d1004  str      r1, [sp, #4]
0x4001C530 f=0x1C530  e58dc000  str      ip, [sp]             ; ip = 0x40003498
0x4001C534 f=0x1C534  eb00379a  bl       0x4002A3A4           ; queue post
```

The "BK" thread entry `0x4001C40C` receives the job and calls it:

```
0x4001C40C f=0x1C40C  e92d4013  push     {r0,r1,r4,lr}
0x4001C410 f=0x1C410  e59f403c  ldr      r4, [pc, #0x3C]      ; 0x40E4AE48
0x4001C418 f=0x1C418  e5940000  ldr      r0, [r4]
0x4001C420 f=0x1C420  eb0037e9  bl       0x4002A3CC           ; queue receive
0x4001C42C f=0x1C42C  e59d0004  ldr      r0, [sp, #4]
0x4001C430 f=0x1C430  e59d3000  ldr      r3, [sp]
0x4001C434 f=0x1C434  e12fff33  blx      r3                   ; call 0x40003498
```

The creating call for the "BK" thread is:

```
0x4001C45C f=0x1C45C  e92d4030  push     {r4,r5,lr}
0x4001C480 f=0x1C480  e5850000  str      r0, [r5]             ; [0x40E4AE48] = system stack base
0x4001C484 f=0x1C484  eb0092dd  bl       0x40041000           ; queue init, name "BK_JOB"
0x4001C488 f=0x1C488  e2843f9b  add      r3, r4, #0x26C
0x4001C48C f=0x1C48C  e58d3000  str      r3, [sp]             ; stack_start
0x4001C490 f=0x1C490  e3a03a01  mov      r3, #0x1000
0x4001C494 f=0x1C494  e58d3004  str      r3, [sp, #4]         ; stack_size
0x4001C4A0 f=0x1C4A0  e28400b8  add      r0, r4, #0xB8       ; TCB
0x4001C4A4 f=0x1C4A4  e58d2014  str      r2, [sp, #0x14]     ; auto_start = 1 (r2 = 1)
0x4001C4B4 f=0x1C4B4  e59f1020  ldr      r1, [pc, #0x20]      ; 0x40ADD5CE "BK"
0x4001C4B8 f=0x1C4B8  e59f2020  ldr      r2, [pc, #0x20]      ; 0x4001C40C
0x4001C4C0 f=0x1C4C0  eb000d10  bl       0x4001F908           ; tx_thread_create-shaped
```

**Verdict Q1:** **ThreadX is the kernel** (PASS, function-level). A scheduler is identified at
`0x40003B84`/`0x40049D88`; the first thread created by this OS-init path is the **System Timer
Thread**; the initial
application entry is **`0x40003498`**, executed as a job on the **"BK"** thread (not a separate
TCB). The iCatch strings `ros_thread.c` / `sp5kOsThreadCreate` / `cur_thr` / `pri_map` are an API
wrapper and debug vocabulary; they do not contradict the ThreadX TCB identity. The ThreadX version
banner (DETECTED: `Copyright (c) 1996-2015 Express Logic Inc. * ThreadX Cortex-A7/GNU Version
G5.7.5.2 SN: 4142-271-1301`, at `0x40D5DC5C` / file `0xD5DC5C`) corroborates but is not the basis
of the verdict.

### 2.4 ThreadX vs "another RTOS" — strongest evidence for and against

**For ThreadX (function-level):**
1. `TX_THREAD_ID = 0x54485244` is written to TCB+0 (`0x4001F9DC/F9E0`).
2. TCB field offsets and the created-list links match the ThreadX `TX_THREAD` layout.
3. `0x40049DE4` builds a ThreadX-style initial stack frame with SVC CPSR `0x1F`; `0x40049E20`
   inserts/resumes with `cpsid i`.
4. `0x4001F908` argument order and `auto_start` handling are the `tx_thread_create` shape.
5. The version banner names Express Logic ThreadX G5.7.5.2 / Cortex-A7.

**Against / caveats:**
1. The visible API layer is iCatch "ROS"/"SP5K" (`ros_thread.c`, `sp5kOsThreadCreate`, `cur_thr`,
   `pri_map`); the ThreadX symbols are stripped, so the identity rests on structures, not names.
2. The "ThreadX ... IPC channel" strings in the WiFi/BT region (`0x40C0877C` etc.) are a **separate
   string cluster**; they are not used as evidence for the main scheduler.
3. The exact ThreadX version is DETECTED-only (banner), not proven by code.

---

## 3. Q2 — Does `0x4000148C` implement an AMP secondary-core Linux boot, and does it prepare or enter the zImage?

### 3.1 Function boundary and first basic blocks

`0x4000148C` is a Ghidra function: body `[0x4000148C,0x40001733)` plus the error-return block
`[0x4000175C,0x4000176F)`, 700 B, 22 basic blocks. Prologue:

```
0x4000148C f=0x148C  e92d45f0  push     {r4,r5,r6,r7,r8,sl,lr}
0x40001490 f=0x1490  e24dd034  sub      sp, sp, #0x34
0x40001494 f=0x1494  ee103fb0  mrc      p15, #0, r3, c0, c0, #5   ; MIDR
0x40001498 f=0x1498  e3130003  tst      r3, #3
0x4000149C f=0x149C  1a000002  bne      0x400014AC
0x400014A0 f=0x14A0  e59f02c8  ldr      r0, [pc, #0x2C8]          ; 0x40ADA52B "Enter error func"
0x400014A4 f=0x14A4  eb001800  bl       0x400074AC
0x400014A8 f=0x14A8  ea0000AE  b        0x40001768
0x400014AC f=0x14AC  e59f02C0  ldr      r0, [pc, #0x2C0]          ; 0x40ADA53D "[CPU1]amp_boot_main"
0x400014B0 f=0x14B0  eb0017FD  bl       0x400074AC
```

The function only runs its AMP body when `MIDR[1:0] != 0`; otherwise it prints "Enter error func"
and returns. The same `MIDR[1:0]` gate selects the reset hook (see §6).

### 3.2 CPU0→CPU1 mailbox / handshake

`r4 = 0x40D5DC40` (a shared AMP descriptor). The first two words are `0xFC` and `0x100`; the code
computes `((0xFC + 0x100) << 20) + 0x40004000 = 0x5FC04000` and polls a status word:

```
0x400014B4 f=0x14B4  e59f42BC  ldr      r4, [pc, #0x2BC]          ; 0x40D5DC40
0x400014B8 f=0x14B8  e300620B  movw     r6, #0x20B
0x400014BC f=0x14BC  e3005201  movw     r5, #0x201
0x400014C0 f=0x14C0  e894000A  ldm      r4, {r1, r3}              ; r1 = 0xFC, r3 = 0x100
0x400014C4 f=0x14C4  e0833001  add      r3, r3, r1
0x400014C8 f=0x14C8  e1a03a03  lsl      r3, r3, #0x14             ; << 20
0x400014CC f=0x14CC  e2833101  add      r3, r3, #0x40000000
0x400014D0 f=0x14D0  e2833901  add      r3, r3, #0x4000
0x400014D4 f=0x14D4  e5932000  ldr      r2, [r3]
0x400014D8 f=0x14D8  e1520006  cmp      r2, r6                    ; 0x20B (error)
0x400014DC f=0x14DC  1a000003  bne      0x400014F0
...
0x400014F4 f=0x14F4  e3520F82  cmp      r2, #0x208                ; 0x208
0x40001508 f=0x1508  e3530C02  cmp      r3, #0x200                ; 0x200
0x40001534 f=0x1534  f57ff04f  dsb      sy
0x40001538 f=0x1538  e894000C  ldm      r4, {r2, r3}
...
0x40001550 f=0x1550  e1530005  cmp      r3, r5                    ; 0x201
```

The CPU0-side boot manager uses the same mailbox **shape**: `0x40003200` writes `0x201` to
`(iVar5+iVar6)*0x100000 + 0x40004000`, later `0x200`, and waits for `0x300`:
`0x400032... str 0x201`, `0x400032... str 0x200`, `0x400033...` wait for `0x300`. The base operands
`iVar5/iVar6` come from `FUN_40002B38(0)`/`FUN_40002B68(0)` and were not resolved to `0xFC/0x100` in
this task. The address shape and status codes match, which is a **direct cross-function protocol
link**; the exact base operands remain a small unresolved item.

### 3.3 ATAG construction

The function builds a Linux `ATAG_CORE` + `ATAG_CMDLINE` list:

```
0x400015F4 f=0x15F4  e59fc19c  ldr      ip, [pc, #0x19C]          ; 0x54410001 ATAG_CORE
0x400015FC f=0x15FC  e3a03005  mov      r3, #5                    ; ATAG_CORE size
0x40001600 f=0x1600  e8841008  stm      r4, {r3, ip}              ; [r4]=5, [r4+4]=0x54410001
0x40001604 f=0x1604  e3a03000  mov      r3, #0
0x40001608 f=0x1608  e5843008  str      r3, [r4, #8]
0x4000160C f=0x160C  e584300c  str      r3, [r4, #0xC]
0x40001610 f=0x1610  e5843010  str      r3, [r4, #0x10]
0x40001614 f=0x1614  e2843014  add      r3, r4, #0x14
0x40001618 f=0x1618  e5853404  str      r3, [r5, #0x404]          ; ATAG end pointer
...
0x40001638 f=0x1638  e59f315c  ldr      r3, [pc, #0x15C]          ; 0x54410009 ATAG_CMDLINE
0x40001640 f=0x1640  e5843018  str      r3, [r4, #0x18]
0x40001644 f=0x1644  eb001D98  bl       0x40008CAC                ; strlen
0x40001650 f=0x1650  e5840014  str      r0, [r4, #0x14]           ; size
0x40001664 f=0x1664  eb001DA9  bl       0x40008D10                ; copy cmdline
```

The command line is assembled from the literal pool:

| Pool | Value | String |
|---:|---:|---|
| `0x4000178C` | `0x40ADA5D3` | `no_console_suspend=1` |
| `0x40001790` | `0x40ADA5BE` | `console=ttyS0,115200` |
| `0x40001794` | `0x40ADA593` | `%s %s %s mem=%dM icatmem=%dM  sharemem=%dM` |
| `0x40001798` | `0x54410001` | `ATAG_CORE` |
| `0x4000179C` | `0x54410009` | `ATAG_CMDLINE` |

### 3.4 MMU/cache teardown and the actual Linux entry

After the ATAG list is complete, the function writes status `0x300` to the mailbox, disables the
MMU and D-cache in SCTLR, sets the banked stacks, and executes a computed branch:

```
0x400016E4 f=0x16E4  f10c00c0  cpsid    if
0x400016E8 f=0x16E8  eb000400  bl       0x400026F0
0x40001704 f=0x1704  e5832000  str      r2, [r3]                  ; mailbox = 0x300
0x40001708 f=0x1708  f57ff04f  dsb      sy
0x4000170C f=0x170C  ee110f10  mrc      p15, #0, r0, c1, c0, #0   ; SCTLR
0x40001710 f=0x1710  e3c00005  bic      r0, r0, #5                ; clear M (bit0) and C (bit2)
0x40001714 f=0x1714  ee010f10  mcr      p15, #0, r0, c1, c0, #0
0x40001718 f=0x1718  f57ff04f  dsb      sy
0x4000171C f=0x171C  f57ff06f  isb      sy
0x40001720 f=0x1720  f57ff04f  dsb      sy
0x40001724 f=0x1724  e1a0d00a  mov      sp, sl
0x40001734 f=0x1734  e121f303  msr      sp_irq, r3
0x40001738 f=0x1738  e12df202  msr      sp_fiq, r2
0x4000173C f=0x173C  e125f302  msr      sp_abt, r2
0x40001740 f=0x1740  e127f302  msr      sp_und, r2
0x40001758 f=0x1758  e12fff36  blx      r6
```

`r6` is computed at `0x400016B4`/`0x400016C8`:

```
0x400016B4 f=0x16B4  e5926000  ldr      r6, [r2]                  ; r2 = 0x40E37C5C
0x400016C8 f=0x16C8  e2866902  add      r6, r6, #0x8000           ; r6 = [0x40E37C5C] + 0x8000
```

**This is an entry, not merely preparation.** The function has already built the ATAGs, turned
off the MMU/caches, and performs a computed branch to `[0x40E37C5C] + 0x8000`. The same
`+0x8000` convention is used by the CPU0-side kernel prep routine `FUN_40007760`:

```
0x40007760 f=0x7760  e92d4038  push     {r3,r4,r5,lr}
0x40007764 f=0x7764  e59f5050  ldr      r5, [pc, #0x50]           ; 0x40E37C5C
0x40007774 f=0x7764  ...       ...                                ; *[0x40E37C5C] + 0x8000
```

`FUN_40007760` uses `*DAT_400077BC + 0x8000` for kernel preparation/validation (`FUN_40007264` /
`FUN_400029C8`, whose exact roles were not further identified). The **shared base
word is `0x40E37C5C`**; `0x40007760` and `0x4000148C` independently use `base + 0x8000`.

### 3.5 Core release evidence: `ipc_power` writes the CPU1 entry into `0x3F004000`

The image also contains a command handler at `0x40301184` (registered as `"ipc_power"` in the
dispatch table at `0x40DF9234`; function pointer at `0x40DF9238`). It writes the CPU1 entry address
into a control block and raises a release flag:

```
0x40301184 f=0x301184  e92d4013  push     {r4,r5,r6,lr}
0x40301188 f=0x301188  e59f110c  ldr      r1, [pc, #0x10C]          ; 0x4000148C
0x4030118C f=0x30118C  e59f410c  ldr      r4, [pc, #0x10C]          ; 0x3F004000
0x40301190 f=0x301190  e3a05000  mov      r5, #0
0x40301194 f=0x301194  e3a06001  mov      r6, #1
0x40301198 f=0x301198  e24dd0e8  sub      sp, sp, #0xE8
0x4030119C f=0x30119C  e5841002  str      r1, [r4, #2]              ; [0x3F004002] = 0x4000148C
0x403011A0 f=0x3011A0  e5c46000  strb     r6, [r4]                  ; [0x3F004000] = 1
0x403011A4 f=0x3011A4  e5c45001  strb     r5, [r4, #1]              ; [0x3F004001] = 0
...
0x40301274 f=0x301274  e5c65000  strb     r5, [r6]                  ; clear flags
0x40301278 f=0x301278  e5c65001  strb     r5, [r6, #1]
0x4030127C f=0x30127C  e320f004  sev
0x40301280 f=0x301280  f57ff04f  dsb      sy
```

This is **direct evidence that the image contains code that releases/points CPU1 at `0x4000148C`**.
The control block at `0x3F004000` is a small descriptor (`byte0` flag, `byte1` status, word at
`+2` entry address); whether it is MMIO or shared RAM is not established by this image. The
`ipc_power` handler is a command/table entry, not necessarily the normal boot path, but it
demonstrates the release mechanism and the CPU1 entry value.

### 3.6 zImage load/entry: what can and cannot be derived

The zImage at original `[0x82C3D20,0x84C0D90)` (validated, `confirmed.md` item 14) has:

| Header | Value | Meaning |
|---|---:|---|
| `+0x24` | `0x016F2818` | ARM zImage magic |
| `+0x28` | `0x00000000` | start field (0) |
| `+0x2C` | `0x001FD070` | end field (2,084,976) |
| `+0x30` | `0x04030201` | not interpreted |

`end − start = 0x1FD070 = 2,084,976` = range length. **The header contains no load or entry
address.** `[0x40E37C5C]` is the shared base word read by both sides; its file value is
`0xE59F300C` (the encoding of `ldr r3,[pc,#12]`), and **no static writer of `0x40E37C5C` was
found by the targeted scan** (a runtime-computed write outside the analysed code is not excluded).
The seven word occurrences are at
`0x40001788`, `0x40003100`, `0x400031F0`, `0x40003408`, `0x400077BC`, `0x40007D68`, `0x40008B7C`;
the ones in the analysed code are read as a base.
Therefore:

- The **AMP Linux boot and entry** are supported (ATAGs, `bootm_linux`, `amp_boot_main`,
  MMU-off `blx`, core-release write of `0x4000148C`).
- The **exact numeric load/entry address is INCONCLUSIVE**: the base word is supplied by a boot
  stage outside this image, or is a code-template placeholder; the zImage header cannot supply it.
- The `+0x8000` offset is the kernel-entry convention shared by `FUN_40007760` and
  `amp_boot_main`; it is not a zImage header field.

**Strongest evidence for an AMP Linux boot:**
1. The function's own strings are `[CPU1]amp_boot_main`, `[CPU1]AMP BOOT ...`, and
   `[CPU1]wait cpu0 wakeup cpu1 to power on ...` (xrefs `0x400014AC/0x40001510/0x40001528`).
2. It writes `ATAG_CORE` (`0x54410001`) and `ATAG_CMDLINE` (`0x54410009`) and assembles
   `console=ttyS0,115200`, `no_console_suspend=1`, `mem=… icatmem=… sharemem=…` — Linux bootargs,
   not generic data.
3. It disables the MMU/D-cache (`SCTLR &= ~5`) and executes `blx r6` to
   `[0x40E37C5C]+0x8000` — an actual entry, not a prepared buffer.
4. The `ipc_power` handler writes `0x4000148C` to `0x3F004002` and raises a release flag — direct
   core-release evidence.
5. The CPU0-side `bootm_linux` uses the same mailbox/status protocol (`0x200/0x201/0x300`) and the
   same `[0x40E37C5C]+0x8000` convention.

**Strongest evidence against / limits:**
1. The exact base `[0x40E37C5C]` is a code-template word (`0xE59F300C`), no static writer found;
   the `blx` target cannot be matched to a zImage address.
2. The zImage header has no load/entry field, so there is no independent numeric corroboration.
3. The reset path reaches `0x4000148C` only when `MIDR[1:0] != 0`; whether the camera takes that
   path is not established (T018-16).
4. The `ipc_power` handler is a command-table entry; its use in the normal boot flow is not proven.

**Verdict Q2:** **PASS** for "an AMP-style secondary-core Linux boot that prepares and enters the
Linux image"; **INCONCLUSIVE** for the exact load/entry address. The function does not merely
prepare data another CPU could consume: it is the CPU1-side entry that builds the ATAGs, turns off
the MMU, and branches to the kernel entry. The CPU0-side `bootm_linux` prepares the kernel/ramdisk
and signals CPU1 on the same mailbox.

---

## 4. Q3 — What are `0x400037E8` and `0x40003498` at function level?

### 4.1 `0x400037E8` — real entry, board/hardware init + scheduler handoff

**Boundary.** Ghidra has no procedure at `0x400037E8` (reachability/function-discovery gap). The
entry is established by:
- `0x40001034 ea0009eb b 0x400037E8` — a direct branch target.
- `0x400037E8 e92d4ff8 push {r3,r4,r5,r6,r7,r8,sb,sl,fp,lr}` — a 10-register prologue.
- `0x40003B44 e8bd4ff8 pop {r3,r4,r5,r6,r7,r8,sb,sl,fp,lr}` — the matching epilogue.
- `0x40003B48 ea006f5f b 0x4001F8CC` — tail handoff; `0x40003B4C` begins a literal pool.

The body is a long board/hardware init: it saves/clears the `0x10000060..0x6C` block, writes
`0x10000034 = 0x400`, clears `0x10000409/0x40A`, calls `0x4000C664`, reads `0x10000838`, then
programs several `0x10000xxx`/`0x1000A000` registers, calls `0x4000DE0C`, `0x4001D42C`,
`0x4001D854`, `0x4001D89C`, `0x4001D0DC`, reads the state block at `0x40E38074`, configures
PLL/DRAM-related fields, calls `0x4000B630`, `0x4000F7B0`, `0x40001840`, `0x4000219C`,
`0x4001F898`, then loads `0x40003498` and tails into the scheduler handoff.

**Role grade:** **supported** as "board/hardware init function that ends by starting the ThreadX
scheduler with application entry `0x40003498`"; **over-interpreted** if named "the RTOS entry" —
the actual scheduler start is `0x40049D88`, reached through the `0x4001F8CC` veneer. The legacy
label "possible RTOS entry" is partially right (it starts the RTOS) but wrong at function level.

### 4.2 `0x40003498` — `sysAppInit`, the initial application initialization routine

**Boundary.** Ghidra body `[0x40003498,0x4000374B)`, 692 B, 11 basic blocks, prologue
`0x40003498 e92d4038 push {r3,r4,r5,lr}`. It ends at `0x40003744 e8bd4038 pop {r3,r4,r5,lr}` /
`0x40003748 ea002f73 b 0x4000F51C` with `r0 = 0x20` (Ghidra reports a terminal call to
`FUN_4000F51C`).

**First blocks.** It loads `r4 = 0x40E38074`, calls `0x4000B6D4(0x11)`, `0x4000DFF4`,
`0x400043D8`, formats `"sysAppInit: %x"` with `[r4]`, calls `0x4000E164(0, ..., [r4])` and
`0x4000E2E8(0, 0x1C200, 0, 0)`, checks `[r4+4]` (prints `main.c` error `0x2A1` on failure), sets
`[r4+4..7]`, reads `0x10000324` and compares with `0xD8`, then calls the subsystem init sequence
and prints `devInit`, `devInit1`, `devInit1 OK`, `devInit2`, `devInit2 OK`, `modeswInit`,
`sysgRes`, `cdspBootInit`, `resDone`, `appInit`, `appInit OK`, `appInit 2 OK`.

**Role grade:** **supported** as the initial application initialization routine (`sysAppInit`),
executed as the first job on the "BK" thread. It is **not** a scheduler and not a thread entry
with its own TCB in the observed path.

### 4.3 The `0x40003B80` slot — resolved

`0x40003B80` is a **literal-pool word** inside `0x400037E8`'s body:

```
0x40003B40 e59f0038  ldr r0, [pc, #0x38]   ; PC+8 = 0x40003B48; +0x38 = 0x40003B80
0x40003B80 40003498                         ; value = 0x40003498
```

It is **not** a writable table slot, not a function-pointer table, and has no second dereference.
The only code reference is `0x40003B40`; the only word reference is `0x40003B80` itself. T-017's
"only static reference is a pointer slot at `0x40003B80`" is correct only if "slot" means
"literal-pool word"; it is not a runtime slot that someone writes.

### 4.4 `0x4001F8CC` — the legacy "possible RTOS entry" is a veneer

```
0x4001F8C8 ea00a815  b        0x40049924          ; previous stub
0x4001F8CC e59f3004  ldr      r3, [pc, #4]        ; 0x40E4AEB4
0x4001F8D0 e5830000  str      r0, [r3]            ; store app entry
0x4001F8D4 ea00a92b  b        0x40049D88          ; scheduler start
0x4001F8D8 40e4aeb4                                ; literal
```

There is no prologue and no return; the only incoming edge is `0x40003B48 b`. It is a **handoff
veneer**, not a function entry and not the scheduler entry. The actual scheduler start is
`0x40049D88`.

**Verdicts Q3:**
- `0x400037E8`: **PASS** as a real function entry and board/hardware-init + scheduler-handoff
  routine; **over-interpreted** if named "the RTOS entry".
- `0x40003498`: **PASS** as `sysAppInit`, the initial application initialization routine; not a
  scheduler.
- `0x4001F8CC`: **PASS** as a 3-instruction handoff veneer; **over-interpreted** if named an RTOS
  entry.

---

## 5. Q4 — Control-flow connections supported by disassembly

### 5.1 Edge list

| # | Edge | Evidence (VA / file) | Evidence class | Status |
|---:|---|---|---|---|
| 1 | reset `0x40000EC0` → `0x40001180` | `0x40000EF0 bl 0x40001180` | direct BL | supported (T-015/T-016) |
| 2 | reset → `0x4000147C` → `0x4000143C` | `0x40000EF4 bl 0x4000147C`; `0x40001480 b 0x4000143C` | direct BL + B | supported |
| 3 | reset → `0x400017C0` | `0x40000F28 bl 0x400017C0` | direct BL | supported |
| 4 | reset → `0x4000148C` | `0x40000F4C ldr r0,[pc,#0x24]`→`0x40000F78 = 0x40000060`; `0x40000F50 ldr r0,[r0]`→`[0x40000060] = 0x4000148C`; `0x40000F54 cmp r0,#0`; `0x40000F58 bxne r0`; gate `0x40000F40 ands r0,r0,#3` / `0x40000F44 bne` | literal-load chain + computed branch; MIDR[1:0] != 0 | supported |
| 5 | reset → `0x400037E8` | `0x40001034 ea0009eb b 0x400037E8`, after the `0x40000F7C`/`0x40000FBC..0x40001030` MMIO-handshake block; only on the MIDR[1:0] == 0 path (`0x40000F48 b 0x40000F7C`) | direct B (fall-through) | supported (conditional) |
| 6 | `0x400037E8` → `0x4001F8CC` | `0x40003B40 ldr r0,[pc,#0x38]`→`0x40003B80 = 0x40003498`; `0x40003B44 pop {…,lr}`; `0x40003B48 b 0x4001F8CC` | direct B (tail) | supported |
| 7 | `0x400037E8` → `0x40003498` | `0x40003B40 ldr r0,[0x40003B80]` | literal load (data flow) | supported as data flow, **not** a call |
| 8 | `0x4001F8CC` → `0x40049D88` | `0x4001F8D4 ea00a92b b 0x40049D88` | direct B | supported |
| 9 | `0x40049D88` → `0x40021784` | `0x40049DB0 ebff5e73 bl 0x40021784` | direct BL | supported |
| 10 | `0x40021784` → `0x40003B84` | `0x40021788 ebff88fd bl 0x40003B84` | direct BL | supported |
| 11 | `0x40021784` → `0x40003BEC` | `0x4002178C ebff8916 bl 0x40003BEC` | direct BL | supported |
| 12 | `0x40003BEC` → `0x4001F908` | `0x40003C74 eb006f23 bl 0x4001F908` | direct BL; creates "System Timer Thread" | supported |
| 13 | `0x40049D88` → `0x4001F8DC` | `0x40049DBC ebff56c6 bl 0x4001F8DC` | direct BL | supported |
| 14 | `0x4001F8DC` → `0x4001C45C` | `0x4001F8E0 ebfff2dd bl 0x4001C45C` | direct BL; creates "BK" thread + queue | supported |
| 15 | `0x4001F8DC` → `0x4001C544` | `0x4001F8E4 ldr r3,=0x40E4AEB4`; `0x4001F8F0 ldr r0,[r3]`; `0x4001F8F4 ebfff312 bl 0x4001C544` | direct BL + data flow | supported |
| 16 | `0x4001C544` → `0x4001C504` | `0x4001C548 eaffffed b 0x4001C504` | direct B | supported |
| 17 | `0x4001C504` → `0x4002A3A4` | `0x4001C534 eb00379a bl 0x4002A3A4` | direct BL; queue post | supported |
| 18 | `0x4001C40C` → `0x40003498` | `0x4001C420 eb0037e9 bl 0x4002A3CC`; `0x4001C42C ldr r0,[sp,#4]`; `0x4001C430 ldr r3,[sp]`; `0x4001C434 e12fff33 blx r3` | indirect via queue message | supported |
| 19 | `0x4000148C` → Linux entry | `0x400016B4 ldr r6,[r2]` (`r2 = 0x40E37C5C`); `0x400016C8 add r6,r6,#0x8000`; `0x40001758 e12fff36 blx r6` | computed BLX + global base | supported, base unresolved |
| 20 | `0x40301184` → `0x4000148C` (data) | `0x40301188 ldr r1,=0x4000148C`; `0x4030118C ldr r4,=0x3F004000`; `0x4030119C str r1,[r4,#2]`; `0x403011A0/A4` flags; `0x4030127C sev` | data flow to core control block | supported |

### 5.2 Absent edges (explicitly searched)

| Edge | Result | Evidence |
|---|---|---|
| `0x4000148C` → `0x400037E8` | **NOT FOUND** | no direct branch and no word reference; they are alternative reset outcomes (MIDR gate vs `b 0x40001034`) |
| `0x400037E8` → `0x4000148C` | **NOT FOUND** | same |
| direct branch/call to `0x40003498` | **NOT FOUND** | only word reference is `0x40003B80`; the job is invoked through the queue `blx r3` at `0x4001C434` |
| direct branch to `0x4001F8CC` | **NOT FOUND** | only incoming edge is `0x40003B48 b`; no word reference |
| direct branch to `0x400037E8` other than `0x40001034` | **NOT FOUND** | first-256-KB direct-branch scan returns only `0x40001034` |
| writer of `0x40E37C5C` | **NOT FOUND** | seven word occurrences; no `str` with base `0x40E37C5C` was found in the targeted scan (runtime-computed writes not excluded) |
| zImage-numeric match to a Linux load/entry | **NOT FOUND** | zImage header has no load/entry field; base word is a code-template value |

**Q4 verdict:** **PASS (bounded).** The reset path has two mutually exclusive branches: the
MIDR[1:0] != 0 AMP Linux entry (`0x4000148C`) and the MIDR[1:0] == 0 ThreadX app path
(`0x400037E8` → `0x4001F8CC` → `0x40049D88`). The scheduler/task structures are reached only
through the ThreadX path; the Linux handoff is reached only through the AMP path. The two are not
co-located strings — they are separate code paths with direct branches and a shared mailbox.

---

## 6. Function index entries (liftable into `research/disassembly/function-index.md`)

| Runtime | File | Tentative role | Evidence (instruction level) | Confidence | Callers observed | Callees observed |
|---|---|---|---|---|---|---|
| `0x4000148C` | `0x148C` | CPU1 AMP Linux boot entry (`amp_boot_main`) | MIDR gate; `[CPU1]` strings; mailbox poll at `0x5FC04000`; ATAG_CORE/CMDLINE; `cpsid if`; SCTLR `bic #5`; `blx r6 = [0x40E37C5C]+0x8000` | **high** (function content) / **unknown** (numeric base) | reset `0x40000F58 bxne` (MIDR != 0); `ipc_power` writes its address to `0x3F004002` | `0x400074AC`, `0x40007E58`, `0x4000826C`, `0x40008B8C`, `0x40007240`, `0x40008CAC`, `0x40008D10`, `0x40002BC4`, `0x400026F0` |
| `0x400037E8` | `0x37E8` | board/hardware init + ThreadX scheduler handoff | prologue `e92d4ff8`; MMIO `0x10000xxx`; calls `0x4000C664`, `0x4000DE0C`, `0x4001D42C/854/89C/0DC`, `0x4000B630`, `0x4000F7B0`, `0x40001840`, `0x4000219C`, `0x4001F898`; `ldr r0,=0x40003498`; `b 0x4001F8CC` | **high** (entry/boundary), moderate (role) | reset `0x40001034 b` | `0x4001F8CC`, `0x40003498` (data), listed init callees |
| `0x4001F8CC` | `0x1F8CC` | handoff veneer (store app entry, jump to scheduler start) | `ldr r3,=0x40E4AEB4`; `str r0,[r3]`; `b 0x40049D88`; no prologue/return | **high** (content), over-interpreted if named entry | `0x40003B48 b` | `0x40049D88` |
| `0x40003498` | `0x3498` | `sysAppInit` / initial application initialization | prologue `e92d4038`; `"sysAppInit: %x"`, `"main.c"`; `0x10000324 == 0xD8`; calls devInit/devInit1/devInit2/modeswInit/sysgRes/cdspBootInit/resDone/appInit; tail `b 0x4000F51C` with `r0=0x20` | **high** (function content), high (initial app job) | `0x4001C434 blx r3` (via queue); literal at `0x40003B80` | `0x4000B6D4`, `0x4000DFF4`, `0x400043D8`, `0x4000E164`, `0x4000E2E8`, `0x4000EF40`, `0x4000F39C`, `0x4000F5B8`, `0x40012DA0`, `0x40013638`, `0x400189BC`, `0x4001B17C`, `0x4001C4E4`, `0x4001CD00`, `0x4000F51C` |
| `0x4001F908` | `0x1F908` | ThreadX `tx_thread_create`-shaped TCB initializer | `0x54485244` at TCB+0; TCB field set; `cpsid i`; created-list insert; `bl 0x40049DE4`; `bl 0x40049E20` | **high** (ThreadX identity), high (create routine) | `0x40003BEC`, `0x4001C45C`, many others | `0x40049DE4`, `0x40049E20`, `0x40049FC8` |
| `0x40003B84` | `0x3B84` | scheduler data/priority-table init | zeros 0x80 bytes at `0x40E38090`; `[0x40E3808C]=0x20`; sets bits in `[0x40E380D0]` | moderate-high | `0x40021788` | none |
| `0x40003BEC` | `0x3BEC` | creates "System Timer Thread" | TCB `0x40E385D4`; name `0x40ADA838`; entry `0x4001FAD8`; stack `0x40E381CC`/`0x400`; `bl 0x4001F908` | **high** (content) | `0x4002178C` | `0x4001F908` |
| `0x40049D88` | `0x49D88` | ThreadX scheduler start / context-switch launch | clears `0x40D5DC58`; `bl 0x40021784`; `bl 0x4001F8DC`; `b 0x40001A10` | **high** (start), moderate (exact ThreadX name) | `0x4001F8D4 b` | `0x40071DF0`, `0x40021784`, `0x4001F8DC` |
| `0x4001F8DC` | `0x1F8DC` | first-worker / app-job setup | `bl 0x4001C45C`; `ldr r0,[0x40E4AEB4]`; `bl 0x4001C544`; `b 0x4002106C` | **high** (content) | `0x40049DBC` | `0x4001C45C`, `0x4001C544`, `0x4002106C` |
| `0x4001C45C` | `0x1C45C` | creates "BK" worker + `BK_JOB` queue | `str r0,[0x40E4AE48]`; `"BK_JOB"`; TCB `r4+0xB8`; name `"BK"`; entry `0x4001C40C`; stack `r4+0x26C`/`0x1000`; auto-start 1; `bl 0x4001F908` | **high** (content) | `0x4001F8E0` | `0x40041000`, `0x4001F908` |
| `0x4001C40C` | `0x1C40C` | "BK" worker loop (job dispatcher) | `bl 0x4002A3CC` (queue receive); `ldr r3,[sp]`; `blx r3`; `[FATAL]bkjob err%d` on error | **high** (content) | thread entry (no direct branch) | `0x4002A3CC`, arbitrary job entry (0x40003498 initially) |
| `0x40301184` | `0x301184` | `ipc_power` command handler / CPU1 release | writes `0x4000148C` to `0x3F004002`; flags at `0x3F004000/1`; `sev`/`dsb`; dispatch table `0x40DF9238` | **high** (content), moderate (normal-boot role) | command table `0x40DF9234 "ipc_power"` | `0x40004064`, `0x4000CDF0`, `0x402F38E0`, `0x402F38E4`, `0x4000C450` |

---

## 7. Boot architecture supported by disassembly

**Stage labels:** confirmed-supported / provisional / unknown. "Confirmed" means the instruction
content and control-flow edge are reproduced; it does **not** mean the stage runs on the camera.

```
vector word 0 @ 0x40000000
  -> reset 0x40000EC0                         [confirmed-supported; T-012/T-017]
       MIDR, stacks, 0x40001180 cache/TLB,
       0x4000147C -> 0x4000143C MMU setup,
       0x400017C0 MMIO init                     [confirmed-supported; T-015/T-016]
       MIDR[1:0] gate @ 0x40000F40/F44
         != 0: 0x40000F4C/F50/F58 bxne -> 0x4000148C
                CPU1 amp_boot_main
                mailbox 0x5FC04000 (0x20B/0x208/0x200/0x201)
                ATAG_CORE/CMDLINE + bootargs
                cpsid if; SCTLR &= ~5; banked SPs
                blx [0x40E37C5C]+0x8000          [confirmed-supported code;
                                                   exact base unknown]
         == 0: 0x40000F7C MMIO handshake
                0x40001034 b 0x400037E8
                board/hardware init (0x10000xxx, PLL/DRAM)
                0x40003B40 ldr r0,=0x40003498
                0x40003B48 b 0x4001F8CC
                0x4001F8D4 b 0x40049D88
                scheduler start
                  0x40049DB0 bl 0x40021784
                    0x40003B84 scheduler table init
                    0x40003BEC System Timer Thread (0x4001FAD8)
                  0x40049DBC bl 0x4001F8DC
                    0x4001C45C "BK" thread + BK_JOB queue
                    0x4001C544(0x40003498,0) queue job
                    0x4001C40C BK loop -> blx 0x40003498
                      sysAppInit: devInit... cdspBootInit...
                                                       [confirmed-supported code;
                                                        runtime selection provisional]
```

**Shipped capability vs observed-in-code behaviour.**
- **Shipped capability:** a ThreadX kernel, a CPU1 AMP Linux boot entry, an ATAG/bootargs builder,
  an `ipc_power` core-release handler, and a `sysAppInit` application initialization routine.
- **Observed in code:** the two mutually exclusive reset outcomes and their exact edges. **No
  execution was observed.** Which outcome the camera takes depends on the runtime MIDR value, a
  loader-patched hook, or a core/strap state not visible in this image (T018-16).

---

## 8. Result and grade summary

| Question | Result | Grade |
|---|---|---|
| **Q1 — ThreadX?** | **Yes.** `FUN_4001F908` writes `TX_THREAD_ID = 0x54485244` and a ThreadX-shaped TCB; `0x40003B84`/`0x40049D88` are scheduler init/start; the iCatch "ROS/SP5K" strings are a wrapper layer. | **PASS (function-level)** |
| **Q1 — scheduler?** | **Yes.** Scheduler table init `0x40003B84`; start `0x40049D88`; context frame build `0x40049DE4`; resume `0x40049E20`; IRQ/exception context save/restore at `0x400018A0`. | **PASS** |
| **Q1 — initial task?** | **Yes, with a precise distinction.** First thread created by the OS-init path = **System Timer Thread** (TCB `0x40E385D4`, entry `0x4001FAD8`, stack `0x400`); "BK" worker = TCB `r4+0xB8`, entry `0x4001C40C`, stack `0x1000`; initial application entry `0x40003498` is queued as a job and invoked at `0x4001C434 blx r3`, not given its own TCB. | **PASS** |
| **Q2 — AMP Linux boot?** | **Yes.** `0x4000148C` is CPU1 `amp_boot_main`; it builds ATAG_CORE/CMDLINE, disables MMU/D-cache, and `blx` to `[0x40E37C5C]+0x8000`. `ipc_power` writes `0x4000148C` to `0x3F004002` and raises a release flag. | **PASS (AMP boot/entry)** |
| **Q2 — exact zImage load/entry?** | **Not derivable.** Header has no load/entry; `[0x40E37C5C]` file value is a code-template word (`0xE59F300C`), no static writer found by the targeted scan; the `+0x8000` kernel-entry convention is shared with `FUN_40007760`. | **INCONCLUSIVE** |
| **Q3 — `0x400037E8`?** | Real entry `[0x400037E8,0x40003B4C)`; board/hardware init ending in ThreadX scheduler handoff. Not the scheduler entry. | **PASS (boundary/role); over-interpreted if named "RTOS entry"** |
| **Q3 — `0x40003498`?** | `sysAppInit` application initialization routine; runs as the first job on the BK thread. The `0x40003B80` slot is a literal pool word, not a writable table slot. | **PASS** |
| **Q4 — connections?** | Reset has two mutually exclusive paths: AMP Linux (`0x4000148C`) and ThreadX app (`0x400037E8` → `0x4001F8CC` → `0x40049D88` → `0x40021784`/`0x4001F8DC`). The app entry `0x40003498` is reached by queue data flow, not a direct call. | **PASS (bounded)** |
| **Runtime path selection** | Both paths are shipped; which runs is not established. | **INCONCLUSIVE** |

---

## 9. Remaining uncertainty

1. **Exact Linux base/entry.** `[0x40E37C5C]` is a shared global read by `0x4000148C` and
   `FUN_40007760`; its file value is `0xE59F300C`, no static writer found by the targeted scan. The zImage header has
   no load/entry. The actual base is supplied by a boot stage outside this image or by a
   loader-patched word.
2. **How CPU0/CPU1 select the two reset paths.** The analysed reset path gates on `MIDR[1:0]`
   (revision bits), not on `MPIDR`; no `MPIDR` read was observed in that path. A loader-patched hook
   at `0x40000060`, a core strap, or a chip-revision difference could select the path. This is not
   resolved statically.
3. **`0x3F004000` semantics.** The `ipc_power` handler writes a descriptor there; whether it is
   MMIO, shared RAM, or a boot-ROM mailbox is not established. The handler is a command-table
   entry (`ipc_power`), not necessarily the normal release path.
4. **ThreadX version.** The banner says G5.7.5.2 / Cortex-A7; the code proves ThreadX-shaped
   structures but not the exact version string.
5. **Wrapper vs kernel.** The visible API layer is iCatch ROS/SP5K; the ThreadX symbols are
   stripped. The division of labor between the wrapper and the kernel is not mapped.
6. **`0x400037E8` MMIO block identity.** The register block `0x10000xxx`/`0x1000A000` is not
   identified from a public SoC map; the role "board/hardware init" is supported, the specific
   peripheral names are not.
7. **Physical load address.** Inherited H9a: the link/virtual base `0x40000000` is PROVISIONAL
   (strong); the physical address is UNKNOWN.

---

## 10. Failures, tool limitations, and self-audit

1. **Ghidra has no procedure at `0x400037E8`, `0x4001F8CC`, `0x40301184`.** REA
   `resolve_containing_procedure` returns `not_in_procedure`; `procedure_info` returns
   `invalid_request`. This is a reachability/function-discovery gap, not invalid code. All three
   were force-decoded per word with Capstone; `0x400037E8`'s boundary was established from its
   prologue/epilogue pair and the `0x40001034 b` target.
2. **`procedure_pseudo_code(0x4002106C)` returns the body of `FUN_4001F8DC`.** Ghidra folds the
   `0x4001F900 b 0x4002106C` tail call into the caller. This is a **new** REA/Ghidra limitation for
   this task; the report uses the assembly at `0x4002106C` only as a tail target, not as a distinct
   pseudocode body. (The earlier T-017 limitation "tail-called function body is non-contiguous"
   is the same class.)
3. **`xrefs(0x40003B80)` returns `[]`** even though `0x40003B40` loads the literal at
   `0x40003B80`. Ghidra never decoded that region, so the reference is not in its reference
   manager. The word/literal scan in the script is the authority here.
4. **`xrefs` on strings was decisive** (`0x40ADA838` → `0x40003C64`, `0x40ADA50A` →
   `0x40003280`, etc.), but string xrefs are used only to find code, not to prove identity. The
   ThreadX verdict rests on the TCB magic/layout.
5. **`0x40E37C5C` is a runtime data word in a code-template area.** The file bytes at
   `0x40E37C5C` (`0xE59F300C`) look like the first instruction of a stub. The function
   `0x4000148C` and `FUN_40007760` read it as a base pointer. No writer was found; the actual
   value is not statically derivable. This is reported as INCONCLUSIVE, not guessed.
6. **The `0x3F004000` write is unaligned** (`str r1,[r4,#2]`). A32 permits this encoding; whether
   the target is a normal RAM descriptor or a device register is not established. The write is
   quoted exactly; no MMIO identity is claimed.
7. **The first `0x40003B40`/`0x40003B80` analysis initially treated the slot as a table pointer.**
   The prologue/epilogue match (`0x400037E8`/`0x40003B44`) corrected this: it is the function's own
   literal pool. The T-017 phrase "pointer slot" is reinterpreted as "literal-pool word" in this
   report; this is a **correction**, not a contradiction of T-017's raw observation.
8. **No execution was performed.** "Jump/enter" statements are static instruction semantics; they
   do not claim the camera actually executes that path.

---

## 11. Reproducible artifacts

| Artifact | Notes |
|---|---|
| `scripts/disassembly/t018_rtos_amp.py` | **Final deterministic reproduction.** Verifies hash, prints target boundaries, 0x4000148C ATAG/MMU/jump evidence, 0x40003498 strings/calls, ThreadX TCB magic/layout, scheduler/start/task path, `ipc_power` release write, zImage header, and positive/negative xrefs. Exits 2 on any assertion mismatch. Read-only. SHA-256 `cf66774183d1ab99043cff905dc29e5ebd7d59db411e35f34e554f3aef484813`. |
| `scripts/disassembly/t018_probe.py` … `t018_probe8.py` | Exploratory probes kept for audit: region dumps, literal resolution, string/xref scans, branch scans, forced per-word decode. Not required to reproduce the final claims; the final script contains the decisive evidence. |
| `research/disassembly/T-018-rtos-amp.md` | This report. |

**REA settings actually applied:** `open_binary` `{path: "…/main-app_…bin", format: "raw-binary",
architecture: "arm", entry_point: "0x40000000", provider_id: "ghidra"}` → provider Ghidra 12.1.4,
language `ARM:LE:32:v7`, mapping `[0x40000000,0x40E38400)`, digest equal. `close_binary` was not
called with a snapshot (ephemeral session). The final script's output is deterministic; run:

```
python3 scripts/disassembly/t018_rtos_amp.py
```

The zImage header read uses `open(...,"rb")` + `seek` only; no extraction, decompression, or write.

---

## 12. Proposed shared-findings wording (for the lead; not applied)

**`findings/hypotheses.md` — replace H9c (proposed exact wording):**

> **H9c — ThreadX kernel + AMP Linux boot (T-018, PROVISIONAL pending T-019).** The 2.00 main-app
> image contains a **ThreadX** kernel. `FUN_4001F908` is a `tx_thread_create`-shaped routine: it
> writes `TX_THREAD_ID = 0x54485244` (`0x4001F9DC/F9E0`) and ThreadX-shaped TCB fields
> (stack start/end/size at +0xC/+0x10/+0x14, name +0x28, priority +0x2C, state +0x30,
> preempt-threshold +0x3C, entry +0x44, entry arg +0x48, created-list links +0x88/+0x8C);
> `0x40049DE4` builds the ThreadX-style initial stack frame. `FUN_40003B84` initializes a 32-entry
> scheduler table; `0x40049D88` is the scheduler start; `0x40021784` creates the
> **"System Timer Thread"** (TCB `0x40E385D4`, entry `0x4001FAD8`, stack `0x400`). The initial
> application entry `0x40003498` (`sysAppInit`) is queued as a job to the **"BK"** thread
> (TCB `r4+0xB8`, entry `0x4001C40C`, stack `0x1000`) and invoked at `0x4001C434 blx r3`. The
> iCatch `ros_thread.c`/`sp5kOsThreadCreate`/`cur_thr` strings are an API/debug wrapper, not a
> competing kernel. `0x4000148C` is the CPU1-side **AMP Linux boot entry** (`amp_boot_main`): it
> waits for the CPU0 mailbox at `0x5FC04000`, builds `ATAG_CORE` (`0x54410001`) and `ATAG_CMDLINE`
> (`0x54410009`) with `console=ttyS0,115200`, `no_console_suspend=1`, and
> `mem=… icatmem=… sharemem=…`, disables MMU/D-cache, and `blx` to `[0x40E37C5C]+0x8000`. A
> separate `ipc_power` handler (`0x40301184`, dispatch table `0x40DF9234`) writes `0x4000148C` to
> `0x3F004002` and raises a release flag, then `sev`/`dsb` — direct core-release evidence.
> `0x400037E8` is a board/hardware init function ending in the scheduler handoff, **not** the
> scheduler entry; `0x4001F8CC` is a 3-instruction handoff veneer, **not** a function entry.
> **Exact Linux load/entry address remains UNKNOWN:** `[0x40E37C5C]` is a shared base word read by
> both sides; its file value `0xE59F300C` is a code-template word, no static writer was found by
> the targeted scan, and
> the zImage header has no load/entry field. The `+0x8000` kernel-entry convention is shared by
> `0x4000148C` and `FUN_40007760`. **Falsifiable check:** find the writer of `0x40E37C5C`/the
> `0x3F004000` descriptor in the boot/loader component, or show the runtime CPU1 entry value.

**`findings/confirmed.md` — proposed addition (T-018, to be validated by T-019):**

> **17. ThreadX scheduler and AMP Linux boot in the 2.00 main app (T-018, bounded).** In the
> extracted main-app image (SHA-256 `80350bd2…`), `FUN_4001F908` writes `TX_THREAD_ID = 0x54485244`
> into a ThreadX-shaped TCB and implements a `tx_thread_create`-shaped API; `FUN_40003B84`/
> `0x40049D88` are scheduler init/start; `0x40003BEC` creates the "System Timer Thread"
> (entry `0x4001FAD8`, TCB `0x40E385D4`, stack `0x400`); the initial application entry
> `0x40003498` (`sysAppInit`) is a queued job on the "BK" thread (entry `0x4001C40C`, stack
> `0x1000`) invoked at `0x4001C434 blx r3`. `0x4000148C` is the CPU1 `amp_boot_main`: it builds
> ATAG_CORE/ATAG_CMDLINE bootargs, disables MMU/D-cache and `blx` to `[0x40E37C5C]+0x8000`; an
> `ipc_power` handler (`0x40301184`) writes `0x4000148C` to the `0x3F004000` descriptor and raises
> a release flag. `0x400037E8` is a board/hardware init function that ends in the scheduler
> handoff, not the scheduler entry; `0x4001F8CC` is a 3-instruction handoff veneer. The exact
> Linux load/entry address is INCONCLUSIVE (base word not written in this image; zImage header has
> no load/entry).

**`research/disassembly/function-index.md` — proposed additions:** the §6 rows. Do not promote
the finer ThreadX field names or the `0x10000xxx` peripheral identities.

**`findings/failed-attempts.md` — proposed entry:** "T-018: `0x4001F8CC` was initially treated as
a function entry ('possible RTOS entry'); prologue/return analysis shows it is a 3-instruction
handoff veneer. `0x40003B80` was initially treated as a writable pointer slot; it is the literal
pool word of the `0x400037E8` function, loaded at `0x40003B40`."

---

## 13. Single best next experiment

**Question:** what initializes the shared Linux base word at `0x40E37C5C` and the CPU1 control
block at `0x3F004000`?

**Experiment (bounded, read-only):** scan the **boot/loader component** (candidate A
`firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, and the container's `firstburn`/U-Boot
region if present) for:
1. writes to `0x3F004000`/`0x3F004002` or to `0x40E37C5C` (literal-pool + `str`/`strb` resolution),
2. a secondary-core release sequence (`sev`/`dsb` after a boot-address write, or a power/reset
   controller write),
3. any literal equal to a plausible zImage load address (e.g. `0x8000000`/`0x8800000`) or to
   `0xE59F300C`-class template words.

This is the smallest experiment that can resolve the **exact Linux load/entry address** and the
normal AMP release path. It uses only read-only static analysis and does not require executing or
extracting anything new. If candidate A contains no such write, the next bounded step is a
read-only scan of the container's boot-loader region (`firstburn`/U-Boot), not the whole firmware.

**Why not the zImage?** Decompressing or executing the zImage is outside the approved scope and
would not by itself identify the base word; the writer is in the boot/loader side.
