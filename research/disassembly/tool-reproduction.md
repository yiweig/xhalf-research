# T-012 tool reproduction — executable-candidate verification

**Scope of this file:** what was run, with which tools, how to repeat it, and what was deliberately *not* run.
Companion report: `research/disassembly/executable-candidates.md`.
This task performed **no extraction, no REA, no Ghidra import, no execution** of firmware bytes.

---

## 1. Environment

| Item | Value |
|---|---|
| Platform | macOS (darwin), zsh |
| Python | 3.14.6 (`/Library/Frameworks/Python.framework/Versions/3.14`) |
| Disassembler | **Capstone 5.0.7**, Python bindings — pre-installed; nothing installed for this task |
| Other disassembler present | `/usr/bin/objdump` = Apple LLVM 21.0.0 — **not used** for decode (LLVM's raw-binary ARM mode is awkward and Capstone is sufficient); recorded so the choice is explicit |
| Not present / not used | `ghidra`, `radare2`, `rizin`, `arm-none-eabi-objdump`, `aarch64-elf-objdump`, `lief` |
| Hashing | Python `hashlib`; `shasum -a 256`; `dd`; `tail`/`head` |

Nothing was installed, upgraded, or downloaded.

---

## 2. Primary script

`scripts/disassembly/verify_exec_candidates.py`

- SHA-256: `3442cb840e4e63589d2aaf90cd8f69d43d1b4597f91d729e4c8ff9646807f6a8`
- 465 lines, Python 3.14 stdlib + Capstone.
- Deterministic: two consecutive runs produced byte-identical 214-line output (`cmp -s` → equal).
- Read-only: opens `firmware/original/2.00/FPUPDATE.DAT` with mode `"rb"`, `seek()`+`read()` only, every range
  bounds-checked against the file size; writes only to stdout. It also reads the other three images read-only for
  §2.5 of the report.
- Fails loudly: exits non-zero if the source file size or SHA-256 differs from the expected values, or if any
  read is out of bounds.

Run:

```
python3 scripts/disassembly/verify_exec_candidates.py
```

What it prints, in order: file size/hash + Capstone version; header slots `[0x10,0x2C)`; candidate A range
arithmetic/hash/first 16 words/manual branch decode/vector entries; candidate B (the same, plus vector table);
range boundaries vs container structures; marker occurrence search; 256-instruction ARM-LE windows at four
addresses; the three negative-control decodes on the same bytes; the load-base pointer probe; the cross-version
check of A.

Implementation notes (for a re-implementer):

- A32 branch decode is implemented independently of Capstone:
  `cond == 0xE`, bits 27:25 `== 0b101`, `target = pc + 8 + (imm24 << 2)`.
- The "opcode class" column in the report's word tables is a **bit-pattern** classifier (B/BL, MRS cpsr/spsr,
  CPS, MSR reg/imm, LDR/STR, LDM/STM, data-proc), not a disassembler result.
- The load-base probe uses a **resynchronising** sweep: Capstone's generator stops at the first byte sequence it
  cannot decode, so the sweep restarts 4 bytes later. Without resync, B yields 0 LDR literals because it stops at
  the ASCII banner at `+0x50`. Counts of instructions and resyncs are printed so the coverage is visible.

---

## 3. Second-toolchain hash checks (independent of the script)

Exact commands and outputs for the 2.00 image.

```
$ shasum -a 256 firmware/original/2.00/FPUPDATE.DAT
3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68  firmware/original/2.00/FPUPDATE.DAT
$ stat -f '%z' firmware/original/2.00/FPUPDATE.DAT
165795434
```

Candidate A, `[0x200, 0xA2C00)` = 1301 sectors of 512 B:

```
$ dd if=firmware/original/2.00/FPUPDATE.DAT bs=512 skip=1 count=1301 2>/dev/null | shasum -a 256
4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976  -
```

Candidate B, `[0x8FE3D20, 0x9E1C120)` (14,910,464 B):

```
$ tail -c +$((0x8FE3D20+1)) firmware/original/2.00/FPUPDATE.DAT | head -c 14910464 | shasum -a 256
80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923  -
```

Negative control (same length, start shifted by 4 — must differ, and does):

```
$ dd if=firmware/original/2.00/FPUPDATE.DAT bs=512 skip=1 count=1301 2>/dev/null \
    | tail -c +5 | head -c 666108 | shasum -a 256
2fd5b75240ade1eb0ac969492d18c69e7f3bb668171d98450a415f16c81752c9  -
```

All three piped commands write no files (`-` output); `dd`/`tail`/`head` read the original in place.

---

## 4. Read-only guarantees / audit

- `firmware/original/*/FPUPDATE.DAT` mtimes before and after all work: `Nov 11 09:30:15 2026`, sizes unchanged
  (162,254,474 / 163,727,242 / 163,630,698 / 165,795,434).
- `git status --porcelain` shows no modification under `firmware/` or `findings/`. (An unrelated modification to
  `research/task-board.md` and an untracked `scripts/firmware-format/linux_components.py` exist in the working
  tree from the parallel T-013 session; they are not mine and were not touched.)
- No carved binary, temp image, or extracted fragment was created. The only writes were this directory and
  `scripts/disassembly/`.

---

## 5. What was NOT done (by instruction)

| Not done | Reason |
|---|---|
| Copying any firmware byte to a file | T-012 permissions: in-place only; extraction is a separate approval gate |
| REA import / Ghidra project | Owner instruction for this task: evidence first, then request extraction |
| Executing or emulating any byte | Project guardrail |
| Function naming / call-graph construction | Explicit budget limit ("do not map functions") |
| Verifying ThreadX/AMP claims | Explicitly out of scope (future T-015) |
| Decrypting or interpreting trailer/`DRAMPAR3V`/`DRAMPAR` semantics | Out of scope (T-013/H4) |

---

## 6. Known limitations of the instruments

1. **"0 undefined instructions" is weak** for A32 — most 32-bit words decode as *some* ARM instruction. It is
   reported but not relied on; the discriminating evidence is structural (vector tables), semantic (CP15/MIDR,
   CPSR, banked stacks) and statistical (pointer-literal density).
2. **Linear sweep needs resynchronisation** in both images because of data islands (B has the ASCII banner at
   `+0x50`; A has zero-filled pools). The report states when a window stopped and why (`stop@… word=… ascii=…`).
3. **Load-base probe is statistical**, not a proof by dereference. The attempt to strengthen it via
   "literal consumed as base register within 4 instructions" produced a control rate (60%) higher than the
   in-range rate (6.6% / 12.3%), which shows that test is dominated by misdecoded data and is therefore
   discarded. Recorded so it is not repeated.
4. **ARMv7 vs ARMv8-A (A32) is not discriminable** with the instructions seen; Capstone decodes the startup code
   the same way for both, and the legacy Ghidra-v8 warning is a tooling note, not byte evidence.
5. Capstone's per-instruction `group()` flags were used only to count jumps/calls; all branch *targets* in the
   tables were computed from the immediate operand and cross-checked against the manual decoder.
