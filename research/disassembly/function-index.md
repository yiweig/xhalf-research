# Function index — candidate B (2.00 main application), T-015 first pass

**Scope:** only the reset routine's first 64 words and its immediate callees. Roles are **tentative
labels**, not symbol names or verified purposes. Full evidence: `research/disassembly/rea-first-pass.md`.

**Binary:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B,
SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`.
**Assumptions:** ARM A32 little-endian; file offset 0 ↔ runtime `0x40000000` (H9a, PROVISIONAL — now
supported by a pointer chain and a VBAR constant, still not physically proven). File offset = runtime −
`0x40000000`.

| Runtime | File | Tentative role | Evidence | Confidence | Xrefs observed | Callers observed | Callees observed |
|---|---|---|---|---|---|---|---|
| `0x40000EC0` | `0x0EC0` | Reset handler / early boot | vector word 0 `b`; MIDR; banked SP; `VBAR=0x40000000`; MMIO handshake | high (identity) / moderate (sequence) | 1 in (JUMP from `0x40000000`) | `0x40000000` | `0x40001180`, `0x4000147C`, `0x400017C0`, computed `0x4000148C` |
| `0x40001180` | `0x1180` | Cache/TLB maintenance helper | CP15 `c8,c7,1` ×2; `c7,c5,6`; DMB/DSB/ISB; early flag at `0x10000100` | moderate | 1 in (call from `0x40000EF0`) | `0x40000EF0` | `0x400010A0`, `0x4000114C` |
| `0x4000147C` | `0x147C` | CPU-variant veneer → MMU setup | `mov r0,#1`; `b 0x4000143C`; sibling entry `r0=2` at `0x40001484` | moderate | 1 in (call from `0x40000EF4`) | `0x40000EF4` | `0x4000143C` |
| `0x4000143C` | `0x143C` | CP15 MMU/control setup | ACTLR `0x6040`; TTBR0 `0x3F00404A`; TTBCR; DACR=1; SCTLR `0x20C5187D` | high (MMU config) / low (policy) | 2 in (veneers) | `0x4000147C`, `0x40001484` | none |
| `0x400017C0` | `0x17C0` | One-time MMIO init (`0x10402000` block) | guard bit; writes `1`,`0xFF`; six words to `0x10401400..1C` | moderate (init) / low (device) | 1 in (call from `0x40000F28`) | `0x40000F28` | none |
| `0x4000148C` | `0x148C` | Variant-specific init continuation (hook) | reached via `[0x40000060]`; prologue; MIDR re-read; `bl 0x400074AC` | moderate (entry) / low (purpose) | 1 computed in (`bxne` at `0x40000F58`) | `0x40000F58` (computed) | `0x400074AC` |

**Cross-reference caveat:** counts are those visible in the decoded window only. An exhaustive xref pass
over 14.9 MB was explicitly out of budget; `procedure_callers` in REA is unreliable here because the reset
entry is reached by a jump, not a call.

**Second veneer `0x40001484`** (`mov r0,#2; b 0x4000143C`) is DETECTED but not called in this window;
it is recorded as a sibling entry, not a separate function.

**No function is named.** No RTOS/AMP/core assignment is claimed.

## Per-entry unresolved questions

- **`0x40000EC0`** — Is `0x40000F7C` the normal boot continuation or an error/handshake path? What device
  is the `0x10000000` / `0x100002F0` window, and what function pointer does firmware place there?
- **`0x40001180`** — What is the flag byte at `0x10000100`? Why invalidate the TLB for `0x3F000000`
  specifically? What do the callees `0x400010A0` and `0x4000114C` do?
- **`0x4000147C` / `0x4000143C`** — What do `r0 = 1` vs `r0 = 2` select in TTBCR? Is the TTBR0 value
  `0x3F00404A` a page-table base for the image itself, and does the SCTLR value enable MMU/caches?
- **`0x400017C0`** — What peripheral or RAM block is `0x10402000` / `0x10401400..1C`? Are the `0xE0E0E0E0`
  patterns data or register fields?
- **`0x4000148C`** — Why a second MIDR-based dispatch after the reset routine already dispatched on MIDR?
  What does `0x400074AC` do?

Each question is answerable by a bounded follow-up; none is needed to support the claims above.
