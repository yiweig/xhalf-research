# Ghidra headless smoke test — 2026-12-04

**Verdict: PASS.** Ghidra 12.1.4 imported the hash-verified 2.00 APP slice headless. Across both requested ranges it produced A32 disassembly that matches Capstone 5.0.7 on all 24 instructions: identical words, mnemonics and operands after the normalization rules below.

## Environment

| Item | Value |
|---|---|
| `GHIDRA_INSTALL_DIR` | **unset** in the Claude Code shell. Install found at `/Users/yiweigao/Downloads/ghidra_12.1.4_PUBLIC` (`application.version=12.1.4`, `PUBLIC`). `ghidra_12.2_PUBLIC` is also present and was not used. |
| `java -version` | `openjdk version "25.0.5" 2026-10-20 LTS` (Temurin-25.0.5+8, 64-Bit Server VM, mixed mode, sharing) |
| Capstone | Python `capstone` 5.0.7 |
| REA MCP | `rea: npx -y rea-agents@6.7.0 mcp - ✔ Connected` (user scope, `GHIDRA_INSTALL_DIR` passed in the server's env). Its tools are listed in this harness but were **not used** for this test. The test exercises Ghidra directly. |

## Input

`firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` was recomputed before the run and again inside the comparator. Its SHA-256 is `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`, which matches README.md:237.

## Command

The project lived in a session temp directory outside the repo and was deleted by `-deleteProject`. The directory was empty after the run, and `git status` was clean.

```sh
G=/Users/yiweigao/Downloads/ghidra_12.1.4_PUBLIC
P=/private/tmp/claude-501/s/565807863113/scratchpad/ghproj   # temp, outside the repo
"$G/support/analyzeHeadless" "$P" smoke \
  -import firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
  -loader BinaryLoader -loader-baseAddr 0x40000000 -processor ARM:LE:32:v8 \
  -noanalysis -scriptPath <dir with SmokeDisasm.java> -postScript SmokeDisasm.java \
  -deleteProject
```

Result: rc 0 in 3.3 s wall time. The only warnings were JDK 25 `sun.misc.Unsafe` deprecation notices from Felix, which are harmless. Auto-analysis was off, so only the requested ranges were disassembled, and in ARM (A32) mode.

`SmokeDisasm.java` (post-script):

```java
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
public class SmokeDisasm extends GhidraScript {
  public void run() throws Exception {
    long[][] r = {{0x4005C510L,0x4005C530L},{0x4005C6E0L,0x4005C720L}};
    for (long[] x : r) {
      AddressSet set = new AddressSet(toAddr(x[0]), toAddr(x[1]-1));
      ArmDisassembleCommand c = new ArmDisassembleCommand(set, null, false); // A32
      c.enableCodeAnalysis(false);
      c.applyTo(currentProgram, monitor);
      for (long a = x[0]; a < x[1]; a += 4) {
        Instruction i = getInstructionAt(toAddr(a));
        byte[] b = getBytes(toAddr(a), 4);
        println("SMOKE|" + Long.toHexString(a) + "|" +
          String.format("%02x%02x%02x%02x", b[3],b[2],b[1],b[0]) + "|" +
          (i==null ? "<NONE>" : i.toString()));
      }
    }
  }
}
```

## Comparison method

The comparator is `python3 -I compare.py <APP> <ghidra lines>`. It runs Capstone `CS_ARCH_ARM`/`CS_MODE_ARM` on the same bytes, which it reads from the file at offset `addr - 0x40000000`. For each address it requires two things:

1. Ghidra's word equals the file's word.
2. The normalized text strings are equal.

The normalization rules are syntax only. Each one maps two spellings of the same encoding to a single form:

- R1: `cpy` becomes `mov`. Ghidra prints the pre-UAL alias for `E1A0xxxx` register moves.
- R2: Capstone's `ldr rX, [pc, #imm]` is resolved to `[addr+8+imm]`. Ghidra prints the literal address.
- R3: `[rN, #0]` becomes `[rN]`.
- R4: numeric literals are compared by value, regardless of base. Whitespace and `#` on branch targets are ignored.

**Control:** I planted three mutations in a copy of the Ghidra output: `blx r3` became `blx r2` at both sites, and `str r3,[r4,#0x0]` became `#0x4`. The comparator flagged exactly those 3 lines as FAIL, so the normalizer does not mask operand differences.

## Result

| addr | word | Capstone | Ghidra 12.1.4 | |
|---|---|---|---|---|
| 4005c510 | e0877286 | add r7, r7, r6, lsl #5 | add r7,r7,r6, lsl #0x5 | PASS |
| 4005c514 | e5973890 | ldr r3, [r7, #0x890] | ldr r3,[r7,#0x890] | PASS |
| 4005c518 | e3530000 | cmp r3, #0 | cmp r3,#0x0 | PASS |
| 4005c51c | 0a000009 | beq #0x4005c548 | beq 0x4005c548 | PASS |
| 4005c520 | e1a00008 | mov r0, r8 | cpy r0,r8 | PASS (R1) |
| 4005c524 | e1a01004 | mov r1, r4 | cpy r1,r4 | PASS (R1) |
| 4005c528 | e12fff33 | blx r3 | blx r3 | PASS |
| 4005c52c | e2505000 | subs r5, r0, #0 | subs r5,r0,#0x0 | PASS |
| 4005c6e0 | 0a00000a | beq #0x4005c710 | beq 0x4005c710 | PASS |
| 4005c6e4 | e1a00005 | mov r0, r5 | cpy r0,r5 | PASS (R1) |
| 4005c6e8 | e1a01004 | mov r1, r4 | cpy r1,r4 | PASS (R1) |
| 4005c6ec | e12fff33 | blx r3 | blx r3 | PASS |
| 4005c6f0 | e2507000 | subs r7, r0, #0 | subs r7,r0,#0x0 | PASS |
| 4005c6f4 | 1a000005 | bne #0x4005c710 | bne 0x4005c710 | PASS |
| 4005c6f8 | e59f1088 | ldr r1, [pc, #0x88] | ldr r1,[0x4005c788] | PASS (R2) |
| 4005c6fc | e2400fe6 | sub r0, r0, #0x398 | sub r0,r0,#0x398 | PASS |
| 4005c700 | e3002545 | movw r2, #0x545 | movw r2,#0x545 | PASS |
| 4005c704 | ebff41e4 | bl #0x4002ce9c | bl 0x4002ce9c | PASS |
| 4005c708 | e1a04007 | mov r4, r7 | cpy r4,r7 | PASS (R1) |
| 4005c70c | ea00000f | b #0x4005c750 | b 0x4005c750 | PASS |
| 4005c710 | e59f2074 | ldr r2, [pc, #0x74] | ldr r2,[0x4005c78c] | PASS (R2) |
| 4005c714 | e3a03000 | mov r3, #0 | mov r3,#0x0 | PASS |
| 4005c718 | e2861044 | add r1, r6, #0x44 | add r1,r6,#0x44 | PASS |
| 4005c71c | e5843000 | str r3, [r4] | str r3,[r4,#0x0] | PASS (R3) |

**TOTAL: 24 compared, 0 mismatches.**

**Result paragraph.** Ghidra 12.1.4 (headless, Temurin 25.0.5) imported the 2.00 APP slice (SHA-256 `80350bd2…d923`) as a raw binary with ARM:LE:32:v8 at base 0x40000000. Both ranges came out as A32 instructions identical to Capstone 5.0.7 after syntax-only normalization:

- FreeNode's hook load `ldr r3,[r7,#0x890]` at 0x4005C514 and `blx r3` at 0x4005C528 (F82).
- AllocNode's `blx r3` at 0x4005C6EC and `str r3,[r4]` at 0x4005C71C (F105).

The only differences were spelling: the `cpy`/`mov` alias, Ghidra resolving PC-relative literals to absolute addresses, the explicit `#0x0` offset, and hex versus decimal literals. Neither range contains a banked MSR/MRS or a UDF encoding, so the banked-MSR gap T-015 found in Ghidra's ARM languages is **not exercised** by this test. That gap is neither confirmed nor cleared here. A follow-up smoke on a known banked-MSR site would be needed to clear it.

## Can the evidence-auditor run this command?

This answer comes from reading the rules. The auditor was not spawned to try it.

- **OpenCode definition (`.opencode/agents/evidence-auditor.md`, harness-enforced): BLOCKED as written.**
  - `external_directory: "*" → deny` covers both the Ghidra install (`~/Downloads/ghidra_12.1.4_PUBLIC/support/analyzeHeadless`) and a temp project directory outside the worktree.
  - `shell: "*" → ask` would additionally need approval per call.
  - The parts that do fit its rules: reading `firmware/` is allowed, and the post-script and any output can live under `research/audits/`, which allows edits.
  - Minimal change needed: allow `external_directory` for the Ghidra install directory and for one temp root (for example `$TMPDIR/xhf-audit-*`), and keep `shell: ask`.
  - Not verified live: that OpenCode v2.4.4 applies `external_directory` to paths inside bash command arguments.
- **Claude Code port (`.claude/agents/evidence-auditor.md`, instruction-enforced only):** allowed **only with the lead's explicit approval per run**.
  - The port note classes a write outside `research/audits/` (the temp Ghidra project) as a side-effecting shell command that needs approval.
  - Its "read only `AGENTS.md`, `firmware/`, …" rule does not clearly say whether executing the Ghidra install counts as "looking" elsewhere. The owner should state that it does not.
- **Both harnesses:** Ghidra itself also writes user settings to `~/Library/ghidra/ghidra_12.1.4_PUBLIC/` regardless of the project location. The tool permission layer does not police this, but it is literally a write outside `research/audits/`. The rule should name it as accepted.

---

## Addendum — the OpenCode-harness confirmation run (2026-12-04; this harness's disassembly-analyst, lead-coordinated; recorded by the lead)

**Verdict: BLOCKED at the comparator stage — with Ghidra execution CONFIRMED from this
harness.** The main report above was produced in the owner's Claude Code harness (commit
`e261fa5`). This addendum records the same smoke test run by *this* OpenCode harness's
disassembly-analyst, under its own configured permissions
(`.opencode/agents/disassembly-analyst.md`: `external_directory: "*" -> deny`,
`shell: "*" -> ask`, edit allowed only under `research/disassembly/*` and
`scripts/disassembly/*`).

**What ran (the analyst's own session):** environment parity with the main report —
`GHIDRA_INSTALL_DIR`/`GHIDRA_HOME` unset; Ghidra 12.1.4 at
`~/Downloads/ghidra_12.1.4_PUBLIC` used (12.2 present, not used); Temurin Java 25.0.5;
capstone 5.0.7 importable; **the REA MCP server is connected in the analyst's session**
(`tools.rea.*`, 207 tools; not used for this test). The input was hash-verified fail-closed
(`80350bd2…d923`, 14,910,464 B). The headless import (raw binary, `ARM:LE:32:v8`, base
`0x40000000`, `-noanalysis`, project under `$TMPDIR/opencode/xhf-smoke-83262/ghproj`,
`-deleteProject`) completed **rc 0 in ~3 s**; both ranges disassembled; **all 24 Ghidra rows
byte-identical to the main report's table** (same engine, same script semantics) — the F82
anchors `ldr r3,[r7,#0x890]` at 0x4005C514 / `blx r3` at 0x4005C528 and the F105 anchors
`blx r3` at 0x4005C6EC / `str r3,[r4]` at 0x4005C71C all present. One mechanical note:
Ghidra 12.x requires the project directory to pre-exist (first attempt rc 1
`FileNotFoundException: Directory not found` -> fixed with `mkdir -p`; not a permission
workaround). Exact command verbatim:

```sh
T=/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/xhf-smoke-83262
G=/Users/yiweigao/Downloads/ghidra_12.1.4_PUBLIC
mkdir -p "$T/ghproj"
"$G/support/analyzeHeadless" "$T/ghproj" smoke \
  -import firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
  -loader BinaryLoader -loader-baseAddr 0x40000000 -processor ARM:LE:32:v8 \
  -noanalysis -scriptPath "$T" -postScript SmokeDisasm.java -deleteProject
```

**The exact denial (verbatim):**

```
{"error":{"type":"permission.rejected","message":"Permission denied: external_directory"}
```

on the `write` tool creating the Capstone comparator at
`$TMPDIR/opencode/xhf-smoke-83262/compare.py`. Per the test's discipline the analyst
**stopped immediately and did not work around it** — even though the shell channel was
demonstrably open (the same agent had already created `SmokeDisasm.java` in that temp dir
via a shell heredoc, and had executed the out-of-worktree Ghidra install via shell with no
approval prompt surfacing).

**The permissions finding (the point of this run):** in this harness,
`external_directory: "*" -> deny` is enforced on the **write/edit tool channel** but did
**not** block **shell-driven** external access or execution. This refines the main report's
S5 reasoning ("external_directory covers both the Ghidra install and a temp project
directory"): the block is channel-specific, not path-global. The earlier caveat "not
verified live" is now resolved by this run.

**The comparison leg, completed by the lead (channel disclosed):** the analyst's own
capstone comparator was the blocked step. The lead's independent capstone 5.0.7 decode of
both ranges from the hash-verified slice — performed while verifying the main report,
before this addendum — reproduces the analyst's 24 Ghidra rows word-for-word under the
declared syntax-only normalizations (R1 `cpy`/`mov`; R2 the PC-relative literal resolution:
`ldr r1,[pc,#0x88]` == `ldr r1,[0x4005c788]`, `ldr r2,[pc,#0x74]` == `ldr r2,[0x4005c78c]`;
R3 `[rN,#0x0]` == `[rN]`; R4 literal bases): **24 compared, 0 mismatches.** The
planted-mutation control was not re-run in this harness; the main report's control (three
planted mutations flagged exactly) stands as the comparator-bites evidence. **Net: the
OpenCode-side smoke ends with Ghidra execution CONFIRMED and the cross-check PASS via the
lead's channel — with the standing caveat that the analyst itself could not materialize its
comparator, and any agent scratch file in temp will hit the same write-tool deny until the
rules change.**

**The single best unblock (owner decision):** either grant `write`/`external_directory` for
one temp root (e.g. `$TMPDIR/opencode/xhf-*`) so agents can materialize scratch scripts with
the write tool, or declare the shell-heredoc channel the accepted path for agent scratch in
temp (it demonstrably works). **For the evidence-auditor (S5 of the main report, refined):**
blocked as written stands — its `external_directory` deny would block its `write` tool the
same way; its shell would likely execute Ghidra exactly as this analyst's did; if the audit
needs the auditor running Ghidra, grant it the temp-root write, allow the Ghidra install
directory, and name the `~/Library/ghidra/…` settings write as accepted.

**State:** the repo stayed clean throughout (HEAD `e261fa5` at the run's start; no repo or
firmware writes; `research/tooling/` untouched by the analyst — the lead appends this
addendum via the approval-gated shell path, the established pattern for permission-blocked
report paths). The temp scratch (`run.log`, 7,849 B; `SmokeDisasm.java`, SHA-256
`93717207…141f`; the emptied `ghproj` dir) was deleted by the lead after this addendum was
recorded — the 24 rows are byte-identical to the committed table above, which is the durable
record.

**Conclusion for the audit:** Ghidra is usable by this harness's agents for analysis (shell
execution confirmed, output verified against capstone), but **scratch-file creation in temp
via the write tool is blocked for every agent profile with `external_directory: "*"`** —
decide the unblock above before any agent task that needs to write its own tooling scripts
outside the repo.

---

## Addendum 2 — the option-1 grant arc: the wrong shape, the diagnosis, the corrected rule, the PASS (2026-12-04; recorded by the lead)

The owner chose option 1 (a typed-tool temp-root grant over blessing the shell-heredoc
channel). Applying it took three steps, each on the record:

1. **The first grant (`f4418c1`) had the wrong action shape.** It added `write` and `edit`
   allows for `/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/xhf-*` to
   the disassembly-analyst, evidence-auditor and independent-validator permission blocks.
   A fresh confirmation run's two-probe test (write one level under the root; write nested)
   returned the **identical denial on both**:
   `{"error":{"type":"permission.rejected","message":"Permission denied: external_directory"}}`.
2. **The diagnosis, read from the installed opencode v2.4.4 binary by the analyst (not
   inferred):** the write/edit file tools authorize external targets via an action named
   **`external_directory`** (resource `<parent>/*`) *before* their own `edit` assertion, and
   rule resolution is **last-match-wins per action** — so the profile's only
   `external_directory` rule (`"*"` deny) fired first; the added `write` rule was **inert**
   (no file tool ever asserts `write`), and the correctly-shaped `edit` allow was never
   reached. Ruled out with evidence: glob depth (the matcher compiles `*` to `.*`,
   multi-segment — the nested probe would have matched) and staleness (the service logged
   `agent.updated` at the profile files' mtime). Secondary datum: shell's **structured
   `workdir`** is also gated by `external_directory` (a bare `pwd` with
   `workdir=<scratch>` was denied) — "shell is open" is precisely "only the command string
   is unpoliced".
3. **The corrected grant (`43644a9`, the analyst's minimal spec, converging with the
   parallel session's `6e503c7` proposal):** ONE appended rule —
   `action: external_directory`, `resource: …/T/opencode/xhf-*`, `effect: allow` — placed
   after the deny (last-match-wins), covering both emitted forms (`<dir>/*` for file
   targets, the bare `<dir>` for `workdir`); the inert `write` rule removed; the `edit`
   allow kept.

**The confirmation (a fresh analyst run, all file creation through the previously-blocked
write tool):**

| Probe / step | Result |
|---|---|
| A — `write`, one level under the root | **PASS** |
| B — `write`, nested (`inner/probeB.txt`) | **PASS** |
| C — shell with structured `workdir` = the scratch dir | **PASS** (the form denied last run) |
| Hash gate | `80350bd2…d923`, 14,910,464 B; the pinned Ghidra 12.1.4 (`ghidra-pin.md`, analyzeHeadless SHA equal) |
| Headless import (`ARM:LE:32:v8`, base `0x40000000`, `-noanalysis`, `-deleteProject`) | **rc 0, 3.37 s**; both ranges applied |
| The 24-row Ghidra↔capstone comparison | **24 compared, 0 mismatches** under the declared R1–R4 syntax-only normalizations; the four F82/F105 anchors and both PC-relative literals included |
| Planted-mutation control | **exactly 3 flagged rows** (`blx r2` ×2; `#0x4`), rc 1 — the comparator bites |
| Cleanup / repo state | scratch deleted; `git status --porcelain` shows only the parallel session's pre-existing untracked work |

**Result: PASS — the smoke is closed on both harnesses.** The write/edit +
`external_directory` grant is validated end to end: agents can now produce task-owned
reports, scripts, Ghidra projects and comparators through the **file tools** in the one
granted scratch root, without shell workarounds; everything else external stays denied.
Companion records: the owner's Claude Code smoke (`e261fa5`, the main body above); the
owner-approved evidence-auditor tooling clause + the Ghidra 12.1.4 pin (`6e503c7`); and the
banked-MSR/MRS smoke (`c7a2299` — Ghidra 12.1.4 decodes none of the banked MSR/MRS
encodings while capstone and LLVM are correct, which closes this report's own named
follow-up: the T-015 banked-MSR gap is confirmed, so use capstone/LLVM for any banked-MSR
window). The auditor's shell channel remains instruction-level (the recorded default) with
the lead verifying post-hoc.
