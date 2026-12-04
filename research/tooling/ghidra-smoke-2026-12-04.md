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
