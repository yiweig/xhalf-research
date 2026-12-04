# Ghidra install pin — 2026-12-04

**Pin:** `GHIDRA_INSTALL_DIR=/Users/yiweigao/Downloads/ghidra_12.1.4_PUBLIC`.

| Item | Value |
|---|---|
| `application.version` / release | `12.1.4` / `PUBLIC` |
| `support/analyzeHeadless` SHA-256 | `302880328a0024ee24cfe0326d4d9a61c2237116d95f2e0e0df090f747f95e30` |
| `Ghidra/Processors/ARM/data/languages/ARM.sinc` SHA-256 | `769bbaa6d2dc9186c463a0fb771c7d87ab0e7901d7de1989016886a834e7ba86` |
| `.../ARM8_le.sla` SHA-256 (the compiled `ARM:LE:32:v8` language) | `781007bba617f91dbf1b8b4bdba63fa3683f099bdd9c0069cc65601bd4297a2d` |
| JDK | Temurin 25.0.5+8 (`openjdk version "25.0.5" 2026-10-20 LTS`) |

**Not used:** `/Users/yiweigao/Downloads/ghidra_12.2_PUBLIC` is also present. Do not use it for project evidence: every recorded Ghidra result (T-015, the 12-04 smokes, the 12-04 tooling audit) is from 12.1.4, and the ARM language files are what the decode depends on.

**Harness state:** `GHIDRA_INSTALL_DIR` is **unset** in the Claude Code Bash environment (checked 2026-12-04) and was unset in the OpenCode analyst's shell (the smoke addendum). The REA MCP server receives it from its own server env (`claude mcp add rea … -e GHIDRA_INSTALL_DIR=…`), which plain shells do not inherit. Until the owner exports it in the shell profile, scripts and agents use the absolute path above and say so.

**Re-verify the pin** (any agent, read-only):

```sh
G=/Users/yiweigao/Downloads/ghidra_12.1.4_PUBLIC
grep application.version "$G/Ghidra/application.properties"   # 12.1.4
shasum -a 256 "$G/support/analyzeHeadless" "$G/Ghidra/Processors/ARM/data/languages/ARM.sinc" \
              "$G/Ghidra/Processors/ARM/data/languages/ARM8_le.sla"
```
