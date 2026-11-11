# OpenCode X half agent pack (V2)

This pack targets **OpenCode V2**, which uses `permissions` lists and action names such as `shell` / `subagent` (not the old V1 `permission` / `bash` / `task` syntax).

## Install

Unzip into the **root** of your `xhalf-research` project, preserving hidden `.opencode/`:

```
xhalf-research/
├── .opencode/
│   └── agents/
│       ├── research-lead.md          # PRIMARY coordinator
│       ├── chipset-researcher.md     # SUBAGENT
│       ├── firmware-container.md     # SUBAGENT
│       ├── firmware-diff.md          # SUBAGENT
│       ├── disassembly-analyst.md    # SUBAGENT
│       └── independent-validator.md # SUBAGENT
├── AGENTS.md                         # Global research rules
├── hardware/fcc-notes.md             # Your existing notes
└── ...                               # Your existing project directories
```

If you already have `AGENTS.md`, **merge** this guidance with the existing one rather than overwriting it. The package doesn't contain firmware or copyrighted FCC PDF files.

## Start

1. Run `opencode` from the project root and select the `research-lead` primary agent (Tab cycles primary agents).
2. Give this first task:

> Inventory the currently available files and open research questions. Read hardware/fcc-notes.md and AGENTS.md. Create research/task-board.md. Delegate (A) chip identification verification and (B) firmware container inventory in parallel, **only if each has inputs**. Ask the independent validator to check the first concrete claim after both report. Do not modify firmware/original/ or flash the camera. Return evidence-backed results and blockers.

If you want to invoke an agent directly, mention it, e.g. `@firmware-container inspect firmware/original/FPUPDATE.DAT; report only verified structure`.

## Model selection

The agents intentionally omit `model:`. A subagent inherits the current parent model. Assign cheap models to research/diff roles and stronger models to container/disassembly/validation when useful by adding an actual model ID from **your** installed providers, for example:

```yaml
model: your-provider/your-model-id
```

Do not literally use that placeholder as a model name.

## Permission policy

Agents can read public evidence and workspace files. They may write only to their owned text/script paths (not original firmware), and shell commands require approval by default. The lead can invoke only these named specialists. Permissions are not a sandbox for running arbitrary generated Python; inspect shell requests and run untrusted tools in an OS/container sandbox.

OpenCode V2 docs: https://opencode.ai/docs/agents , https://opencode.ai/docs/permissions , https://opencode.ai/docs/instructions .
