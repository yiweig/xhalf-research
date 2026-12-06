#!/usr/bin/env python3
"""Check that the Claude Code agent ports match their OpenCode sources (added 2026-12-06).

`.opencode/agents/` is the source of truth (AGENTS.md, "Agent definitions"). Each file in
`.claude/agents/` must carry the same description and end with the same role text, after its
own frontmatter and "Claude Code port note". The lead's Agent(...) allowlist must equal the
OpenCode lead's allowed subagents.

Exit 0 when everything matches, 1 on any drift. Read-only: it never edits either tree.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OPENCODE = ROOT / ".opencode" / "agents"
CLAUDE = ROOT / ".claude" / "agents"

# Deliberate wording differences in a port, applied to the OpenCode text before comparing.
# Keep this list short; anything else that differs is drift.
PORT_SUBSTITUTIONS = {
    "disassembly-analyst": [
        ("through the configured OpenCode MCP server", "through the configured `rea` MCP server"),
    ],
}


def split(path):
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        raise ValueError(f"{path}: no frontmatter")
    end = text.index("\n---\n", 4)
    return text[4:end], text[end + 5:]


def field(frontmatter, name):
    m = re.search(rf"^{name}:\s*(.+)$", frontmatter, re.M)
    return m.group(1).strip() if m else None


def opencode_subagents(frontmatter):
    allowed = []
    for m in re.finditer(r'- action: subagent\n\s+resource: "([^"]+)"\n\s+effect: (\w+)', frontmatter):
        if m.group(1) != "*" and m.group(2) == "allow":
            allowed.append(m.group(1))
    return sorted(allowed)


def main():
    failures = []
    op = {p.stem: p for p in OPENCODE.glob("*.md")}
    cc = {p.stem: p for p in CLAUDE.glob("*.md")}
    for name in sorted(set(op) ^ set(cc)):
        where = "OpenCode only" if name in op else "Claude Code only"
        failures.append(f"{name}: present in {where}")
    for name in sorted(set(op) & set(cc)):
        op_fm, op_body = split(op[name])
        cc_fm, cc_body = split(cc[name])
        if field(cc_fm, "name") != name:
            failures.append(f"{name}: Claude port 'name' is {field(cc_fm, 'name')!r}")
        if field(op_fm, "description") != field(cc_fm, "description"):
            failures.append(f"{name}: description differs")
        if "# Claude Code port note" not in cc_body:
            failures.append(f"{name}: Claude port has no port note")
        expected = op_body.strip()
        for old, new in PORT_SUBSTITUTIONS.get(name, []):
            expected = expected.replace(old, new)
        if not cc_body.rstrip().endswith(expected):
            failures.append(f"{name}: role text differs from the OpenCode source")
        if name == "research-lead":
            m = re.search(r"Agent\(([^)]*)\)", field(cc_fm, "tools") or "")
            cc_agents = sorted(a.strip() for a in m.group(1).split(",")) if m else []
            if cc_agents != opencode_subagents(op_fm):
                failures.append(f"research-lead: Agent(...) {cc_agents} != OpenCode {opencode_subagents(op_fm)}")
    for f in failures:
        print("FAIL", f)
    print(f"{len(set(op) | set(cc))} roles checked, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
