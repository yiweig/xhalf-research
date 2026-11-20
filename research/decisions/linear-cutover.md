# Decision: Notion → Linear cutover (2026-11-20)

**Owner approval:** granted in session on 2026-11-20 after the verified bulk import ("go ahead"), explicitly excluding the post-migration consolidation pass, which remains a future owner-gated task.

## What changed

- The canonical live registry for tasks, hypotheses, confirmed findings, failed attempts and decisions moved from the Notion workspace to Linear team `XHF` ("X half Research"), with projects `P-XHF-1` (H12 — Volatile RAM-only execution), `P-XHF-2` (H13 — Independent cold recovery) and `P-XHF-3` (Foundations — container, filesystem, architecture).
- 235 records imported and verified: 127 tasks + 1 sprint summary, 14 hypotheses, 56 findings, 37 failures. Parity PASS; task ID set exactly `T-001`…`T-128` minus never-existing `T-112`; findings `F1`–`F56`; failures `F1`–`F37`; hypotheses `H1`–`H14`. Full source→target map and incident log: `research/linear-import-manifest.json`.
- The known duplicate-of-T-095 record was deliberately not imported (recorded in the manifest, not silently dropped).
- Operational docs: `docs/linear-mcp-workflow.md` supersedes `docs/notion-mcp-workflow.md` (kept as history with a superseded banner); `AGENTS.md` now points all live coordination at Linear.

## Frozen from 2026-11-20

- The Notion workspace joins the earlier Markdown ledgers as a frozen historical snapshot. Its MCP write actions are denied in the project `opencode.json` (`notion_*create*`, `notion_*update*`, `notion_*delete*`, `notion_*move*`, `notion_*restore*`, `notion_*convert*`, `notion_*upload*`); reads stay available for history.
- `findings/validation.md` was already permanently frozen and remains so.

## Kept unchanged

- GitHub remains the sole authority for immutable technical evidence. No firmware bytes, extracted proprietary components, or confidential runtime data were moved to any third-party system; Linear holds links and summaries only.
- Single-writer rule (research lead only) and agent isolation rules carry over from Notion to `linear_*`.
- Evidence gates, owner approval requirements for hardware experiments, and the H12/H13 decoupled priorities are untouched.

## Deliberately deferred

- The post-migration consolidation/trim pass (merge/demote via `duplicateOf`/`relatedTo`, no ID renumbering, nothing deleted) awaits owner direction and should be tracked as its own Linear task.
