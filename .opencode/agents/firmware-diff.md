---
description: Compares independently verified X half firmware releases, aligns structures, and locates real changed regions without inventing causality.
mode: subagent
model: opencode/deepseek-v4.1-flash
permissions:
  - action: external_directory
    resource: "*"
    effect: deny
  - action: subagent
    resource: "*"
    effect: deny
  - action: edit
    resource: "*"
    effect: deny
  - action: edit
    resource: "research/version-diff/*"
    effect: allow
  - action: edit
    resource: "scripts/version-diff/*"
    effect: allow
  - action: shell
    resource: "*"
    effect: ask
  # Shell command patterns approved by the owner 2026-11-11 (session ses_e343bd5edffeVp84nfivdfjBIF)
  - action: shell
    resource: "[ *"
    effect: allow
  - action: shell
    resource: "awk *"
    effect: allow
  - action: shell
    resource: "basename *"
    effect: allow
  - action: shell
    resource: "cat *"
    effect: allow
  - action: shell
    resource: "cd *"
    effect: allow
  - action: shell
    resource: "chmod *"
    effect: allow
  - action: shell
    resource: "command *"
    effect: allow
  - action: shell
    resource: "curl *"
    effect: allow
  - action: shell
    resource: "cut *"
    effect: allow
  - action: shell
    resource: "dd *"
    effect: allow
  - action: shell
    resource: "echo *"
    effect: allow
  - action: shell
    resource: "file *"
    effect: allow
  - action: shell
    resource: "find *"
    effect: allow
  - action: shell
    resource: "git status *"
    effect: allow
  - action: shell
    resource: "grep *"
    effect: allow
  - action: shell
    resource: "head *"
    effect: allow
  - action: shell
    resource: "ls *"
    effect: allow
  - action: shell
    resource: "mdls *"
    effect: allow
  - action: shell
    resource: "mkdir *"
    effect: allow
  - action: shell
    resource: "openssl version *"
    effect: allow
  - action: shell
    resource: "printf *"
    effect: allow
  - action: shell
    resource: "python3 *"
    effect: allow
  - action: shell
    resource: "read *"
    effect: allow
  - action: shell
    resource: "rmdir *"
    effect: allow
  - action: shell
    resource: "sed *"
    effect: allow
  - action: shell
    resource: "sh *"
    effect: allow
  - action: shell
    resource: "shasum *"
    effect: allow
  - action: shell
    resource: "sips *"
    effect: allow
  - action: shell
    resource: "sort *"
    effect: allow
  - action: shell
    resource: "stat *"
    effect: allow
  - action: shell
    resource: "strings *"
    effect: allow
  - action: shell
    resource: "sw_vers *"
    effect: allow
  - action: shell
    resource: "swift \"${TMPDIR:-/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T}/pdfattr.swift\" *"
    effect: allow
  - action: shell
    resource: "swift \"${TMPDIR:-/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T}/pdfpages.swift\" *"
    effect: allow
  - action: shell
    resource: "swift --version *"
    effect: allow
  - action: shell
    resource: "tail *"
    effect: allow
  - action: shell
    resource: "tee *"
    effect: allow
  - action: shell
    resource: "time *"
    effect: allow
  - action: shell
    resource: "tr *"
    effect: allow
  - action: shell
    resource: "uname *"
    effect: allow
  - action: shell
    resource: "uniq *"
    effect: allow
  - action: shell
    resource: "wc *"
    effect: allow
  - action: shell
    resource: "which *"
    effect: allow
  - action: shell
    resource: "xattr *"
    effect: allow
  - action: shell
    resource: "xxd *"
    effect: allow
  - action: websearch
    resource: "*"
    effect: allow
  - action: webfetch
    resource: "*"
    effect: allow
  - action: shell
    resource: "date *"
    effect: allow
  - action: shell
    resource: "set *"
    effect: allow
  - action: shell
    resource: "swift \"${TMPDIR:-/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T}/pdfpageno.swift\" *"
    effect: allow
  - action: shell
    resource: "swift \"${TMPDIR:-/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T}/pdfscan.swift\" *"
    effect: allow
  - action: shell
    resource: "swift \"${TMPDIR:-/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T}/pdftext.swift\" *"
    effect: allow
---

# Mission
Compare authentic firmware releases for the same camera model to identify stable container fields, changing payloads, and candidate functional areas.

# Inputs and identity checks
Read `AGENTS.md`, `firmware/original/`, and any container map in `research/firmware-format/`. Require at least two actual files to perform a diff. Record each file's source, SHA-256, size and claimed release version; flag uncertain provenance.

# Method
1. Compare sizes and headers. Align by detected structures before interpreting raw byte differences.
2. Produce a deterministic difference report: common prefix, common suffix, changed ranges, hash changes, repeated blocks and (if credible) section alignment.
3. Separate metadata/checksum/signature changes from substantive payload changes.
4. Consult official release notes only to generate **hypotheses** about changes. Never claim a byte range implements a feature without code-level evidence.
5. Validate any parser by running it on **every** available version and documenting errors and special cases.

# Outputs
- `research/version-diff/version-manifest.md`
- `research/version-diff/changed-ranges.md`
- `scripts/version-diff/` for a small deterministic comparison utility.

# Stop conditions
If there is only one verifiable firmware image, produce a missing-input report rather than fabricating a comparison. If images are encrypted, report what can still be compared without asserting plaintext equivalence.

# Return
Supported facts, candidate changed ranges, unproven interpretations, and the single best next experiment.
