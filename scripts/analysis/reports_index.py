#!/usr/bin/env python3
"""Regenerate the 'Reports index — X half research' Linear document content from the repo.

Deterministic: walks the configured sections in the established order, lists every
matching file as a pinned-SHA GitHub link, and emits the header narrative supplied
via --header-file. Section names, order, and globs mirror the 2026-11-22/11-30/12-02
generations; links are immutable blobs at the supplied commit.

Usage:
  python3 -I scripts/analysis/reports_index.py --sha <full-40-char-HEAD-SHA> \
      --header-file <file>          # prints the markdown to stdout
"""
import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
BLOB = "https://github.com/yiweig/xhalf-research/blob/%s/%s"

SECTIONS = [
    ("Hardware evidence", ["hardware/fcc-notes.md"]),
    ("Root ledgers", ["research/task-board.md"]),
    ("Audits", ["research/audits/*.md"]),
    ("Calibration", ["research/calibration/*.md"]),
    ("Decisions", ["research/decisions/*.md"]),
    ("Firmware format", ["research/firmware-format/*.md"]),
    ("iCatch chipset & FCC photos", ["research/icatch/*.md"]),
    ("Host protocol", ["research/protocol/*.md"]),
    ("Recovery", ["research/recovery/*.md"]),
    ("Hardware documentation", ["research/hardware/*.md"]),
    ("Runbooks", ["research/runbooks/*.md"]),
    ("Tooling", ["research/tooling/*"]),
    ("Version diff", ["research/version-diff/*.md"]),
    ("Session plans", ["research/plans/*.md"]),
    ("Disassembly", ["research/disassembly/*.md"]),
    ("Independent validation", ["research/validation/*.md"]),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sha", required=True, help="the full 40-char HEAD SHA to pin")
    ap.add_argument("--header-file", required=True)
    args = ap.parse_args()
    if len(args.sha) != 40:
        print("REFUSING: --sha must be the full 40-char commit", file=sys.stderr)
        return 2
    header = Path(args.header_file).read_text().strip()
    print(header)
    total = 0
    for name, globs in SECTIONS:
        files = []
        for g in globs:
            files.extend(str(p.relative_to(REPO)) for p in sorted(REPO.glob(g)) if p.is_file())
        files = sorted(set(files))
        if not files:
            continue
        total += len(files)
        print(f"\n## {name} ({len(files)})\n")
        for f in files:
            print(f"* [{f}](<{BLOB % (args.sha, f)}>)")
    print(f"\n_Entries: {total}. Pinned to commit {args.sha[:7]}. "
          "Regenerate with scripts/analysis/reports_index.py when HEAD moves._")
    return 0


if __name__ == "__main__":
    sys.exit(main())
