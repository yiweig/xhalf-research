#!/bin/sh
# T-006 helper — download and verify the FCC internal-photo PDFs.
#
# NOT RUN BY THE T-002 AGENT. Downloading these PDFs requires coordinator /
# human approval (research/task-board.md T-006). This script exists so that,
# once approved, the step is one command and self-verifying.
#
# Run from repo root:  sh research/icatch/t006-download.sh
# Needs: curl, shasum.  For page rendering also: brew install poppler

set -eu

DEST=hardware/fcc
mkdir -p "$DEST"

fetch() {
  id=$1; out=$2
  echo "fetching doc $id -> $DEST/$out"
  curl -sSL -o "$DEST/$out" "https://fccid.io/pdf.php?id=$id"
}

fetch 8068450 part1.pdf
fetch 8068454 part2.pdf
fetch 8068469 part3.pdf

echo
echo "== sha256 =="
shasum -a 256 "$DEST/part1.pdf" "$DEST/part2.pdf" "$DEST/part3.pdf"

cat <<'EOF'

== expected (from hardware/fcc-notes.md §2) ==
3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257  part1.pdf   5681481 bytes   12 pages
4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac  part2.pdf   5734684 bytes   11 pages
79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee  part3.pdf   3171540 bytes    7 pages

If ANY hash differs: stop, do not annotate, report a FAIL to the coordinator.
Suggested check, in order:
  1. Confirm the DUT is the X half / FF240003 before reading any marking (see
     hardware-evidence.md §4.5: exhibit title references "佳能" = Canon).
  2. Spend one page on locating the main PCB, then go to 300-400 dpi crops.
     pdftoppm -r 400 -png part2.pdf out/p2
     pdfimages -list part2.pdf     # if embedded, -j gives original resolution
EOF
