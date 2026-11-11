#!/bin/zsh
# T-010 independent-validator viewing aid: integer crops of T-008's 1:1 renders.
# Purpose: enlarge a region for reading WITHOUT resampling (crop only, no scaling).
# The crop inherits the 1:1 render's pixels; *-2x/*-3x upscales are NOT used.
#
# Usage: tests/t010-crop.sh <src.png> <outdir>     (arg 1 is currently unused, see T-010 §B.8)
# Requires: sips (macOS). Non-destructive: reads only, writes only under <outdir>.
# Outputs are disposable viewing aids: T-010 inspected them, recorded their SHA-256 in
# findings/validation.md §B.8, then deleted them so no derived imagery is committed.
set -euo pipefail
SRC_DIR=research/icatch/pages
OUT=${2:-tests/t010-crops}
mkdir -p "$OUT"

# name  source            W    H    offX offY   (sips --cropOffset = offsetY offsetX)
crop() {
  local name=$1 src=$2 w=$3 h=$4 ox=$5 oy=$6
  sips -c "$h" "$w" --cropOffset "$oy" "$ox" "$SRC_DIR/$src" --out "$OUT/$name.png" >/dev/null
  printf '%-26s %-18s W=%s H=%s off=(%s,%s)\n' "$name" "$src" "$w" "$h" "$ox" "$oy"
}

crop soc-mark          p2-p08-f1.png  300 420  570 450   # V1: SoC laser marking (V50A / line2 / 2329 / house-mark)
crop soc-house         p2-p08-f1.png  300 300  570 780   # V1: house-mark only
crop dram1-mark        p2-p08-f0.png  380 560  540 500   # V2: DRAM#1 NANYA marking (photo 59)
crop nand-mark         p2-p08-f0.png  420 360  540 110   # V3: NAND TC58NVG2S0H / BA16 (photo 59)
crop dram2-mark        p2-p07-f1.png  400 640  440 300   # V2: DRAM#2 NANYA marking (photo 58)
crop ap6256-shield     p2-p10-f0.png  360 340  600 280   # V4: AP6256 shield (photo 63)
crop syn-chip          p2-p11-f0.png  340 340  610 310   # V4: SYNAPTICS chip (photo 65)
crop syn-part          p2-p11-f0.png  200 340  660 320   # V4: SYN43456 suffix column only
crop insitu-module     p1-p09-f0.png  340 300 1090 470   # V4: AP6256 in situ (photo 37)
crop lens-nameplate    p1-p08-f1.png  460 300  590 110   # V5: lens nameplate (photo 36)
crop sensor-flex-code  p3-p05-f0.png  260 320 1130 380   # V6: flex code OVL D1620ZA/X1 18 (photo 75)
