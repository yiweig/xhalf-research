#!/bin/sh
# T-002 reproducible firmware identity checks — read-only.
# Run from repo root:  sh research/icatch/checks.sh
# Companion to research/icatch/hardware-evidence.md §3 and §6.
#
# WARNING about counting: these files are near-binary with very few newlines.
# `grep -c` counts matching LINES, not occurrences, and will undercount badly.
# Always use  grep -a -o ... | wc -l  for occurrence counts.

set -u
F=firmware/original/2.00/FPUPDATE.DAT

echo "== expected source hash =="
cat <<'EOF'
3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68  firmware/original/2.00/FPUPDATE.DAT
EOF

echo
echo "== actual hashes =="
shasum -a 256 firmware/original/*/FPUPDATE.DAT

echo
echo "== token occurrence counts per version =="
for f in firmware/original/*/FPUPDATE.DAT; do
  echo "-- $f"
  for m in icatch iCatch ICATCH SPCA SPCA6500 V50M V50A V50MS V50AS V38A IMX283 IMX SPHOST Synaptics Nanya AP6256 AMPAK TC58NVG LPDDR3 DDR3L; do
    printf "   %-10s %s\n" "$m" "$(LC_ALL=C grep -a -o -- "$m" "$f" 2>/dev/null | wc -l | tr -d ' ')"
  done
done

echo
echo "== byte ranges in 2.00 (decimal : hex start : hex end, end-exclusive) =="
for m in V50M V50A V50MS V50AS V38A "Supported by iCatchtek, INC" IMX283 "SPCA6500" "EVB_LPDDR3_4G_MDP_400MHz.prm" LPDDR3; do
  LC_ALL=C grep -a -b -o -- "$m" "$F" | while IFS=: read -r off _; do
    printf "   %-30s %10s : 0x%X : 0x%X\n" "$m" "$off" "$off" "$((off + ${#m}))"
  done
done

echo
echo "== context: iCatch SoC variant table =="
dd if="$F" bs=1 skip=162266990 count=190 2>/dev/null | LC_ALL=C tr '\000' '\n' | head -30

echo
echo "== context: memory type string =="
dd if="$F" bs=1 skip=162728080 count=320 2>/dev/null | LC_ALL=C tr '\000' '\n' | cat -v | head -20

echo
echo "== context: sensor driver =="
dd if="$F" bs=1 skip=162373700 count=320 2>/dev/null | LC_ALL=C tr '\000' '\n' | cat -v | head -20
