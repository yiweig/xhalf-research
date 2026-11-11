#!/bin/sh
# T-016: independent two-direction test of the four banked-MSR words in B's reset handler.
#
# Question (T-015 §1.2/§5): are the two "Ghidra marks them undefined / Capstone+LLVM decode them"
# statements (i) reproducible and (ii) correctly localised to a Ghidra ARM-language gap?
#
# Difference from T-014's tests/t014-arch-differential.sh:
#   * the four words are read out of the firmware at run time (od), not hard-coded, so the test
#     cannot silently drift from the bytes; nothing is committed except this script;
#   * round-trip: in addition to asking "does the decoder accept the word", the mnemonics are
#     re-assembled under each -march and the resulting encodings are compared byte-for-byte with
#     the firmware words. Acceptance alone was all T-014/T-015 established;
#   * a baseline-ARMv7-A positive control (a plain CPSR MSR) is included so a blanket "LLVM
#     rejects everything" artefact would be visible.
#
# Tools: Apple clang/objdump 21.0.0 only. Read-only with respect to firmware/. The transient
# directory is inside the repo and is removed on exit.
set -eu
cd "$(dirname "$0")/.."

BIN=firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
OFF=0xEE0          # file offset of 0x40000EE0 (base 0x40000000 is the ASSUMPTION under test)
T=.scratch/t016-arch
rm -rf "$T"; mkdir -p "$T"
trap 'rm -rf "$T"' EXIT

echo "# tools"
clang --version | head -1
objdump --version | head -1

# --- words straight from the firmware, little-endian, as .inst directives -----------------
W1=$(od -An -tx4 -j $((OFF + 0))  -N4 "$BIN" | tr -d ' \n')
W2=$(od -An -tx4 -j $((OFF + 4))  -N4 "$BIN" | tr -d ' \n')
W3=$(od -An -tx4 -j $((OFF + 8))  -N4 "$BIN" | tr -d ' \n')
W4=$(od -An -tx4 -j $((OFF + 12)) -N4 "$BIN" | tr -d ' \n')
BYTES=$(od -An -tx1 -j $((OFF)) -N16 "$BIN" | tr -d " \n")
echo "# words at file $OFF (runtime 0x40000EE0, base assumption 0x40000000), LE words: $W1 $W2 $W3 $W4"
echo "# same 16 bytes as stored: $BYTES"

{
  echo '.syntax unified'; echo '.arm'; echo '.text'
  echo ".inst 0x$W1"; echo ".inst 0x$W2"; echo ".inst 0x$W3"; echo ".inst 0x$W4"
} > "$T/words.s"
clang -target arm-none-eabi -c "$T/words.s" -o "$T/words.o"

echo
echo "## direction 1: disassemble the firmware words under three triples"
for t in armv7-none-eabi armv7ve-none-eabi armv8a-none-eabi; do
  echo "== objdump --triple=$t"
  objdump --triple=$t -d "$T/words.o" \
    | grep -E '^\s+[0-9a-f]+:' | sed 's/^/   /'
done

echo
echo "## direction 2: assemble the mnemonics under three -march values and compare encodings"
printf '.syntax unified\n.arm\n.text\nmsr sp_irq, r3\nmsr sp_fiq, r2\nmsr sp_abt, r2\nmsr sp_und, r2\n' > "$T/banked.s"
for m in armv7-a armv7ve armv8-a; do
  echo "== clang -march=$m  (four banked MSRs)"
  if clang -target arm-none-eabi -march=$m -c "$T/banked.s" -o "$T/b-$m.o" 2>"$T/e-$m"; then
    GOT=$(objdump -s -j .text "$T/b-$m.o" | awk '/^ 0000/ {print $2 $3 $4 $5}')
    WANT="$BYTES"   # stored-byte order, so it compares directly with objdump -s
    echo "   accepted; encodings $GOT"
    if [ "$GOT" = "$WANT" ]; then
      echo "   ROUND-TRIP MATCH: the firmware words are exactly what this assembler emits"
    else
      echo "   ROUND-TRIP MISMATCH: expected $WANT"
    fi
  else
    echo "   REJECTED by the assembler:"
    head -2 "$T/e-$m" | sed 's/^/     /'
  fi
done

echo
echo "## control: a baseline-ARMv7-A MSR (CPSR immediate) must be accepted by all three"
printf '.syntax unified\n.arm\n.text\nmsr cpsr_c, #0xd2\n' > "$T/base.s"
for m in armv7-a armv7ve armv8-a; do
  if clang -target arm-none-eabi -march=$m -c "$T/base.s" -o "$T/c-$m.o" 2>/dev/null; then
    echo "   $m: accepted ($(objdump -s -j .text "$T/c-$m.o" | awk '/^ 0000/ {print $2 $3 $4 $5}'))"
  else
    echo "   $m: REJECTED (would indicate a broken control, not a firmware finding)"
  fi
done
