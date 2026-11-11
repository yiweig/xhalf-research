#!/bin/sh
# T-014: architecture-gating differential for the four reset-handler words.
#
# Question: are 0xE121F303 / 0xE12DF202 / 0xE125F302 / 0xE127F302 (bytes at
# 0x8FE4C00..0x8FE4C0C in FPUPDATE.DAT 2.00, i.e. runtime 0x40000EE0-0x40000EEC)
# encodable in baseline ARMv7-A, or do they need ARMv7VE / ARMv8-A A32?
#
# Two independent directions, both with Apple LLVM 21.0.0:
#   1. disassembler: same instruction words under three arch triples
#   2. assembler: the mnemonic the decoders produce, under three -march values
#
# The 4 words are hex constants already published in
# research/disassembly/executable-candidates.md §3.5 -- no firmware bytes are
# copied here. Everything is written to a transient .scratch/ dir and removed.
# Read-only with respect to firmware/.
set -eu
cd "$(dirname "$0")/.."
T=.scratch/t014-arch
rm -rf "$T"
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT

cat > "$T/words.s" <<'EOF'
.syntax unified
.arm
.text
.inst 0xE121F303
.inst 0xE12DF202
.inst 0xE125F302
.inst 0xE127F302
EOF

echo "# tool: $(clang --version | head -1)"
clang -target arm-none-eabi -c "$T/words.s" -o "$T/words.o"

for t in armv7-none-eabi armv7ve-none-eabi armv8a-none-eabi; do
  echo "== disasm: objdump --triple=$t"
  objdump --triple=$t -d "$T/words.o" | grep -E 'e12[0-9a-f]{5}' | sed 's/^ */  /'
done

printf '.syntax unified\n.arm\n.text\nmsr sp_irq, r3\n' > "$T/msr.s"
for m in armv7-a armv7ve armv8-a; do
  echo "== asm: clang -target arm-none-eabi -march=$m  ('msr sp_irq, r3')"
  if clang -target arm-none-eabi -march=$m -c "$T/msr.s" -o "$T/m.o" 2>"$T/err"; then
    echo "  ACCEPTED"
  else
    head -3 "$T/err" | sed 's/^/  /'
  fi
  rm -f "$T/m.o"
done
