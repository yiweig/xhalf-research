# T-474 fresh-project Ghidra cross-check; no persistent annotations are used.
# @category T474

RANGES = [
    (0x40000574, 0x400005A0, "low-boot table-driven checksum compare"),
    (0x40000604, 0x400006C4, "copy loops and claimed zero-fill"),
    (0x40000760, 0x40000790, "final indirect transfers"),
    (0x40029E04, 0x40029E68, "accumulator entry"),
    (0x4002A174, 0x4002A1F0, "claimed compare routine (code only)"),
    (0x40057D40, 0x40057D68, "byte-sum helper"),
]


def little_word(address, length):
    value = 0
    data = getBytes(address, length)
    for index in range(length):
        value |= (data[index] & 0xFF) << (8 * index)
    return value


for start, end, label in RANGES:
    println("RANGE [0x%08X,0x%08X) %s" % (start, end, label))
    address = toAddr(start)
    disassemble(address)
    instruction = getInstructionAt(address)
    while instruction is not None and instruction.getAddress().getOffset() < end:
        address = instruction.getAddress()
        va = address.getOffset()
        raw = little_word(address, instruction.getLength())
        println("0x%08X: 0x%08X  %s" % (va, raw, instruction.toString()))
        instruction = getInstructionAfter(address)
    println("END RANGE")
