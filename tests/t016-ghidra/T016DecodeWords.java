// T-016 independent per-word A32 decode probe (Ghidra 12.1.4 headless).
//
// Written from scratch for T-016; it does NOT reuse scripts/disassembly/ghidra/DumpA32Ranges.java.
// Purpose: for a bounded address range, attempt to create one instruction per word and report the
// result, so that "Ghidra <undefined>" claims can be checked without auto-analysis or function
// discovery. No auto-analysis; no project retained; nothing is written except stdout.
//
// Arguments: <startAddr> <endAddrExclusive> [startAddr endAddrExclusive]...
//   addresses are hex with 0x prefix, in the Program's default address space.
//
// Runs with -noanalysis; the raw BinaryLoader still maps bytes at -loader-baseAddr, so
// address - base == file offset for the deliberately contiguous raw import.

import ghidra.app.script.GhidraScript;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;

public class T016DecodeWords extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            println("usage: T016DecodeWords.java <start> <endExclusive> [...]");
            return;
        }
        println("LANGUAGE=" + currentProgram.getLanguageID());
        println("COMPILER_SPEC=" + currentProgram.getCompilerSpec().getCompilerSpecID());
        println("IMAGE_BASE=" + currentProgram.getImageBase());

        Memory mem = currentProgram.getMemory();
        // One disassembler for the whole run; -noanalysis means nothing else creates instructions.
        Disassembler dis = Disassembler.getDisassembler(currentProgram, monitor, null);

        for (int i = 0; i + 1 < args.length; i += 2) {
            long start = Long.decode(args[i]);
            long end = Long.decode(args[i + 1]);
            println(String.format("RANGE 0x%08x..0x%08x", start, end));
            for (long a = start; a < end; a += 4) {
                Address addr = toAddr(a);
                Instruction insn = getInstructionAt(addr);
                if (insn == null) {
                    try {
                        dis.disassemble(addr, null, true);
                    }
                    catch (Exception e) {
                        println(String.format("0x%08x ERROR %s", a, e.getMessage()));
                        continue;
                    }
                    insn = getInstructionAt(addr);
                }
                if (insn == null) {
                    byte[] raw = new byte[4];
                    int n = mem.getBytes(addr, raw);
                    StringBuilder hex = new StringBuilder();
                    for (int k = 0; k < n; k++) {
                        hex.append(String.format("%02x", raw[k]));
                    }
                    println(String.format("0x%08x %-8s UNDEFINED", a, hex));
                }
                else {
                    println(String.format("0x%08x %-8s %s", a, insn.getLength() + "B",
                        insn.toString()));
                }
            }
        }
    }
}
