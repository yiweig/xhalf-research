// T-015: bounded A32 disassembly of selected ranges for candidate B.
// Run with: analyzeHeadless <proj> <name> -import <bin> -processor ARM:LE:32:v8
//           -loader BinaryLoader -loader-baseAddr 0x40000000 -noanalysis
//           -scriptPath scripts/disassembly/ghidra -postScript DumpA32Ranges.java
// Prints language, image base and linear disassembly; creates no functions and
// does not follow flow outside each requested range.

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;

public class DumpA32Ranges extends GhidraScript {
    @Override
    public void run() throws Exception {
        println("LANGUAGE=" + currentProgram.getLanguageID());
        println("COMPILER_SPEC=" + currentProgram.getCompilerSpec().getCompilerSpecID());
        println("IMAGE_BASE=" + currentProgram.getImageBase());

        long[][] ranges = new long[][] {
            {0x40000EC0L, 0x40000FC0L}, // reset routine, first 64 words
            {0x40001180L, 0x400011C0L}, // direct callee 1
            {0x4000143CL, 0x40001490L}, // MMU-style routine + veneers
            {0x400017C0L, 0x40001808L}, // direct callee 3 (pool at 0x40001804)
            {0x4000148CL, 0x400014A0L}, // indirect jump target from 0x40000060
        };

        for (long[] r : ranges) {
            Address start = toAddr(r[0]);
            Address end = toAddr(r[1]);
            DisassembleCommand cmd =
                new DisassembleCommand(start, new AddressSet(start, end.subtract(1)), false);
            cmd.applyTo(currentProgram, monitor);
            println("");
            println("== RANGE " + start + " .. " + end + " ==");
            Address a = start;
            while (a.compareTo(end) < 0) {
                Instruction insn = getInstructionAt(a);
                if (insn == null) {
                    println(String.format("  %s  <undefined>", a));
                    a = a.add(4);
                } else {
                    StringBuilder hex = new StringBuilder();
                    for (byte b : insn.getBytes()) {
                        hex.append(String.format("%02x", b));
                    }
                    println(String.format("  %s  %-8s  %s", a, hex.toString(), insn));
                    a = a.add(insn.getLength());
                }
            }
        }

        // Forced per-word decode: independent of sequential-flow stops.
        println("");
        println("== FORCED PER-WORD 40000ec0 .. 40000fc0 (each word decoded in isolation) ==");
        for (long w = 0x40000EC0L; w < 0x40000FC0L; w += 4) {
            Address addr = toAddr(w);
            if (getInstructionAt(addr) == null) {
                DisassembleCommand one =
                    new DisassembleCommand(addr, new AddressSet(addr, addr), false);
                one.applyTo(currentProgram, monitor);
            }
            Instruction insn = getInstructionAt(addr);
            StringBuilder hex = new StringBuilder();
            byte[] raw = new byte[4];
            if (insn != null) {
                for (byte b : insn.getBytes()) {
                    hex.append(String.format("%02x", b));
                }
                println(String.format("  %s  %-8s  %s", addr, hex.toString(), insn));
            } else {
                for (int i = 0; i < 4; i++) {
                    raw[i] = getByte(addr.add(i));
                }
                for (byte b : raw) {
                    hex.append(String.format("%02x", b));
                }
                println(String.format("  %s  %-8s  <undefined>", addr, hex.toString()));
            }
        }

    }
}
