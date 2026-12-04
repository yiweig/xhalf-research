// T-304 Ghidra 12.1.4 headless post-script: linear (non-flow) disassembly of given [start,end) ranges.
// Args: outfile start1 end1 [start2 end2 ...] (hex). Each 4-aligned address is disassembled individually
// (restricted set = that word, followFlow=false), so data words that decode are also listed, like Capstone.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.io.*;
public class t304_GhidraDis extends GhidraScript {
  public void run() throws Exception {
    String[] a = getScriptArgs();
    PrintWriter pw = new PrintWriter(new FileWriter(a[0]));
    AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
    for (int k = 1; k + 1 < a.length; k += 2) {
      long s = Long.parseLong(a[k], 16), e = Long.parseLong(a[k + 1], 16);
      for (long x = s; x < e; x += 4) {
        Address ad = sp.getAddress(x);
        AddressSet one = new AddressSet(ad, ad.add(3));
        new DisassembleCommand(one, one, false).applyTo(currentProgram);
        Instruction in = currentProgram.getListing().getInstructionAt(ad);
        pw.println(String.format("%08x %s", x, in == null ? "(undefined)" : in.toString()));
      }
    }
    pw.close();
  }
}
