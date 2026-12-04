// T-303 per-word A32 decode of every 4-byte-aligned word of the loaded block.
// args: outfile mode [startIdx endIdx]   mode = pseudo | cmd
//   pseudo: ghidra.app.util.PseudoDisassembler.disassemble(addr) (no program mutation, fast)
//   cmd   : ArmDisassembleCommand restricted to the word, instruction removed afterwards
// Output lines: va_hex|word_hex|text   (text "<undefined>" if no instruction / exception)
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import java.io.*;
public class t303_Sweep extends GhidraScript {
  public void run() throws Exception {
    String[] a = getScriptArgs();
    String mode = a[1];
    MemoryBlock blk = currentProgram.getMemory().getBlocks()[0];
    long base = blk.getStart().getOffset();
    long n = blk.getSize() / 4;
    long s = a.length > 2 ? Long.parseLong(a[2]) : 0, e = a.length > 3 ? Long.parseLong(a[3]) : n;
    if (e > n) e = n;
    println("T303 block " + blk.getName() + " base=" + Long.toHexString(base) + " size=" + blk.getSize() + " words=" + n + " mode=" + mode + " range=" + s + ".." + e);
    PseudoDisassembler pd = new PseudoDisassembler(currentProgram);
    byte[] buf = new byte[4];
    try (BufferedWriter w = new BufferedWriter(new FileWriter(a[0]), 1 << 20)) {
      for (long i = s; i < e; i++) {
        Address ad = toAddr(base + 4 * i);
        currentProgram.getMemory().getBytes(ad, buf);
        String t;
        if (mode.equals("pseudo")) {
          try { Instruction ins = pd.disassemble(ad); t = ins == null ? "<undefined>" : ins.toString(); }
          catch (Throwable ex) { t = "<undefined>"; }
        } else {
          ArmDisassembleCommand c = new ArmDisassembleCommand(new AddressSet(ad, ad.add(3)), new AddressSet(ad, ad.add(3)), false);
          c.enableCodeAnalysis(false);
          c.applyTo(currentProgram, monitor);
          Instruction ins = getInstructionAt(ad);
          t = ins == null ? "<undefined>" : ins.toString();
          if (ins != null) currentProgram.getListing().clearCodeUnits(ad, ad.add(3), false);
        }
        w.write(Long.toHexString(base + 4 * i)); w.write('|');
        w.write(String.format("%02x%02x%02x%02x", buf[3], buf[2], buf[1], buf[0])); w.write('|');
        w.write(t.replace('\n', ' ')); w.write('\n');
      }
    }
  }
}
