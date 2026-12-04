// Per-word forced A32 decode at the addresses listed in args[0] (one hex VA per line).
// Prints "PW|<va>|<word>|<ghidra text or <undefined>>". Each word is decoded alone so a
// bad word never truncates its neighbours (a linear sweep stops at the first bad word).
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.nio.file.*;
public class PerWordA32 extends GhidraScript {
  public void run() throws Exception {
    for (String ln : Files.readAllLines(Paths.get(getScriptArgs()[0]))) {
      ln = ln.trim(); if (ln.isEmpty()) continue;
      Address a = toAddr(Long.parseLong(ln.replace("0x",""), 16));
      ArmDisassembleCommand c = new ArmDisassembleCommand(new AddressSet(a, a.add(3)), new AddressSet(a, a.add(3)), false); // restricted to this word
      c.enableCodeAnalysis(false);
      c.applyTo(currentProgram, monitor);
      Instruction i = getInstructionAt(a);
      byte[] b = getBytes(a, 4);
      println("PW|" + a + "|" + String.format("%02x%02x%02x%02x", b[3],b[2],b[1],b[0]) + "|" +
              (i == null ? "<undefined>" : i.toString()));
    }
  }
}
