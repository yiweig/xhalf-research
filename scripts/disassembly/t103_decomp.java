// T-103: bounded function-creation + decompilation for selected VAs.
// Read-only w.r.t. the firmware image; writes only a text report to the path given
// as the last script arg. Usage:
//   analyzeHeadless <proj> <name> -import <app.bin> -processor ARM:LE:32:v7 \
//     -loader BinaryLoader -loader-baseAddr 0x40000000 -noanalysis \
//     -scriptPath scripts/disassembly/ghidra -postScript T103Decomp.java <out.txt> <hex> [<hex>...]
// For each VA: flow-following disassembly, createFunction, then decompile the
// function containing the address. One level of direct callees is also created so
// the decompiler can type calls; no recursive expansion beyond that.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.PrintWriter;
import java.util.*;

public class t103_decomp extends GhidraScript {
    private void ensureFunc(Address a) {
        if (a == null) return;
        Function f = getFunctionContaining(a);
        if (f != null) return;
        try {
            new DisassembleCommand(a, null, true).applyTo(currentProgram, monitor);
            createFunction(a, null);
        } catch (Exception e) {
            println("ensureFunc failed at " + a + ": " + e);
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) { println("need out + addresses"); return; }
        PrintWriter pw = new PrintWriter(args[0]);
        pw.println("LANGUAGE=" + currentProgram.getLanguageID());
        pw.println("IMAGE_BASE=" + currentProgram.getImageBase());
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);

        List<Long> targets = new ArrayList<>();
        for (int i = 1; i < args.length; i++) targets.add(Long.parseLong(args[i].replace("0x", ""), 16));

        // pass 1: create the requested functions
        for (long t : targets) ensureFunc(toAddr(t));
        // pass 2: create one level of direct callees of the requested functions
        for (long t : targets) {
            Address a = toAddr(t);
            Function f = getFunctionContaining(a);
            if (f == null) continue;
            Set<Address> callees = new TreeSet<>();
            for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                if (ins.getFlowType().isCall()) {
                    for (Address c : ins.getFlows()) callees.add(c);
                }
            }
            for (Address c : callees) ensureFunc(c);
        }

        for (long t : targets) {
            Address a = toAddr(t);
            Function f = getFunctionContaining(a);
            pw.println();
            pw.println("==== TARGET " + a + " ====");
            if (f == null) { pw.println("  <no function>"); continue; }
            pw.println("FUNC " + f.getName() + " entry=" + f.getEntryPoint()
                    + " body=[" + f.getBody().getMinAddress() + "," + f.getBody().getMaxAddress().add(1) + ")"
                    + " bytes=" + f.getBody().getNumAddresses());
            pw.println("-- instructions --");
            int n = 0;
            for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                StringBuilder hex = new StringBuilder();
                for (byte b : ins.getBytes()) hex.append(String.format("%02x", b));
                pw.println(String.format("  %s  %-8s  %s", ins.getAddress(), hex, ins));
                if (++n > 900) { pw.println("  ...truncated"); break; }
            }
            pw.println("-- pseudocode --");
            DecompileResults res = di.decompileFunction(f, 90, new ConsoleTaskMonitor());
            if (res.decompileCompleted()) {
                pw.println(res.getDecompiledFunction().getC());
            } else {
                pw.println("  DECOMPILE FAILED: " + res.getErrorMessage());
            }
        }
        pw.close();
        di.dispose();
        println("WROTE " + args[0]);
    }
}
