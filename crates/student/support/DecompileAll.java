// Prints C-like source for every function Ghidra finds. Run by the Ghidra entry in
// headless mode; the program being analysed is never executed.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class DecompileAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        int count = 0;
        while (it.hasNext() && !monitor.isCancelled()) {
            Function f = it.next();
            if (f.isExternal() || f.isThunk()) {
                continue;
            }
            DecompileResults r = ifc.decompileFunction(f, 60, monitor);
            if (r != null && r.decompileCompleted()) {
                println("// ===== " + f.getName() + " at " + f.getEntryPoint());
                println(r.getDecompiledFunction().getC());
                count++;
            }
        }
        println("// decompiled " + count + " functions");
    }
}
