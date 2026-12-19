import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class DecompileTarget extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        FunctionIterator funcs = currentProgram.getFunctionManager().getFunctions(true);
        int count = 0;
        while (funcs.hasNext()) {
            Function f = funcs.next();
            String name = f.getName();
            if (name.equals("handle_input") || name.equals("check_auth") || name.equals("main")) {
                DecompileResults res = di.decompileFunction(f, 30, monitor);
                if (res != null && res.decompileCompleted()) {
                    println("===== " + name + " =====");
                    println(res.getDecompiledFunction().getC());
                    count++;
                } else {
                    println("DECOMPILE FAILED: " + name);
                }
            }
        }
        println("DECOMPILED_FUNCTIONS=" + count);
        di.dispose();
    }
}
