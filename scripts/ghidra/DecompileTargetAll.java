import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

/**
 * DecompileTargetAll: decompile every defined (non-external, non-thunk)
 * function in the program and print each with a parseable marker:
 *   ===== <name> @ <entry> =====
 * Used by hunt_native.py as the evidence source for native detection rules.
 * Caps at 400 functions to stay inside VM heap limits.
 */
public class DecompileTargetAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        FunctionIterator funcs = currentProgram.getFunctionManager().getFunctions(true);
        int ok = 0, skipped = 0, failed = 0;
        while (funcs.hasNext()) {
            if (ok + failed >= 400) {
                println("FUNCTION_CAP_REACHED=400");
                break;
            }
            Function f = funcs.next();
            if (f.isExternal() || f.isThunk()) {
                skipped++;
                continue;
            }
            DecompileResults res = di.decompileFunction(f, 30, monitor);
            if (res != null && res.decompileCompleted()) {
                println("===== " + f.getName() + " @ " + f.getEntryPoint() + " =====");
                // print C line-by-line: one println = one log record, so
                // embedded newlines would otherwise lose the log prefix
                String code = res.getDecompiledFunction().getC();
                for (String cl : code.split("\n", -1)) {
                    println("C|" + cl);
                }
                ok++;
            } else {
                failed++;
                println("DECOMPILE FAILED: " + f.getName());
            }
        }
        println("DECOMPILED_FUNCTIONS=" + ok + " SKIPPED=" + skipped + " FAILED=" + failed);
        println("----- STRINGS -----");
        try {
            // Raw scan of .rodata*: catches string constants even where
            // Ghidra never created a defined-string data item.
            ghidra.program.model.mem.Memory mem = currentProgram.getMemory();
            for (ghidra.program.model.mem.MemoryBlock block : mem.getBlocks()) {
                if (!block.isInitialized()) continue;
                String bname = block.getName();
                if (bname == null || !bname.contains("rodata")) continue;
                long size = Math.min(block.getSize(), 8L * 1024 * 1024);
                byte[] bytes = new byte[(int) size];
                block.getBytes(block.getStart(), bytes);
                int runStart = -1;
                for (int i = 0; i <= bytes.length; i++) {
                    int b = i < bytes.length ? (bytes[i] & 0xFF) : -1;
                    boolean printable = (b >= 0x20 && b <= 0x7E)
                        || b == 0x09 || b == 0x0A || b == 0x0D;
                    if (printable) {
                        if (runStart < 0) runStart = i;
                    } else {
                        boolean terminated = b == 0;
                        if (runStart >= 0 && terminated && i - runStart >= 2) {
                            String s = new String(bytes, runStart, i - runStart,
                                java.nio.charset.StandardCharsets.US_ASCII)
                                .replace("\\", "\\\\").replace("\"", "\\\"")
                                .replace("\n", "\\n").replace("\r", "\\r")
                                .replace("\t", "\\t");
                            println("STRING "
                                + block.getStart().add(runStart)
                                + ": \"" + s + "\"");
                        }
                        runStart = -1;
                    }
                }
            }
        } catch (Exception e) {
            println("STRING_DUMP_FAILED");
        }
        println("----- END STRINGS -----");
        di.dispose();
    }
}
