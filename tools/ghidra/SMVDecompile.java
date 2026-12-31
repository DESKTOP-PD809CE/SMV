/*
 * SMV Ghidra headless decompile post-script.
 *
 * Usage: -postScript SMVDecompile.java <output-file>
 *
 * This script is intentionally small and has no project-specific imports
 * beyond Ghidra's public decompiler API. It is embedded in smv_ghidra.dll
 * and written to a private temporary directory at runtime.
 */
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.SymbolTable;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

public class SMVDecompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args == null || args.length < 1) {
            println("SMVDecompile: missing output path argument");
            return;
        }
        File outFile = new File(args[0]);
        String mode = args.length >= 2 ? args[1].trim() : "all";
        if (!mode.equals("entry")) {
            mode = "all";
        }
        DecompInterface ifc = new DecompInterface();
        try {
            ifc.setOptions(new DecompileOptions());
            if (!ifc.openProgram(currentProgram)) {
                println("SMVDecompile: openProgram failed: " + ifc.getLastMessage());
                return;
            }
            FunctionManager fm = currentProgram.getFunctionManager();
            FunctionIterator functions = fm.getFunctions(true);
            SymbolTable symbols = currentProgram.getSymbolTable();
            int total = 0;
            int ok = 0;
            try (PrintWriter pw = new PrintWriter(
                    new OutputStreamWriter(new FileOutputStream(outFile), StandardCharsets.UTF_8))) {
                pw.println("/* Ghidra " + currentProgram.getName() +
                           " mode=" + mode + " */");
                while (functions.hasNext()) {
                    Function function = functions.next();
                    if (mode.equals("entry") &&
                            !symbols.isExternalEntryPoint(function.getEntryPoint())) {
                        continue;
                    }
                    total++;
                    DecompileResults result = ifc.decompileFunction(function, 60, monitor);
                    pw.println();
                    pw.println("/* " + function.getName(true) + " @ " + function.getEntryPoint() + " */");
                    if (result != null && result.decompileCompleted()) {
                        DecompiledFunction decompiled = result.getDecompiledFunction();
                        if (decompiled != null && decompiled.getC() != null) {
                            pw.println(decompiled.getC());
                            ok++;
                        } else {
                            pw.println("/* decompile failed: empty result */");
                        }
                    } else {
                        pw.println("/* decompile failed: " +
                                (result != null ? result.getErrorMessage() : "null result") + " */");
                    }
                }
                pw.println();
                pw.println("/* mode=" + mode + " functions=" + total +
                           " decompiled=" + ok + " */");
            }
        } finally {
            ifc.dispose();
        }
    }
}
