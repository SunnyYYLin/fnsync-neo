// Export decompiled C pseudocode (or symbol listing) by address, name pattern, exports, or all functions.
// Headless usage:
//   analyzeHeadless <proj_dir> <proj_name> -process <program> -noanalysis -readOnly \
//     -scriptPath c:\Users\Sunny\Projects\RE\scripts \
//     -postScript ExportFunctions.java "<target_spec>" "<output_file>" [timeout_sec=60] [max_funcs=500]
//
// <target_spec> forms (use "++" or "~" for multiple entries on Windows to avoid cmd.exe comma splitting, or "@file.txt"):
//   - "0x140001000++0x140002000"  (hex addresses; matches function at or containing addr)
//   - "@targets.txt"              (one address or name pattern per line)
//   - "exports"                   (all exported/entry-point functions)
//   - "all"                       (all non-thunk functions up to max_funcs)
//   - "list" or "list:<substr>"   (fast symbol/function index without decompiling)
//   - "name:<pat1++pat2>"         (functions whose name contains pat1 or pat2, case-insensitive)
//   - "<pat1++pat2>"              (if not hex address / keyword, treated as name pattern)
//
//@category RE

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class ExportFunctions extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 2) {
			println("Usage: ExportFunctions.java <target_spec> <output_file> [timeout_sec] [max_funcs]");
			return;
		}

		String spec = args[0].trim();
		String outPath = args[1];
		int timeoutSec = args.length >= 3 ? Integer.parseInt(args[2]) : 60;
		int maxFuncs = args.length >= 4 ? Integer.parseInt(args[3]) : 500;

		FunctionManager funcMgr = currentProgram.getFunctionManager();
		SymbolTable symTab = currentProgram.getSymbolTable();

		boolean listOnly = false;
		String listFilter = null;
		if (spec.equalsIgnoreCase("list")) {
			listOnly = true;
		}
		else if (spec.toLowerCase(Locale.ROOT).startsWith("list:")) {
			listOnly = true;
			listFilter = spec.substring(5).trim().toLowerCase(Locale.ROOT);
		}

		List<Function> targets = new ArrayList<>();
		Set<Address> seenEntries = new HashSet<>();

		if (listOnly) {
			FunctionIterator it = funcMgr.getFunctions(true);
			while (it.hasNext() && !monitor.isCancelled()) {
				Function f = it.next();
				if (listFilter == null || listFilter.isEmpty()
						|| f.getName().toLowerCase(Locale.ROOT).contains(listFilter)) {
					targets.add(f);
				}
			}
			writeFunctionList(targets, outPath, spec);
			return;
		}

		if (spec.equalsIgnoreCase("exports")) {
			AddressIterator entries = symTab.getExternalEntryPointIterator();
			while (entries.hasNext() && !monitor.isCancelled()) {
				Address addr = entries.next();
				Function f = funcMgr.getFunctionAt(addr);
				if (f == null) {
					f = funcMgr.getFunctionContaining(addr);
				}
				if (f != null && seenEntries.add(f.getEntryPoint())) {
					targets.add(f);
				}
			}
		}
		else if (spec.equalsIgnoreCase("all")) {
			FunctionIterator it = funcMgr.getFunctions(true);
			while (it.hasNext() && !monitor.isCancelled() && targets.size() < maxFuncs) {
				Function f = it.next();
				if (!f.isThunk() && !f.isExternal() && seenEntries.add(f.getEntryPoint())) {
					targets.add(f);
				}
			}
		}
		else if (spec.startsWith("@")) {
			List<String> lines = Files.readAllLines(Paths.get(spec.substring(1)), StandardCharsets.UTF_8);
			for (String line : lines) {
				String s = line.trim();
				if (s.isEmpty() || s.startsWith("#")) {
					continue;
				}
				if (looksLikeAddressList(s)) {
					addAddressTokens(s, funcMgr, seenEntries, targets);
				}
				else {
					addNamePattern(s, funcMgr, seenEntries, targets, maxFuncs);
				}
			}
		}
		else if (looksLikeAddressList(spec)) {
			addAddressTokens(spec, funcMgr, seenEntries, targets);
		}
		else {
			String patSpec = spec.toLowerCase(Locale.ROOT).startsWith("name:")
				? spec.substring(5)
				: spec;
			for (String p : patSpec.split("\\+\\+|~|,|;|\\|")) {
				String clean = p.trim();
				if (!clean.isEmpty()) {
					addNamePattern(clean, funcMgr, seenEntries, targets, maxFuncs);
				}
			}
		}

		println("ExportFunctions: decompiling " + targets.size() + " function(s) for spec=" + spec);

		File outFile = new File(outPath);
		if (outFile.getParentFile() != null) {
			outFile.getParentFile().mkdirs();
		}

		DecompInterface decomp = new DecompInterface();
		DecompileOptions opts = new DecompileOptions();
		opts.grabFromProgram(currentProgram);
		decomp.setOptions(opts);
		decomp.toggleCCode(true);
		decomp.toggleSyntaxTree(false);
		decomp.setSimplificationStyle("decompile");

		try (PrintWriter pw = new PrintWriter(new BufferedWriter(
				new OutputStreamWriter(new FileOutputStream(outFile), StandardCharsets.UTF_8)))) {
			pw.println("// Program: " + currentProgram.getName());
			pw.println("// Target spec: " + spec);
			pw.println("// Target functions: " + targets.size());
			pw.println();

			if (!decomp.openProgram(currentProgram)) {
				pw.println("// ERROR: Failed to open program in decompiler: " + decomp.getLastMessage());
				return;
			}

			int count = 0;
			for (Function func : targets) {
				if (monitor.isCancelled() || count >= maxFuncs) {
					break;
				}
				pw.println("/* ==========================================================================");
				pw.println(" * Function: " + func.getName() + " @ 0x" + func.getEntryPoint());
				pw.println(" * Size: " + func.getBody().getNumAddresses() + " bytes");
				pw.println(" * Signature: " + func.getPrototypeString(false, false));
				pw.println(" * ========================================================================== */");

				DecompileResults res = decomp.decompileFunction(func, timeoutSec, monitor);
				if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
					pw.println(res.getDecompiledFunction().getC());
				}
				else {
					String err = (res != null) ? res.getErrorMessage() : "null result";
					String fallbackCode = tryFallbackDecompile(decomp, func, timeoutSec);
					if (fallbackCode != null) {
						pw.println("// NOTE: full 'decompile' failed (" + err + "); emitted fallback C:");
						pw.println(fallbackCode);
					}
					else {
						pw.println("// DECOMPILE FAILED: " + err);
					}
				}
				pw.println();
				count++;
			}
			println("ExportFunctions: wrote " + count + " decompiled function(s) to " + outFile.getAbsolutePath());
		}
		finally {
			decomp.dispose();
		}
	}

	private String tryFallbackDecompile(DecompInterface decomp, Function func, int timeoutSec) {
		for (String style : new String[] { "normalize", "firstpass" }) {
			try {
				decomp.setSimplificationStyle(style);
				DecompileResults r = decomp.decompileFunction(func, timeoutSec, monitor);
				if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
					return "// style=" + style + "\n" + r.getDecompiledFunction().getC();
				}
			}
			catch (Exception ignored) {
			}
			finally {
				try {
					decomp.setSimplificationStyle("decompile");
				}
				catch (Exception ignored) {
				}
			}
		}
		return null;
	}

	private void writeFunctionList(List<Function> funcs, String outPath, String spec) throws Exception {
		File outFile = new File(outPath);
		if (outFile.getParentFile() != null) {
			outFile.getParentFile().mkdirs();
		}
		try (PrintWriter pw = new PrintWriter(new BufferedWriter(
				new OutputStreamWriter(new FileOutputStream(outFile), StandardCharsets.UTF_8)))) {
			pw.println("# Program: " + currentProgram.getName() + " | spec=" + spec + " | count=" + funcs.size());
			for (Function f : funcs) {
				pw.printf("0x%s\t%6d\t%s\t%s%n",
					f.getEntryPoint().toString(),
					f.getBody().getNumAddresses(),
					f.getName(),
					f.getPrototypeString(false, false));
			}
		}
		println("ExportFunctions: listed " + funcs.size() + " function(s) to " + outFile.getAbsolutePath());
	}

	private void addAddressTokens(String spec, FunctionManager funcMgr, Set<Address> seenEntries,
			List<Function> targets) throws Exception {
		for (String tok : spec.split("\\+\\+|~|,|;|\\|")) {
			String s = tok.trim();
			if (s.isEmpty()) {
				continue;
			}
			if (s.startsWith("0x") || s.startsWith("0X")) {
				s = s.substring(2);
			}
			Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(s);
			Function f = funcMgr.getFunctionAt(addr);
			if (f == null) {
				f = funcMgr.getFunctionContaining(addr);
			}
			if (f != null && seenEntries.add(f.getEntryPoint())) {
				targets.add(f);
			}
			else if (f == null) {
				println("WARNING: No function at/containing address 0x" + s);
			}
		}
	}

	private void addNamePattern(String pat, FunctionManager funcMgr, Set<Address> seenEntries,
			List<Function> targets, int maxFuncs) {
		String lowerPat = pat.toLowerCase(Locale.ROOT);
		FunctionIterator it = funcMgr.getFunctions(true);
		while (it.hasNext() && !monitor.isCancelled() && targets.size() < maxFuncs) {
			Function f = it.next();
			if (f.getName().toLowerCase(Locale.ROOT).contains(lowerPat)) {
				if (seenEntries.add(f.getEntryPoint())) {
					targets.add(f);
				}
			}
		}
	}

	private boolean looksLikeAddressList(String spec) {
		for (String tok : spec.split("\\+\\+|~|,|;|\\|")) {
			String s = tok.trim();
			if (s.isEmpty()) {
				continue;
			}
			if (s.startsWith("0x") || s.startsWith("0X")) {
				s = s.substring(2);
			}
			if (!s.matches("[0-9a-fA-F]{6,16}")) {
				return false;
			}
		}
		return true;
	}
}
