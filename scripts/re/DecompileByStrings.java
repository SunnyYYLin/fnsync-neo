// Decompile functions referencing matching strings (defined strings + raw UTF-8/UTF-16LE bytes).
// Headless usage:
//   analyzeHeadless <proj_dir> <proj_name> -process <program> -noanalysis -readOnly \
//     -scriptPath c:\Users\Sunny\Projects\RE\scripts \
//     -postScript DecompileByStrings.java "<pat1++pat2 or @patterns.txt>" "<output_file>" [timeout_sec=60] [max_funcs=200]
//
// Note: Use "++" or "~" (or "@file_path") to pass multiple patterns on Windows without cmd.exe splitting commas/pipes.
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
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class DecompileByStrings extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 2) {
			println("Usage: DecompileByStrings.java <pat1++pat2 | @patterns.txt> <output_file> [timeout_sec] [max_funcs]");
			return;
		}

		String rawPatterns = args[0];
		String outPath = args[1];
		int timeoutSec = args.length >= 3 ? Integer.parseInt(args[2]) : 60;
		int maxFuncs = args.length >= 4 ? Integer.parseInt(args[3]) : 200;

		List<String> cleanPatterns = parsePatterns(rawPatterns);
		if (cleanPatterns.isEmpty()) {
			println("No non-empty patterns provided.");
			return;
		}

		ReferenceManager refMgr = currentProgram.getReferenceManager();
		FunctionManager funcMgr = currentProgram.getFunctionManager();
		Listing listing = currentProgram.getListing();
		Memory memory = currentProgram.getMemory();

		Map<Function, List<String>> matchedFuncs = new LinkedHashMap<>();

		// 1. Search defined strings in Listing (case-insensitive substring)
		DataIterator dataIt = listing.getDefinedData(true);
		while (dataIt.hasNext() && !monitor.isCancelled()) {
			Data data = dataIt.next();
			if (!data.hasStringValue()) {
				continue;
			}
			Object val = data.getValue();
			if (val == null) {
				continue;
			}
			String strVal = val.toString();
			String lowerVal = strVal.toLowerCase(Locale.ROOT);
			for (String pat : cleanPatterns) {
				if (lowerVal.contains(pat.toLowerCase(Locale.ROOT))) {
					collectRefsForData(data.getAddress(), pat, strVal, refMgr, funcMgr, matchedFuncs);
					break;
				}
			}
		}

		// 2. Search raw UTF-8 and UTF-16LE byte occurrences in initialized memory (essential for Rust &str slices)
		for (MemoryBlock block : memory.getBlocks()) {
			if (!block.isInitialized()) {
				continue;
			}
			Address start = block.getStart();
			Address end = block.getEnd();

			for (String pat : cleanPatterns) {
				searchRawPattern(memory, start, end, pat, pat.getBytes(StandardCharsets.UTF_8),
					"UTF-8", refMgr, funcMgr, listing, matchedFuncs);
				searchRawPattern(memory, start, end, pat, pat.getBytes(StandardCharsets.UTF_16LE),
					"UTF-16LE", refMgr, funcMgr, listing, matchedFuncs);
			}
		}

		println("DecompileByStrings: matched " + matchedFuncs.size() + " unique function(s) for " + cleanPatterns);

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
			pw.println("// Patterns: " + cleanPatterns);
			pw.println("// Matched functions: " + matchedFuncs.size());
			pw.println();

			if (!decomp.openProgram(currentProgram)) {
				pw.println("// ERROR: Failed to open program in decompiler: " + decomp.getLastMessage());
				return;
			}

			int count = 0;
			for (Map.Entry<Function, List<String>> entry : matchedFuncs.entrySet()) {
				if (monitor.isCancelled() || count >= maxFuncs) {
					if (count >= maxFuncs) {
						pw.println("// Truncated at max_funcs=" + maxFuncs);
					}
					break;
				}
				Function func = entry.getKey();
				pw.println("/* ==========================================================================");
				pw.println(" * Function: " + func.getName() + " @ 0x" + func.getEntryPoint());
				pw.println(" * Size: " + func.getBody().getNumAddresses() + " bytes");
				pw.println(" * Signature: " + func.getPrototypeString(false, false));
				pw.println(" * Matched string refs:");
				Set<String> dedupNotes = new LinkedHashSet<>(entry.getValue());
				for (String note : dedupNotes) {
					pw.println(" *   - " + note);
				}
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
			println("DecompileByStrings: wrote " + count + " decompiled function(s) to " + outFile.getAbsolutePath());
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

	private List<String> parsePatterns(String raw) throws IOException {
		List<String> out = new ArrayList<>();
		if (raw.startsWith("@")) {
			List<String> lines = Files.readAllLines(Paths.get(raw.substring(1)), StandardCharsets.UTF_8);
			for (String line : lines) {
				String trimmed = line.trim();
				if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
					out.add(trimmed);
				}
			}
			return out;
		}
		for (String p : raw.split("\\+\\+|~|\\|")) {
			String trimmed = p.trim();
			if (!trimmed.isEmpty()) {
				out.add(trimmed);
			}
		}
		return out;
	}

	private void collectRefsForData(Address base, String pat, String preview,
			ReferenceManager refMgr, FunctionManager funcMgr,
			Map<Function, List<String>> matchedFuncs) {
		String safePreview = sanitize(preview);
		ReferenceIterator it = refMgr.getReferencesTo(base);
		while (it.hasNext()) {
			addRefFunction(it.next(), pat + " [defined]", base, safePreview, funcMgr, matchedFuncs);
		}
	}

	private void searchRawPattern(Memory memory, Address blockStart, Address blockEnd, String pat,
			byte[] needle, String encoding, ReferenceManager refMgr, FunctionManager funcMgr,
			Listing listing, Map<Function, List<String>> matchedFuncs) {
		if (needle.length == 0) {
			return;
		}
		Address cur = blockStart;
		while (cur != null && cur.compareTo(blockEnd) <= 0 && !monitor.isCancelled()) {
			Address hit = memory.findBytes(cur, blockEnd, needle, null, true, monitor);
			if (hit == null) {
				break;
			}
			String preview = readContextPreview(memory, hit, Math.min(80, needle.length + 32), encoding);

			ReferenceIterator directRefs = refMgr.getReferencesTo(hit);
			boolean foundAny = false;
			while (directRefs.hasNext()) {
				foundAny = true;
				addRefFunction(directRefs.next(), pat + " [" + encoding + "]", hit, preview, funcMgr, matchedFuncs);
			}

			Data containing = listing.getDataContaining(hit);
			if (containing != null && !containing.getAddress().equals(hit)) {
				ReferenceIterator dataRefs = refMgr.getReferencesTo(containing.getAddress());
				while (dataRefs.hasNext()) {
					foundAny = true;
					addRefFunction(dataRefs.next(),
						pat + " [" + encoding + " in data@" + containing.getAddress() + "]",
						hit, preview, funcMgr, matchedFuncs);
				}
			}

			if (!foundAny) {
				// Scan backwards up to 128 bytes for a reference to a Rust merged string slice start
				for (int back = 1; back <= 128; back++) {
					Address cand = hit.subtract(back);
					if (cand.compareTo(blockStart) < 0) {
						break;
					}
					ReferenceIterator backRefs = refMgr.getReferencesTo(cand);
					if (backRefs.hasNext()) {
						while (backRefs.hasNext()) {
							addRefFunction(backRefs.next(),
								pat + " [" + encoding + " +0x" + Integer.toHexString(back) + "]",
								cand, preview, funcMgr, matchedFuncs);
						}
						break;
					}
				}
			}

			cur = hit.add(1);
		}
	}

	private void addRefFunction(Reference ref, String pat, Address strAddr, String preview,
			FunctionManager funcMgr, Map<Function, List<String>> matchedFuncs) {
		Address fromAddr = ref.getFromAddress();
		Function func = funcMgr.getFunctionContaining(fromAddr);
		if (func == null) {
			return;
		}
		String note = "pattern=\"" + pat + "\" str@0x" + strAddr + " xref@0x" + fromAddr + " \"" + preview + "\"";
		matchedFuncs.computeIfAbsent(func, k -> new ArrayList<>()).add(note);
	}

	private String readContextPreview(Memory memory, Address addr, int maxLen, String encoding) {
		byte[] buf = new byte[maxLen];
		try {
			int n = memory.getBytes(addr, buf);
			String s = "UTF-16LE".equals(encoding)
				? new String(buf, 0, n & ~1, StandardCharsets.UTF_16LE)
				: new String(buf, 0, n, StandardCharsets.UTF_8);
			return sanitize(s);
		}
		catch (Exception e) {
			return "";
		}
	}

	private String sanitize(String s) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < s.length() && sb.length() < 100; i++) {
			char c = s.charAt(i);
			if (c == '\r' || c == '\n' || c == '\t') {
				sb.append(' ');
			}
			else if ((c >= 0x20 && c < 0x7f) || c >= 0x80) {
				sb.append(c);
			}
			else {
				break;
			}
		}
		return sb.toString();
	}
}
