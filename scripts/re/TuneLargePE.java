// Pre-analysis script to tune Ghidra analyzers for large (50+ MB) PE x64 Rust binaries.
// Keeps PE .pdata function boundary recovery, ASCII/Rust string analysis, demanglers, and xrefs,
// while disabling heavy/OOM-prone analyzers (Create Address Tables, x86 Constant Reference, Stack,
// Embedded Media, Decompiler Parameter ID, Decompiler Switch Analysis, etc.).
//
// Usage: -preScript TuneLargePE.java
//
//@category RE

import java.util.Map;
import ghidra.app.script.GhidraScript;

public class TuneLargePE extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] toDisable = new String[] {
			"Decompiler Parameter ID",
			"Decompiler Switch Analysis",
			"Decompiler Switch Analysis - One Time",
			"Create Address Tables",
			"Create Address Tables - One Time",
			"x86 Constant Reference Analyzer",
			"Stack",
			"Embedded Media",
			"WindowsResourceReference",
			"Function Start Search",
			"Function ID",
			"Shared Return Calls",
			"Variadic Function Signature Override",
			"Non-Returning Functions - Discovered",
			"Windows x86 PE RTTI Analyzer",
			"DWARF",
			"PDB Universal"
		};

		Map<String, String> current = getCurrentAnalysisOptionsAndValues(currentProgram);
		for (String opt : toDisable) {
			if (current.containsKey(opt)) {
				setAnalysisOption(currentProgram, opt, "false");
				println("TuneLargePE: disabled analyzer '" + opt + "'");
			}
		}
		String[] toEnable = new String[] {
			"Windows x86 PE Exception Handling",
			"ASCII Strings",
			"Rust String Analyzer",
			"Reference",
			"Data Reference",
			"Scalar Operand References",
			"Demangler Rust",
			"Demangler Microsoft"
		};
		for (String opt : toEnable) {
			if (current.containsKey(opt)) {
				setAnalysisOption(currentProgram, opt, "true");
			}
		}
		println("TuneLargePE: minimal fast PE .pdata + strings + xrefs profile applied.");
	}
}
