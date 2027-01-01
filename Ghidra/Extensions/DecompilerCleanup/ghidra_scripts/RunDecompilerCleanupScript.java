/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
// Decompiler pseudo-C cleanup bridge.
//
// Decompiles the selected function(s), exports each one to the JSONL record format of
// GhidraExport.java (func_name, entry, arch, ghidra_pseudo, stack_layout, ...), then invokes
// the deterministic Python rule engine (ghidra_cleanup, R01-R21) on that record and writes
// the cleaned C++ plus the per-rule firing report.
//
// The Python engine is NOT reimplemented here: this script is the thin bridge between a live
// Ghidra Program and the rule engine, so the rules stay in one place. See
// docs/INTEGRATION_DESIGN.md for the rationale and the roadmap for a native integration.
//
// Usage (headless):
//   analyzeHeadless <proj_dir> <proj_name> -import <binary> \
//       -scriptPath <...>/Ghidra/Extensions/DecompilerCleanup/ghidra_scripts \
//       -postScript RunDecompilerCleanupScript.java -out <out_dir> \
//       [-function <name|regex>] [-engine <python_dir>] [-python <exe>] \
//       [-timeout <seconds>] [-deleteProject]
//
// Usage (GUI): run from the Script Manager.  If -out is omitted the output directory is
// requested with a dialog; -function defaults to all non-external functions.
//
// Options:
//   -out <dir>        output directory (required in headless mode; env GHIDRA_CLEANUP_OUT)
//   -function <pat>   exact function name or regex matched against raw/demangled names
//                     (default: all non-external functions)
//   -engine <dir>     directory containing the ghidra_cleanup Python package
//                     (default: env GHIDRA_CLEANUP_HOME, else <extension>/python)
//   -python <exe>     Python 3 interpreter (default: env GHIDRA_CLEANUP_PYTHON, else python3)
//   -timeout <sec>    per-function decompile timeout (default: 30)
//   -engine-timeout <sec>  per-call rule-engine timeout (default: 120)
//
// Output layout (per function, <safe> = name with non [A-Za-z0-9_] replaced by '_'):
//   <out>/<safe>_<entry>.cpp             cleaned C++ from the rule engine
//   <out>/<safe>_<entry>.report.json     per-rule firing report
//   <out>/raw/<safe>_<entry>.jsonl       pseudo-C + stack_layout metadata sent to the engine
//   <out>/summary.json                   machine-readable index of the run
//
//@category Decompiler.Cleanup
//@menupath Tools.Decompiler Cleanup
//@description Run the deterministic ghidra_cleanup rule engine on decompiled pseudo-C

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.StackFrame;
import ghidra.program.model.listing.Variable;

public class RunDecompilerCleanupScript extends GhidraScript {

	private static final String USAGE = "Usage: RunDecompilerCleanupScript.java -out <dir> "
		+ "[-function <name|regex>] [-engine <python_dir>] [-python <exe>] "
		+ "[-timeout <sec>] [-engine-timeout <sec>]";

	private static final Pattern TOTAL_FIRED_PAT = Pattern.compile("\"total_fired\"\\s*:\\s*(\\d+)");

	private static class CleanupResult {
		String name;
		String entry;
		String status;
		String output;
		String report;
		String raw;
		int totalFired = -1;
		String message;
	}

	@Override
	public void run() throws Exception {
		String outDirArg = null;
		String functionArg = null;
		String engineArg = null;
		String pythonArg = null;
		int decompileTimeout = 30;
		int engineTimeout = 120;

		String[] args = getScriptArgs();
		for (int i = 0; i < args.length; i++) {
			String a = args[i];
			if (a.equals("-help") || a.equals("--help")) {
				println(USAGE);
				return;
			}
			if (!a.equals("-out") && !a.equals("-function") && !a.equals("-engine") &&
				!a.equals("-python") && !a.equals("-timeout") && !a.equals("-engine-timeout")) {
				throw new IllegalArgumentException("Unknown argument: " + a + "\n" + USAGE);
			}
			if (i + 1 >= args.length) {
				throw new IllegalArgumentException("Missing value for " + a + "\n" + USAGE);
			}
			String v = args[++i];
			switch (a) {
				case "-out": outDirArg = v; break;
				case "-function": functionArg = v; break;
				case "-engine": engineArg = v; break;
				case "-python": pythonArg = v; break;
				case "-timeout": decompileTimeout = Integer.parseInt(v); break;
				case "-engine-timeout": engineTimeout = Integer.parseInt(v); break;
				default: throw new IllegalArgumentException("Unknown argument: " + a);
			}
		}

		File outDir = resolveOutDir(outDirArg);
		File engineDir = resolveEngineDir(engineArg);
		String pythonExe = pythonArg != null ? pythonArg : envOr("GHIDRA_CLEANUP_PYTHON", "python3");
		File rawDir = new File(outDir, "raw");
		if (!rawDir.isDirectory() && !rawDir.mkdirs()) {
			throw new IOException("Cannot create output directory: " + rawDir);
		}

		Pattern funcPat = null;
		if (functionArg != null && !functionArg.isEmpty()) {
			try {
				funcPat = Pattern.compile(functionArg);
			}
			catch (Exception e) {
				// Not a valid regex: exact-name matching is still attempted.
				funcPat = null;
			}
		}

		List<Function> selected = new ArrayList<>();
		List<Function> regexMatches = new ArrayList<>();
		FunctionIterator fiter = currentProgram.getFunctionManager().getFunctions(true);
		while (fiter.hasNext()) {
			Function fn = fiter.next();
			if (fn.isExternal()) {
				continue;
			}
			if (functionArg == null || functionArg.isEmpty()) {
				selected.add(fn);
				continue;
			}
			String raw = fn.getName();
			String demangled = fn.getName(true);
			if (functionArg.equals(raw) || functionArg.equals(demangled)) {
				selected.add(fn);
			}
			else if (funcPat != null &&
				(funcPat.matcher(raw).find() || funcPat.matcher(demangled).find())) {
				regexMatches.add(fn);
			}
		}
		// Exact name match wins over regex substring matches (e.g. -function main must not
		// also pick up __libc_start_main).
		if (selected.isEmpty()) {
			selected.addAll(regexMatches);
		}
		if (selected.isEmpty()) {
			throw new IllegalArgumentException(
				"No matching non-external functions for -function " + functionArg);
		}

		String archName = currentProgram.getLanguage().getProcessor().toString();
		String programName = getProgramName();

		DecompInterface ifc = new DecompInterface();
		DecompileOptions opts = new DecompileOptions();
		ifc.setOptions(opts);
		ifc.toggleCCode(true);
		ifc.toggleSyntaxTree(true);
		ifc.setSimplificationStyle("decompile");
		List<CleanupResult> results = new ArrayList<>();
		try {
			if (!ifc.openProgram(currentProgram)) {
				throw new RuntimeException(
					"Failed to open program in DecompInterface: " + ifc.getLastMessage());
			}
			for (Function fn : selected) {
				if (monitor.isCancelled()) {
					break;
				}
				results.add(cleanOne(ifc, fn, archName, rawDir, outDir, engineDir, pythonExe,
					decompileTimeout, engineTimeout));
			}
		}
		finally {
			ifc.dispose();
		}

		int ok = 0;
		int failed = 0;
		for (CleanupResult r : results) {
			if ("ok".equals(r.status)) {
				ok++;
				String fired = r.totalFired >= 0 ? " (" + r.totalFired + " rule applications)" : "";
				println("CLEANED " + r.name + " @ " + r.entry + " -> " + r.output + fired);
			}
			else {
				failed++;
				println("FAILED  " + r.name + " @ " + r.entry + ": " + r.message);
			}
		}

		File summaryFile = new File(outDir, "summary.json");
		writeFile(summaryFile, buildSummary(programName, engineDir, results, ok, failed));
		println("DecompilerCleanup: " + ok + " function(s) cleaned, " + failed + " failed; " +
			"summary: " + summaryFile.getAbsolutePath());
		if (ok == 0 && failed > 0) {
			throw new RuntimeException("DecompilerCleanup failed for all " + failed + " function(s)");
		}
	}

	private File resolveOutDir(String outDirArg) throws Exception {
		File outDir = null;
		if (outDirArg != null) {
			outDir = new File(outDirArg);
		}
		else if (System.getenv("GHIDRA_CLEANUP_OUT") != null) {
			outDir = new File(System.getenv("GHIDRA_CLEANUP_OUT"));
		}
		if (outDir == null) {
			if (isRunningHeadless()) {
				throw new IllegalArgumentException("-out <dir> is required in headless mode\n" + USAGE);
			}
			outDir = askDirectory("Output directory for cleaned C++", "Select");
		}
		if (outDir == null) {
			throw new IllegalArgumentException("No output directory selected");
		}
		outDir = outDir.getAbsoluteFile();
		if (!outDir.isDirectory() && !outDir.mkdirs()) {
			throw new IOException("Cannot create output directory: " + outDir);
		}
		return outDir;
	}

	private File resolveEngineDir(String engineArg) {
		File engineDir = engineArg != null ? new File(engineArg) : null;
		if (engineDir == null && System.getenv("GHIDRA_CLEANUP_HOME") != null) {
			engineDir = new File(System.getenv("GHIDRA_CLEANUP_HOME"));
		}
		if (engineDir == null && getSourceFile() != null) {
			// Extension layout: <extension>/ghidra_scripts/<this script>, engine at <extension>/python
			try {
				File scriptFile = new File(getSourceFile().getAbsolutePath());
				File scriptDir = scriptFile.getParentFile();
				if (scriptDir != null && scriptDir.getParentFile() != null) {
					File candidate = new File(scriptDir.getParentFile(), "python");
					if (new File(candidate, "ghidra_cleanup").isDirectory()) {
						engineDir = candidate;
					}
				}
			}
			catch (Exception e) {
				// fall through to the explicit error below
			}
		}
		if (engineDir == null || !new File(engineDir, "ghidra_cleanup" + File.separator + "rules.py").isFile()) {
			throw new IllegalArgumentException("Cannot locate the ghidra_cleanup Python engine. " +
				"Pass -engine <dir> (the directory that contains the ghidra_cleanup package) " +
				"or set GHIDRA_CLEANUP_HOME.\n" + USAGE);
		}
		return engineDir.getAbsoluteFile();
	}

	private CleanupResult cleanOne(DecompInterface ifc, Function fn, String archName,
			File rawDir, File outDir, File engineDir, String pythonExe,
			int decompileTimeout, int engineTimeout) {
		CleanupResult r = new CleanupResult();
		r.name = fn.getName();
		r.entry = fn.getEntryPoint().toString();
		String base = sanitize(r.name) + "_" + r.entry;
		File jsonl = new File(rawDir, base + ".jsonl");
		File cpp = new File(outDir, base + ".cpp");
		File report = new File(outDir, base + ".report.json");
		r.raw = jsonl.getAbsolutePath();
		r.output = cpp.getAbsolutePath();
		r.report = report.getAbsolutePath();

		DecompileResults res = null;
		try {
			res = ifc.decompileFunction(fn, decompileTimeout, monitor);
		}
		catch (Exception e) {
			r.status = "error";
			r.message = "decompile failed: " + e.getMessage();
			return r;
		}
		if (res == null || !res.decompileCompleted() || res.getDecompiledFunction() == null) {
			r.status = "error";
			r.message = "decompile did not complete" +
				(res != null && res.getErrorMessage() != null ? ": " + res.getErrorMessage() : "");
			return r;
		}
		String pseudoC = res.getDecompiledFunction().getC();
		if (pseudoC == null || pseudoC.trim().isEmpty()) {
			r.status = "error";
			r.message = "empty pseudo-C";
			return r;
		}

		try {
			writeFile(jsonl, buildRecord(fn, archName, pseudoC));
		}
		catch (IOException e) {
			r.status = "error";
			r.message = "cannot write " + jsonl + ": " + e.getMessage();
			return r;
		}

		List<String> cmd = new ArrayList<>();
		cmd.add(pythonExe);
		cmd.add("-m");
		cmd.add("ghidra_cleanup");
		cmd.add("--export-jsonl");
		cmd.add(jsonl.getAbsolutePath());
		cmd.add("--func");
		cmd.add(r.name);
		cmd.add("-o");
		cmd.add(cpp.getAbsolutePath());
		cmd.add("--report");
		cmd.add(report.getAbsolutePath());
		ProcResult pr = runProcess(cmd, engineDir, engineTimeout);
		if (pr.rc != 0) {
			r.status = "error";
			r.message = "rule engine exited with code " + pr.rc +
				(pr.timedOut ? " (timed out)" : "") + ": " + firstLine(pr.output);
			return r;
		}
		r.status = "ok";
		r.totalFired = parseTotalFired(report);
		for (String line : pr.output.split("\\R")) {
			if (!line.trim().isEmpty()) {
				println("  [" + r.name + "] " + line);
			}
		}
		return r;
	}

	private static class ProcResult {
		int rc;
		boolean timedOut;
		String output = "";
	}

	private ProcResult runProcess(List<String> cmd, File cwd, int timeoutSecs) {
		ProcResult out = new ProcResult();
		try {
			ProcessBuilder pb = new ProcessBuilder(cmd);
			pb.directory(cwd);
			pb.redirectErrorStream(true);
			String pp = pb.environment().get("PYTHONPATH");
			String enginePath = cwd.getAbsolutePath();
			pb.environment().put("PYTHONPATH",
				pp == null || pp.isEmpty() ? enginePath : enginePath + File.pathSeparator + pp);
			Process proc = pb.start();
			ByteArrayOutputStream buf = new ByteArrayOutputStream();
			Thread reader = new Thread(() -> {
				try (InputStream in = proc.getInputStream()) {
					byte[] chunk = new byte[4096];
					int n;
					while ((n = in.read(chunk)) >= 0) {
						buf.write(chunk, 0, n);
					}
				}
				catch (IOException e) {
					// process ended; keep whatever was already read
				}
			});
			reader.setDaemon(true);
			reader.start();
			boolean finished = proc.waitFor(timeoutSecs, TimeUnit.SECONDS);
			if (!finished) {
				out.timedOut = true;
				proc.destroyForcibly();
				proc.waitFor(5, TimeUnit.SECONDS);
			}
			reader.join(2000);
			out.rc = finished ? proc.exitValue() : -1;
			out.output = buf.toString(StandardCharsets.UTF_8);
			if (out.timedOut) {
				out.rc = -1;
			}
		}
		catch (Exception e) {
			out.rc = -1;
			out.output = e.getClass().getSimpleName() + ": " + e.getMessage();
		}
		return out;
	}

	private static int parseTotalFired(File report) {
		try {
			String text = new String(java.nio.file.Files.readAllBytes(report.toPath()),
				StandardCharsets.UTF_8);
			Matcher m = TOTAL_FIRED_PAT.matcher(text);
			if (m.find()) {
				return Integer.parseInt(m.group(1));
			}
		}
		catch (Exception e) {
			// report unreadable; leave -1
		}
		return -1;
	}

	/** Same stack_layout format the rule engine's R16 parses: "<off> (<size>B) <type> <name>". */
	private static String buildStackLayout(Function fn) {
		StringBuilder sb = new StringBuilder("[");
		StackFrame sf = fn.getStackFrame();
		boolean first = true;
		if (sf != null) {
			Variable[] svars = sf.getStackVariables();
			if (svars != null) {
				for (Variable v : svars) {
					if (!first) {
						sb.append(",");
					}
					first = false;
					int off = v.getStackOffset();
					int len = v.getLength();
					String dt = v.getDataType() != null ? v.getDataType().getDisplayName() : "unknown";
					String offHex = off < 0
						? String.format(Locale.US, "-0x%x", -off)
						: String.format(Locale.US, "0x%x", off);
					String entry = String.format(Locale.US, "%s (%dB) %s %s", offHex, len, dt,
						v.getName());
					sb.append("\"").append(jsonEscape(entry)).append("\"");
				}
			}
		}
		sb.append("]");
		return sb.toString();
	}

	private static String buildRecord(Function fn, String archName, String pseudoC) {
		return "{\"func_name\":\"" + jsonEscape(fn.getName()) + "\",\"entry\":\"" +
			jsonEscape(fn.getEntryPoint().toString()) + "\",\"arch\":\"" +
			jsonEscape(archName) + "\",\"ghidra_pseudo\":\"" + jsonEscape(pseudoC) +
			"\",\"rodata\":{},\"param_regs\":[],\"stack_layout\":" + buildStackLayout(fn) +
			"}\n";
	}

	private static String buildSummary(String program, File engineDir, List<CleanupResult> results,
			int ok, int failed) {
		StringBuilder sb = new StringBuilder();
		sb.append("{\n");
		sb.append(" \"program\": \"").append(jsonEscape(program)).append("\",\n");
		sb.append(" \"engine\": \"").append(jsonEscape(engineDir.getAbsolutePath())).append("\",\n");
		sb.append(" \"ok\": ").append(ok).append(",\n");
		sb.append(" \"failed\": ").append(failed).append(",\n");
		sb.append(" \"functions\": [\n");
		for (int i = 0; i < results.size(); i++) {
			CleanupResult r = results.get(i);
			sb.append("  {\"name\": \"").append(jsonEscape(r.name)).append("\", \"entry\": \"")
				.append(jsonEscape(r.entry)).append("\", \"status\": \"")
				.append(jsonEscape(r.status)).append("\", \"output\": \"")
				.append(jsonEscape(r.output)).append("\", \"report\": \"")
				.append(jsonEscape(r.report)).append("\", \"raw\": \"")
				.append(jsonEscape(r.raw)).append("\", \"total_fired\": ")
				.append(r.totalFired);
			if (r.message != null) {
				sb.append(", \"message\": \"").append(jsonEscape(r.message)).append("\"");
			}
			sb.append("}").append(i + 1 < results.size() ? "," : "").append("\n");
		}
		sb.append(" ]\n}\n");
		return sb.toString();
	}

	private String getProgramName() {
		DomainFile df = currentProgram.getDomainFile();
		return df != null ? df.getName() : "unknown";
	}

	private static String sanitize(String name) {
		String s = name.replaceAll("[^A-Za-z0-9_]", "_");
		return s.isEmpty() ? "fn" : s;
	}

	private static String envOr(String key, String dflt) {
		String v = System.getenv(key);
		return v != null && !v.isEmpty() ? v : dflt;
	}

	private static String firstLine(String s) {
		if (s == null) {
			return "";
		}
		int idx = s.indexOf('\n');
		return idx >= 0 ? s.substring(0, idx) : s;
	}

	private static void writeFile(File f, String content) throws IOException {
		try (OutputStreamWriter w = new OutputStreamWriter(new FileOutputStream(f),
			StandardCharsets.UTF_8)) {
			w.write(content);
		}
	}

	private static String jsonEscape(String s) {
		if (s == null) {
			return "";
		}
		StringBuilder sb = new StringBuilder(s.length() + 16);
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			switch (c) {
				case '\\': sb.append("\\\\"); break;
				case '"': sb.append("\\\""); break;
				case '\n': sb.append("\\n"); break;
				case '\r': sb.append("\\r"); break;
				case '\t': sb.append("\\t"); break;
				default:
					if (c < 0x20 || c == 0x7f) {
						sb.append(String.format(Locale.US, "\\u%04x", (int) c));
					}
					else {
						sb.append(c);
					}
			}
		}
		return sb.toString();
	}
}
