import { GoogleGenAI } from "@google/genai";
import { existsSync, mkdirSync, writeFileSync } from "fs";
import { dirname, resolve } from "path";

import { loadConfig } from "./config.js";
import { th } from "./ui/theme.js";
import { printBanner, status, done } from "./ui/output.js";
import { loadResults, inferProjectTitle, buildFindingsSummary, readSourceFiles, buildSourceFilesDump } from "./parser/findings.js";
import { runTriage } from "./agent/triage.js";
import { runScan } from "./scanner/opengrep.js";
import { generateHtmlReport } from "./report/html.js";
import { runSbomPipeline } from "./sbom/orchestrator.js";

async function main(): Promise<void> {
  const cfg = loadConfig();

  // ── SBOM mode ─────────────────────────────────────────────────────
  if (cfg.sbomPath) {
    const compromised = await runSbomPipeline(cfg);
    if (compromised > 0) process.exit(2);
    return;
  }

  printBanner();

  // ── Scan step (default unless --skip-scan) ────────────────────────
  if (!cfg.skipScan) {
    status("▸", `Scanning ${th.bold}${cfg.scanTarget}${th.reset}`);
    await runScan({
      target: cfg.scanTarget,
      rules: cfg.scanRules,
      output: cfg.resultsPath,
    });
    done(`Scan complete → ${th.bold}${cfg.resultsPath}${th.reset}`);
    if (cfg.scanOnly) return;
  }

  // ── Triage step ──────────────────────────────────────────────────
  if (!existsSync(resolve(process.cwd(), cfg.resultsPath))) {
    process.stderr.write(
      `${th.boldRed}  ✗ ${th.reset}No results file at ${th.bold}${cfg.resultsPath}${th.reset}. ` +
        `Run a scan first or check the path.\n\n`,
    );
    process.exit(1);
  }

  if (!cfg.apiKey) {
    process.stderr.write(
      `${th.boldRed}  ✗ ${th.reset}Set ${th.bold}GEMINI_API_KEY${th.reset} to run the triage agent.\n\n`,
    );
    process.exit(1);
  }

  const targetDir = resolve(process.cwd(), cfg.scanTarget);
  const report = loadResults(cfg.resultsPath);
  if (!report.results?.length) {
    status("○", `${th.dim}No findings to triage.${th.reset}`);
    process.exit(0);
  }

  const sources = readSourceFiles(report, targetDir);
  status(
    "▸",
    `Read ${th.bold}${sources.size}${th.reset} source file(s) for validation`,
  );

  const findingsText = buildFindingsSummary(report, targetDir);
  const sourceFilesDump = buildSourceFilesDump(sources);
  const ai = new GoogleGenAI({ apiKey: cfg.apiKey });
  const projectTitle = cfg.projectTitle ?? inferProjectTitle(report);

  status(
    "▸",
    `Triaging ${th.bold}${report.results.length}${th.reset} findings with ${th.magenta}${cfg.model}${th.reset} (2-pass)`,
  );
  const reportJson = await runTriage(ai, findingsText, sourceFilesDump, cfg.model, projectTitle);

  const outFull = resolve(process.cwd(), cfg.outputPath);
  const outHtml = outFull.replace(/\.json$/, ".html");
  mkdirSync(dirname(outFull), { recursive: true });

  writeFileSync(outFull, JSON.stringify(reportJson, null, 2), "utf-8");
  done(`JSON report → ${th.bold}${cfg.outputPath}${th.reset}`);

  const html = generateHtmlReport(reportJson as any);
  writeFileSync(outHtml, html, "utf-8");
  done(`HTML report → ${th.bold}${cfg.outputPath.replace(/\.json$/, ".html")}${th.reset}`);

  const verdict = (reportJson as Record<string, unknown>).verdict as string | undefined;
  if (verdict === "COMPROMISED") process.exit(2);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
