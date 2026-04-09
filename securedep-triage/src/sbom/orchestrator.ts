import { GoogleGenAI } from "@google/genai";
import { existsSync, mkdirSync, writeFileSync } from "fs";
import { dirname, join, resolve } from "path";

import type { AppConfig } from "../config.js";
import type { SbomComponent, SbomPackageResult, SbomReport, OpenGrepReport } from "../types.js";
import { th } from "../ui/theme.js";
import { printBanner, status, done } from "../ui/output.js";
import { parseSbom } from "./parser.js";
import { createSandbox, cleanupSandbox, downloadAll, extractDirName, type DownloadResult } from "./downloader.js";
import { runScan } from "../scanner/opengrep.js";
import { loadResults, readSourceFiles, buildFindingsSummary, buildSourceFilesDump } from "../parser/findings.js";
import { runTriage } from "../agent/triage.js";
import { generateSbomHtmlReport } from "../report/sbom-html.js";

const SANDBOX_TEMP_DIRS = ["_tarballs", "_pypi_dl", "_go_dl", "_maven_dl", "_cargo_dl"];

function buildSafeResult(comp: SbomComponent): SbomPackageResult {
  return {
    name: comp.name,
    version: comp.version,
    purl: comp.purl,
    isDirect: comp.isDirect,
    verdict: "SAFE",
    riskLevel: "None",
    findingsCount: 0,
  };
}

export async function runSbomPipeline(cfg: AppConfig): Promise<number> {
  printBanner();

  if (!cfg.sbomPath) {
    throw new Error("--sbom path is required for SBOM mode");
  }

  // ── 1. Parse SBOM ────────────────────────────────────────────────
  status("▸", `Parsing SBOM from ${th.bold}${cfg.sbomPath}${th.reset}`);
  const { projectName, sbomFormat, components } = parseSbom(cfg.sbomPath);

  const ecoCounts = new Map<string, number>();
  for (const c of components) {
    ecoCounts.set(c.ecosystem, (ecoCounts.get(c.ecosystem) ?? 0) + 1);
  }
  const ecoSummary = [...ecoCounts.entries()].map(([e, n]) => `${n} ${e}`).join(", ");
  done(`Found ${th.bold}${components.length}${th.reset} components in ${th.bold}${projectName}${th.reset} (${ecoSummary || "none"})`);

  if (!components.length) {
    status("○", `${th.dim}No supported components to scan (supported: npm, pypi, golang, maven, cargo).${th.reset}`);
    return 0;
  }

  // ── 2. Download packages to sandbox ──────────────────────────────
  const sandboxDir = createSandbox();
  status("▸", `Sandbox: ${th.dim}${sandboxDir}${th.reset}`);

  let downloads: DownloadResult[];
  try {
    downloads = await downloadAll(components, sandboxDir);
  } catch (err) {
    cleanupSandbox(sandboxDir);
    throw err;
  }

  if (!downloads.length) {
    cleanupSandbox(sandboxDir);
    status("○", `${th.dim}No packages could be downloaded.${th.reset}`);
    return 0;
  }

  done(`Downloaded ${th.bold}${downloads.length}${th.reset} packages`);

  // ── 3. Batch-scan all packages in one opengrep invocation ──────
  status("▸", `Scanning ${th.bold}${downloads.length}${th.reset} packages with OpenGrep (batch mode)`);

  const ecosystems = new Set(downloads.map((d) => d.component.ecosystem));
  const batchEcosystem = ecosystems.size === 1 ? [...ecosystems][0] : undefined;
  const batchResultsPath = join(sandboxDir, "_batch_results.json");

  try {
    await runScan({
      target: sandboxDir,
      rules: cfg.scanRules,
      output: batchResultsPath,
      ecosystem: batchEcosystem,
      extraExcludes: SANDBOX_TEMP_DIRS,
    });
  } catch (err) {
    process.stderr.write(
      `${th.yellow}  ⚠ ${th.reset}Batch scan failed: ${(err as Error).message}\n`,
    );
  }

  const batchReport = existsSync(batchResultsPath)
    ? loadResults(batchResultsPath)
    : { version: "", results: [], errors: [] } satisfies OpenGrepReport;

  // Map directory names back to download results
  const dlByDir = new Map<string, DownloadResult>();
  for (const dl of downloads) dlByDir.set(extractDirName(dl.component), dl);

  // Group findings by package directory and rewrite paths to be package-relative
  const findingsByDir = new Map<string, typeof batchReport.results>();
  for (const result of batchReport.results) {
    const sep = result.path.indexOf("/");
    const pkgDir = sep > 0 ? result.path.substring(0, sep) : result.path;
    const relativePath = sep > 0 ? result.path.substring(sep + 1) : result.path;
    if (!findingsByDir.has(pkgDir)) findingsByDir.set(pkgDir, []);
    findingsByDir.get(pkgDir)!.push({ ...result, path: relativePath });
  }

  const scanResults: { dl: DownloadResult; report: OpenGrepReport }[] = [];
  const noFindings: SbomComponent[] = [];

  for (const dl of downloads) {
    const dir = extractDirName(dl.component);
    const findings = findingsByDir.get(dir);
    const pkgLabel = `${dl.component.name}@${dl.component.version}`;

    if (findings && findings.length > 0) {
      scanResults.push({ dl, report: { ...batchReport, results: findings } });
      status("  !", `${th.yellow}${pkgLabel}${th.reset} — ${th.bold}${findings.length}${th.reset} finding(s)`);
    } else {
      noFindings.push(dl.component);
      status("  ✓", `${th.dim}${pkgLabel} — clean${th.reset}`);
    }
  }

  done(`Scan complete: ${th.bold}${scanResults.length}${th.reset} flagged, ${th.bold}${noFindings.length}${th.reset} clean`);

  // ── 4. Build results ─────────────────────────────────────────────
  const results: SbomPackageResult[] = [];

  // Auto-SAFE for packages without findings
  for (const comp of noFindings) {
    results.push(buildSafeResult(comp));
  }

  // Also mark downloaded-but-not-in-scanResults as SAFE (e.g. scan failed)
  const scannedPurls = new Set([
    ...scanResults.map((s) => s.dl.component.purl),
    ...noFindings.map((c) => c.purl),
  ]);
  for (const dl of downloads) {
    if (!scannedPurls.has(dl.component.purl)) {
      results.push(buildSafeResult(dl.component));
    }
  }

  // Mark components that failed to download as SAFE (no evidence of risk)
  const downloadedPurls = new Set(downloads.map((d) => d.component.purl));
  for (const comp of components) {
    if (!downloadedPurls.has(comp.purl)) {
      results.push({
        name: comp.name,
        version: comp.version,
        purl: comp.purl,
        isDirect: comp.isDirect,
        verdict: "SAFE",
        riskLevel: "Unknown",
        findingsCount: 0,
      });
    }
  }

  // ── 5. AI triage for flagged packages ────────────────────────────
  if (scanResults.length > 0 && cfg.apiKey) {
    const ai = new GoogleGenAI({ apiKey: cfg.apiKey });

    for (const { dl, report } of scanResults) {
      const pkgLabel = `${dl.component.name}@${dl.component.version}`;
      status("▸", `Triaging ${th.bold}${pkgLabel}${th.reset} (${report.results.length} findings)`);

      const targetDir = dl.extractedPath;
      const sources = readSourceFiles(report, targetDir);
      const findingsText = buildFindingsSummary(report, targetDir);
      const sourceFilesDump = buildSourceFilesDump(sources);
      const title = `${dl.component.name}@${dl.component.version}`;

      try {
        const triageReport = await runTriage(ai, findingsText, sourceFilesDump, cfg.model, title);
        const verdict = (triageReport as Record<string, unknown>).verdict as string;
        const riskLevel = (triageReport as Record<string, unknown>).riskLevel as string;

        results.push({
          name: dl.component.name,
          version: dl.component.version,
          purl: dl.component.purl,
          isDirect: dl.component.isDirect,
          verdict: verdict === "COMPROMISED" ? "COMPROMISED" : "SAFE",
          riskLevel: riskLevel ?? "Unknown",
          findingsCount: report.results.length,
          triageReport: triageReport as Record<string, unknown>,
        });

        done(`${pkgLabel}: ${verdict === "COMPROMISED" ? th.boldRed + "COMPROMISED" : th.boldGreen + "SAFE"}${th.reset}`);
      } catch (err) {
        process.stderr.write(
          `${th.yellow}  ⚠ ${th.reset}Triage failed for ${pkgLabel}: ${(err as Error).message}\n`,
        );
        results.push({
          name: dl.component.name,
          version: dl.component.version,
          purl: dl.component.purl,
          isDirect: dl.component.isDirect,
          verdict: "SAFE",
          riskLevel: "Unknown",
          findingsCount: report.results.length,
        });
      }
    }
  } else if (scanResults.length > 0 && !cfg.apiKey) {
    process.stderr.write(
      `${th.yellow}  ⚠ ${th.reset}Skipping AI triage (no GEMINI_API_KEY). Flagged packages marked with findings only.\n`,
    );
    for (const { dl, report } of scanResults) {
      results.push({
        name: dl.component.name,
        version: dl.component.version,
        purl: dl.component.purl,
        isDirect: dl.component.isDirect,
        verdict: "SAFE",
        riskLevel: "Unknown",
        findingsCount: report.results.length,
      });
    }
  }

  // ── 6. Assemble final report ─────────────────────────────────────
  const safeCount = results.filter((r) => r.verdict === "SAFE").length;
  const compromisedCount = results.filter((r) => r.verdict === "COMPROMISED").length;

  results.sort((a, b) => {
    if (a.verdict === "COMPROMISED" && b.verdict !== "COMPROMISED") return -1;
    if (b.verdict === "COMPROMISED" && a.verdict !== "COMPROMISED") return 1;
    if (a.isDirect && !b.isDirect) return -1;
    if (b.isDirect && !a.isDirect) return 1;
    return a.name.localeCompare(b.name);
  });

  const sbomReport: SbomReport = {
    projectName,
    sbomFormat,
    totalDependencies: components.length,
    safeCount,
    compromisedCount,
    dependencies: results,
    scanTimestamp: new Date().toISOString(),
  };

  // ── 7. Write outputs ─────────────────────────────────────────────
  const outJson = resolve(process.cwd(), cfg.outputPath);
  const outHtml = outJson.replace(/\.json$/, ".html");
  mkdirSync(dirname(outJson), { recursive: true });

  writeFileSync(outJson, JSON.stringify(sbomReport, null, 2), "utf-8");
  done(`JSON report → ${th.bold}${cfg.outputPath}${th.reset}`);

  const html = generateSbomHtmlReport(sbomReport);
  writeFileSync(outHtml, html, "utf-8");
  done(`HTML report → ${th.bold}${cfg.outputPath.replace(/\.json$/, ".html")}${th.reset}`);

  // ── 8. Cleanup sandbox ───────────────────────────────────────────
  cleanupSandbox(sandboxDir);
  status("○", `${th.dim}Sandbox cleaned up${th.reset}`);

  // ── Summary ──────────────────────────────────────────────────────
  process.stderr.write("\n");
  status("◆", `${th.bold}SBOM Analysis Complete${th.reset}`);
  status(" ", `${th.bold}${components.length}${th.reset} dependencies scanned`);
  status(" ", `${th.boldGreen}${safeCount}${th.reset} safe · ${compromisedCount > 0 ? th.boldRed : th.bold}${compromisedCount}${th.reset} compromised`);
  process.stderr.write("\n");

  return compromisedCount;
}
