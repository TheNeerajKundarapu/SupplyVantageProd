import { GoogleGenAI } from "@google/genai";
import { existsSync, mkdirSync, writeFileSync } from "fs";
import { dirname, join, resolve } from "path";

import type { AppConfig } from "../config.js";
import type {
  SbomComponent,
  SbomPackageResult,
  SbomReport,
  OpenGrepReport,
} from "../types.js";
import { parseSbom } from "../sbom/parser.js";
import {
  createSandbox,
  cleanupSandbox,
  downloadAll,
  extractDirName,
  type DownloadResult,
} from "../sbom/downloader.js";
import { runScan } from "../scanner/opengrep.js";
import {
  loadResults,
  readSourceFiles,
  buildFindingsSummary,
  buildSourceFilesDump,
} from "../parser/findings.js";
import { runTriage, type OnTriageChunk } from "../agent/triage.js";
import { generateSbomHtmlReport } from "../report/sbom-html.js";

const SANDBOX_TEMP_DIRS = [
  "_tarballs",
  "_pypi_dl",
  "_go_dl",
  "_maven_dl",
  "_cargo_dl",
];

export type SseEvent =
  | { event: "log"; data: { message: string; type?: string } }
  | { event: "step"; data: { phase: string; message: string; status: string } }
  | { event: "download_progress"; data: { name: string; version: string; ok: boolean; done: number; total: number } }
  | { event: "scan_result"; data: { name: string; version: string; findings: number } }
  | { event: "thinking"; data: { package: string; pass: number; text: string } }
  | { event: "output"; data: { package: string; pass: number; text: string } }
  | { event: "package_result"; data: SbomPackageResult }
  | { event: "complete"; data: { report: SbomReport; htmlReportReady?: boolean } }
  | { event: "error"; data: { message: string } };

export type EmitFn = (ev: SseEvent) => void;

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

export async function runWebPipeline(
  sbomPath: string,
  cfg: AppConfig,
  emit: EmitFn,
): Promise<string | null> {
  try {
    // ── 1. Parse SBOM ──────────────────────────────────────────────
    emit({ event: "step", data: { phase: "parsing", message: "Parsing SBOM...", status: "running" } });
    const { projectName, sbomFormat, components } = parseSbom(sbomPath);

    const ecoCounts = new Map<string, number>();
    for (const c of components)
      ecoCounts.set(c.ecosystem, (ecoCounts.get(c.ecosystem) ?? 0) + 1);
    const ecoSummary = [...ecoCounts.entries()]
      .map(([e, n]) => `${n} ${e}`)
      .join(", ");

    emit({ event: "step", data: { phase: "parsing", message: `Parsed ${components.length} components (${ecoSummary || "none"})`, status: "done" } });
    emit({ event: "log", data: { message: `Analyzing **${projectName}** — ${components.length} dependencies across ${ecoSummary || "no supported ecosystems"}.` } });

    if (!components.length) {
      emit({ event: "log", data: { message: "No supported components found. Nothing to scan.", type: "warn" } });
      emit({
        event: "complete",
        data: {
          report: { projectName, sbomFormat, totalDependencies: 0, safeCount: 0, compromisedCount: 0, dependencies: [], scanTimestamp: new Date().toISOString() },
        },
      });
      return null;
    }

    // ── 2. Download packages ───────────────────────────────────────
    emit({ event: "step", data: { phase: "downloading", message: `Downloading ${components.length} packages...`, status: "running" } });
    emit({ event: "log", data: { message: `Downloading ${components.length} packages from their registries to a temporary sandbox for analysis...` } });

    const sandboxDir = createSandbox();
    let downloads: DownloadResult[];
    let dlDone = 0;
    try {
      downloads = await downloadAll(components, sandboxDir, (name, version, ok) => {
        dlDone++;
        emit({ event: "download_progress", data: { name, version, ok, done: dlDone, total: components.length } });
      });
    } catch (err) {
      cleanupSandbox(sandboxDir);
      throw err;
    }

    if (!downloads.length) {
      cleanupSandbox(sandboxDir);
      emit({ event: "step", data: { phase: "downloading", message: "No packages could be downloaded.", status: "done" } });
      emit({ event: "log", data: { message: "Could not download any packages. The analysis cannot continue.", type: "warn" } });
      emit({
        event: "complete",
        data: {
          report: { projectName, sbomFormat, totalDependencies: components.length, safeCount: components.length, compromisedCount: 0, dependencies: components.map(buildSafeResult), scanTimestamp: new Date().toISOString() },
        },
      });
      return null;
    }

    emit({ event: "step", data: { phase: "downloading", message: `Downloaded ${downloads.length}/${components.length} packages`, status: "done" } });
    emit({ event: "log", data: { message: `Successfully downloaded **${downloads.length}** of ${components.length} packages. Starting static analysis...` } });

    // ── 3. Batch-scan ──────────────────────────────────────────────
    emit({ event: "step", data: { phase: "scanning", message: `Scanning with OpenGrep...`, status: "running" } });
    emit({ event: "log", data: { message: `Running OpenGrep static analysis across all ${downloads.length} packages with supply-chain-specific rulesets...` } });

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
      emit({ event: "log", data: { message: `Scan warning: ${(err as Error).message}`, type: "warn" } });
    }

    const batchReport = existsSync(batchResultsPath)
      ? loadResults(batchResultsPath)
      : ({ version: "", results: [], errors: [] } satisfies OpenGrepReport);

    const dlByDir = new Map<string, DownloadResult>();
    for (const dl of downloads)
      dlByDir.set(extractDirName(dl.component), dl);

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
      if (findings && findings.length > 0) {
        scanResults.push({ dl, report: { ...batchReport, results: findings } });
        emit({ event: "scan_result", data: { name: dl.component.name, version: dl.component.version, findings: findings.length } });
      } else {
        noFindings.push(dl.component);
      }
    }

    emit({ event: "step", data: { phase: "scanning", message: `Scan complete: ${scanResults.length} flagged, ${noFindings.length} clean`, status: "done" } });

    if (scanResults.length === 0) {
      emit({ event: "log", data: { message: `Static analysis found **no suspicious patterns** across all ${downloads.length} packages. All dependencies appear safe.` } });
    } else {
      emit({ event: "log", data: { message: `OpenGrep flagged **${scanResults.length}** package${scanResults.length > 1 ? "s" : ""} with potential supply-chain indicators. ${noFindings.length} packages are clean. Engaging AI agent for deep triage...` } });
    }

    // ── 4. Build results ───────────────────────────────────────────
    const results: SbomPackageResult[] = [];
    for (const comp of noFindings) results.push(buildSafeResult(comp));

    const scannedPurls = new Set([
      ...scanResults.map((s) => s.dl.component.purl),
      ...noFindings.map((c) => c.purl),
    ]);
    for (const dl of downloads) {
      if (!scannedPurls.has(dl.component.purl))
        results.push(buildSafeResult(dl.component));
    }

    const downloadedPurls = new Set(downloads.map((d) => d.component.purl));
    for (const comp of components) {
      if (!downloadedPurls.has(comp.purl)) {
        results.push({ name: comp.name, version: comp.version, purl: comp.purl, isDirect: comp.isDirect, verdict: "SAFE", riskLevel: "Unknown", findingsCount: 0 });
      }
    }

    // ── 5. AI triage for flagged packages ──────────────────────────
    if (scanResults.length > 0 && cfg.apiKey) {
      const ai = new GoogleGenAI({ apiKey: cfg.apiKey });

      for (let si = 0; si < scanResults.length; si++) {
        const { dl, report } = scanResults[si];
        const pkgLabel = `${dl.component.name}@${dl.component.version}`;
        emit({ event: "step", data: { phase: `triage-${si}`, message: `Triaging ${pkgLabel}...`, status: "running" } });
        emit({ event: "log", data: { message: `**Triaging ${pkgLabel}** — ${report.results.length} finding${report.results.length > 1 ? "s" : ""} to analyze (2-pass AI review)...` } });

        const targetDir = dl.extractedPath;
        const sources = readSourceFiles(report, targetDir);
        const findingsText = buildFindingsSummary(report, targetDir);
        const sourceFilesDump = buildSourceFilesDump(sources);

        const onChunk: OnTriageChunk = (type, pass, text) => {
          emit({
            event: type === "thinking" ? "thinking" : "output",
            data: { package: pkgLabel, pass, text },
          });
        };

        try {
          const triageReport = await runTriage(ai, findingsText, sourceFilesDump, cfg.model, pkgLabel, onChunk);
          const verdict = (triageReport as Record<string, unknown>).verdict as string;
          const riskLevel = (triageReport as Record<string, unknown>).riskLevel as string;

          const pkgResult: SbomPackageResult = {
            name: dl.component.name,
            version: dl.component.version,
            purl: dl.component.purl,
            isDirect: dl.component.isDirect,
            verdict: verdict === "COMPROMISED" ? "COMPROMISED" : "SAFE",
            riskLevel: riskLevel ?? "Unknown",
            findingsCount: report.results.length,
            triageReport: triageReport as Record<string, unknown>,
          };
          results.push(pkgResult);
          emit({ event: "package_result", data: pkgResult });
          emit({ event: "step", data: { phase: `triage-${si}`, message: `${pkgLabel}: ${verdict}`, status: "done" } });

          if (verdict === "COMPROMISED") {
            emit({ event: "log", data: { message: `**${pkgLabel}** is **COMPROMISED** (Risk: ${riskLevel}). This package contains confirmed malicious behavior.`, type: "danger" } });
          } else {
            emit({ event: "log", data: { message: `**${pkgLabel}** is **SAFE**. Findings were false positives or benign patterns.` } });
          }
        } catch (err) {
          emit({ event: "error", data: { message: `Triage failed for ${pkgLabel}: ${(err as Error).message}` } });
          emit({ event: "step", data: { phase: `triage-${si}`, message: `${pkgLabel}: error`, status: "done" } });
          results.push({ name: dl.component.name, version: dl.component.version, purl: dl.component.purl, isDirect: dl.component.isDirect, verdict: "SAFE", riskLevel: "Unknown", findingsCount: report.results.length });
        }
      }
    } else if (scanResults.length > 0 && !cfg.apiKey) {
      emit({ event: "error", data: { message: "No GEMINI_API_KEY set — skipping AI triage. Flagged packages marked with findings only." } });
      for (const { dl, report } of scanResults) {
        results.push({ name: dl.component.name, version: dl.component.version, purl: dl.component.purl, isDirect: dl.component.isDirect, verdict: "SAFE", riskLevel: "Unknown", findingsCount: report.results.length });
      }
    }

    // ── 6. Assemble final report ───────────────────────────────────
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

    // ── 7. Write outputs ───────────────────────────────────────────
    const outJson = resolve(process.cwd(), cfg.outputPath);
    const outHtml = outJson.replace(/\.json$/, ".html");
    mkdirSync(dirname(outJson), { recursive: true });
    writeFileSync(outJson, JSON.stringify(sbomReport, null, 2), "utf-8");
    const html = generateSbomHtmlReport(sbomReport);
    writeFileSync(outHtml, html, "utf-8");

    // ── 8. Cleanup sandbox ─────────────────────────────────────────
    cleanupSandbox(sandboxDir);

    emit({ event: "complete", data: { report: sbomReport, htmlReportReady: true } });
    return html;
  } catch (err) {
    emit({ event: "error", data: { message: (err as Error).message ?? String(err) } });
    return null;
  }
}
