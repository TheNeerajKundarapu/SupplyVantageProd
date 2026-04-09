import { readFileSync, existsSync } from "fs";
import { resolve } from "path";
import type { OpenGrepReport, OpenGrepResult } from "../types.js";

const CONTEXT_LINES = 10;

export function loadResults(inputPath: string): OpenGrepReport {
  const raw = readFileSync(resolve(process.cwd(), inputPath), "utf-8");
  return JSON.parse(raw) as OpenGrepReport;
}

function getPayloadPreview(r: OpenGrepResult): string {
  const arg1 = r.extra?.metavars?.["$ARG1"];
  if (!arg1) return "";
  const propagated = arg1.propagated_value?.svalue_abstract_content;
  const direct = arg1.abstract_content;
  const content = (propagated ?? direct ?? "").replace(/^["']|["']$/g, "");
  return content.slice(0, 200);
}

export function inferProjectTitle(report: OpenGrepReport): string {
  const paths = report.paths?.scanned ?? report.results.map((r) => r.path);
  const first = paths[0];
  if (!first) return "Supply Chain Risk Report";
  const topDir = first.split("/")[0];
  return topDir
    ? `${topDir} – Supply Chain Risk Report`
    : "Supply Chain Risk Report";
}

function readSourceSnippet(
  filePath: string,
  line: number,
  endLine: number,
): string | null {
  if (!existsSync(filePath)) return null;
  try {
    const lines = readFileSync(filePath, "utf-8").split("\n");
    const start = Math.max(0, line - 1 - CONTEXT_LINES);
    const end = Math.min(lines.length, endLine + CONTEXT_LINES);
    return lines
      .slice(start, end)
      .map((l, i) => {
        const num = start + i + 1;
        const marker = num >= line && num <= endLine ? ">>>" : "   ";
        return `${marker} ${String(num).padStart(4)} | ${l}`;
      })
      .join("\n");
  } catch {
    return null;
  }
}

/**
 * Read the full contents of every unique source file referenced in the report.
 * Returns a map of { filePath → file contents } for files that exist.
 */
export function readSourceFiles(
  report: OpenGrepReport,
  targetDir: string,
): Map<string, string> {
  const uniquePaths = new Set(report.results.map((r) => r.path));
  const sources = new Map<string, string>();

  for (const relPath of uniquePaths) {
    const abs = resolve(targetDir, relPath);
    if (!existsSync(abs)) continue;
    try {
      const content = readFileSync(abs, "utf-8");
      const numbered = content
        .split("\n")
        .map((l, i) => `${String(i + 1).padStart(4)} | ${l}`)
        .join("\n");
      sources.set(relPath, numbered);
    } catch {
      /* skip unreadable files */
    }
  }

  return sources;
}

export function buildFindingsSummary(
  report: OpenGrepReport,
  targetDir: string,
): string {
  const sections = report.results.map((r, i) => {
    const payload = getPayloadPreview(r);
    const abs = resolve(targetDir, r.path);
    const snippet = readSourceSnippet(abs, r.start.line, r.end.line);

    return [
      `[${i + 1}] ${r.path}:${r.start.line}`,
      `  rule: ${r.check_id} (${r.extra?.severity ?? "WARNING"})`,
      `  message: ${r.extra?.message ?? ""}`,
      `  matched line: ${r.extra?.lines ?? ""}`,
      payload ? `  payload/arg: ${payload}` : "",
      snippet ? `  source context:\n${snippet}` : "",
    ]
      .filter(Boolean)
      .join("\n");
  });

  return sections.join("\n\n");
}

export function buildSourceFilesDump(sources: Map<string, string>): string {
  const parts: string[] = [];
  for (const [path, content] of sources) {
    parts.push(`═══ ${path} ═══\n${content}`);
  }
  return parts.join("\n\n");
}
