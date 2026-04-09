import { spawn } from "child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync } from "fs";
import { dirname, resolve } from "path";
import { cpus } from "os";
import { th } from "../ui/theme.js";
import { sectionHeader, status } from "../ui/output.js";

const BINARY_CANDIDATES = ["opengrep", "semgrep"] as const;
const JOB_COUNT = Math.max(2, cpus().length);

const EXCLUDE_PATTERNS = [
  "node_modules",
  ".git",
  "__pycache__",
  ".venv",
  "vendor",
  ".tox",
  ".mypy_cache",
  ".pytest_cache",
];

const ECOSYSTEM_LANGUAGES: Record<string, Set<string>> = {
  npm:    new Set(["javascript", "typescript", "json"]),
  pypi:   new Set(["python"]),
  golang: new Set(["go"]),
  ruby:   new Set(["ruby"]),
};

export interface ScanOptions {
  target: string;
  rules: string;
  output: string;
  /** When set, only rules targeting this ecosystem's languages are used. */
  ecosystem?: string;
  /** Additional directory/file patterns to exclude from scanning. */
  extraExcludes?: string[];
}

let cachedBinary: string | null = null;

async function findBinary(): Promise<string> {
  if (cachedBinary) return cachedBinary;
  for (const bin of BINARY_CANDIDATES) {
    const ok = await new Promise<boolean>((res) => {
      const proc = spawn(bin, ["--version"], { stdio: "ignore" });
      proc.on("close", (code) => res(code === 0));
      proc.on("error", () => res(false));
    });
    if (ok) {
      cachedBinary = bin;
      return bin;
    }
  }
  throw new Error(
    "Neither opengrep nor semgrep found in PATH. Install one:\n" +
      "  https://github.com/opengrep/opengrep\n" +
      "  https://semgrep.dev",
  );
}

/**
 * If `rules` points to a directory, collect every .yml/.yaml file inside it.
 * If it points to a single file, return it as-is.
 */
export function resolveRules(rules: string): string[] {
  const abs = resolve(rules);
  if (!existsSync(abs)) throw new Error(`Rules path not found: ${abs}`);

  try {
    const entries = readdirSync(abs, { withFileTypes: true });
    const files = entries
      .filter((e) => e.isFile() && /\.ya?ml$/i.test(e.name))
      .map((e) => resolve(abs, e.name));
    if (!files.length) throw new Error(`No .yml/.yaml files found in ${abs}`);
    return files;
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException).code === "ENOTDIR") return [abs];
    throw err;
  }
}

// ── Ecosystem-aware rule filtering ──────────────────────────────────

let rulesCache: { dir: string; all: string[]; byEcosystem: Map<string, string[]> } | null = null;

function extractRuleLanguages(filePath: string): Set<string> {
  const content = readFileSync(filePath, "utf-8");
  const languages = new Set<string>();
  for (const m of content.matchAll(/languages:\s*\n((?:\s+-\s+\S+\n?)+)/g)) {
    for (const lang of m[1].matchAll(/-\s+(\S+)/g)) {
      languages.add(lang[1]);
    }
  }
  return languages;
}

function getRulesForEcosystem(rulesDir: string, ecosystem?: string): string[] {
  if (!rulesCache || rulesCache.dir !== rulesDir) {
    const all = resolveRules(rulesDir);
    const byEcosystem = new Map<string, string[]>();

    for (const [eco, langs] of Object.entries(ECOSYSTEM_LANGUAGES)) {
      const filtered = all.filter((f) => {
        const fileLangs = extractRuleLanguages(f);
        for (const l of fileLangs) {
          if (langs.has(l)) return true;
        }
        return false;
      });
      if (filtered.length > 0) byEcosystem.set(eco, filtered);
    }

    rulesCache = { dir: rulesDir, all, byEcosystem };
  }

  if (ecosystem && rulesCache.byEcosystem.has(ecosystem)) {
    return rulesCache.byEcosystem.get(ecosystem)!;
  }
  return rulesCache.all;
}

// ── Scanner ─────────────────────────────────────────────────────────

export async function runScan(opts: ScanOptions): Promise<void> {
  const bin = await findBinary();
  const ruleFiles = getRulesForEcosystem(opts.rules, opts.ecosystem);

  status(
    "▸",
    `Using ${th.bold}${bin}${th.reset} with ${th.bold}${ruleFiles.length}${th.reset} ruleset(s)${opts.ecosystem ? ` (${opts.ecosystem})` : ""}`,
  );

  const targetAbs = resolve(opts.target);
  const outputAbs = resolve(opts.output);
  mkdirSync(dirname(outputAbs), { recursive: true });

  const args = [
    "scan",
    ...ruleFiles.flatMap((r) => ["-c", r]),
    ".",
    "--no-git-ignore",
    "--json",
    `--json-output=${outputAbs}`,
    "--jobs",
    String(JOB_COUNT),
    "--quiet",
    "--skip-unknown-extensions",
    ...[...EXCLUDE_PATTERNS, ...(opts.extraExcludes ?? [])].flatMap((p) => ["--exclude", p]),
  ];

  process.stderr.write(sectionHeader("Scanning"));

  return new Promise<void>((res, rej) => {
    const proc = spawn(bin, args, {
      cwd: targetAbs,
      stdio: ["ignore", "ignore", "pipe"],
    });

    let stderrBuffer = "";
    proc.stderr.on("data", (chunk: Buffer) => {
      stderrBuffer += chunk.toString();
      const lines = stderrBuffer.split("\n");
      stderrBuffer = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.includes("RequestsDependencyWarning")) {
          process.stderr.write(`${th.dim}${line}\n${th.reset}`);
        }
      }
    });

    proc.on("close", (code) => {
      if (stderrBuffer && !stderrBuffer.includes("RequestsDependencyWarning")) {
        process.stderr.write(`${th.dim}${stderrBuffer}${th.reset}`);
      }
      process.stderr.write("\n");
      if (existsSync(outputAbs)) {
        res();
      } else if (code !== 0) {
        rej(new Error(`${bin} exited with code ${code}`));
      } else {
        rej(new Error(`${bin} finished but no output file was created`));
      }
    });

    proc.on("error", (err) =>
      rej(new Error(`Failed to spawn ${bin}: ${err.message}`)),
    );
  });
}
