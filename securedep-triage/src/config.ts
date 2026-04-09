import "dotenv/config";

const FINDINGS_DIR = ".securedep";
const DEFAULT_RESULTS = `${FINDINGS_DIR}/results.json`;
const DEFAULT_OUTPUT = `${FINDINGS_DIR}/supply-chain-risk-report.json`;
const DEFAULT_RULES = "rulesets";
const DEFAULT_TARGET = ".";

export interface AppConfig {
  skipScan: boolean;
  scanOnly: boolean;
  scanTarget: string;
  scanRules: string;
  resultsPath: string;
  outputPath: string;
  apiKey: string | undefined;
  model: string;
  projectTitle: string | undefined;
  sbomPath: string | undefined;
}

function extractFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

export function loadConfig(): AppConfig {
  const args = process.argv.slice(2);
  const scanOnly = args.includes("--scan-only");
  const skipScan = args.includes("--skip-scan");
  const sbomPath = extractFlagValue(args, "--sbom");

  const flagArgs = new Set(["--sbom"]);
  const positional = args.filter((a, i) => {
    if (a.startsWith("--")) return false;
    const prev = args[i - 1];
    if (prev && flagArgs.has(prev)) return false;
    return true;
  });

  return {
    skipScan,
    scanOnly,
    scanTarget: positional[0] ?? process.env.SCAN_TARGET ?? DEFAULT_TARGET,
    scanRules: process.env.SCAN_RULES ?? DEFAULT_RULES,
    resultsPath: process.env.RESULTS_PATH ?? DEFAULT_RESULTS,
    outputPath: positional[1] ?? DEFAULT_OUTPUT,
    apiKey: process.env.GEMINI_API_KEY,
    model: process.env.GEMINI_MODEL ?? "gemini-2.5-flash",
    projectTitle: process.env.PROJECT_TITLE || undefined,
    sbomPath,
  };
}
