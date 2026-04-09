export interface OpenGrepResult {
  check_id: string;
  path: string;
  start: { line: number; col: number; offset: number };
  end: { line: number; col: number; offset: number };
  extra: {
    metavars?: Record<string, { abstract_content?: string; propagated_value?: { svalue_abstract_content?: string } }>;
    message: string;
    metadata?: { description?: string };
    severity: string;
    lines: string;
    is_ignored: boolean;
  };
}

export interface OpenGrepReport {
  version: string;
  results: OpenGrepResult[];
  errors: unknown[];
  paths?: { scanned: string[] };
}

// ── SBOM types ──────────────────────────────────────────────────────

export type Ecosystem = "npm" | "pypi" | "golang" | "maven" | "cargo";

export interface SbomComponent {
  name: string;
  group?: string;
  version: string;
  purl: string;
  ecosystem: Ecosystem;
  scope?: string;
  type: string;
  isDirect: boolean;
  hasInstallScript: boolean;
  isRegistryDependency: boolean;
  /** Absolute path to a local package (for non-registry deps resolved from SBOM) */
  resolvedPath?: string;
}

export interface SbomPackageResult {
  name: string;
  version: string;
  purl: string;
  isDirect: boolean;
  verdict: "SAFE" | "COMPROMISED";
  riskLevel: string;
  findingsCount: number;
  triageReport?: Record<string, unknown>;
}

export interface SbomReport {
  projectName: string;
  sbomFormat: string;
  totalDependencies: number;
  safeCount: number;
  compromisedCount: number;
  dependencies: SbomPackageResult[];
  scanTimestamp: string;
}
