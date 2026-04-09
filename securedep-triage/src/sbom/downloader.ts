import { spawn } from "child_process";
import { cpSync, createWriteStream, mkdirSync, mkdtempSync, readdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { get as httpsGet } from "https";
import { get as httpGet, type IncomingMessage } from "http";
import type { SbomComponent } from "../types.js";
import { th } from "../ui/theme.js";
import { status } from "../ui/output.js";

const CONCURRENCY = 4;

export interface DownloadResult {
  component: SbomComponent;
  extractedPath: string;
}

function exec(cmd: string, args: string[], cwd: string): Promise<{ code: number; stderr: string }> {
  return new Promise((res) => {
    const proc = spawn(cmd, args, { cwd, stdio: ["ignore", "pipe", "pipe"] });
    let stderr = "";
    proc.stdout.on("data", () => {});
    proc.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
    proc.on("close", (code) => res({ code: code ?? 1, stderr }));
    proc.on("error", (err) => res({ code: 1, stderr: err.message }));
  });
}

function httpDownload(url: string, dest: string): Promise<void> {
  const getter = url.startsWith("https") ? httpsGet : httpGet;
  return new Promise((resolve, reject) => {
    const follow = (targetUrl: string) => {
      getter(targetUrl, (res: IncomingMessage) => {
        if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          follow(res.headers.location);
          return;
        }
        if (res.statusCode !== 200) {
          reject(new Error(`HTTP ${res.statusCode} for ${targetUrl}`));
          return;
        }
        const ws = createWriteStream(dest);
        res.pipe(ws);
        ws.on("finish", () => ws.close(() => resolve()));
        ws.on("error", reject);
      }).on("error", reject);
    };
    follow(url);
  });
}

export function extractDirName(comp: SbomComponent): string {
  return `${comp.name.replace(/\//g, "_").replace(/@/g, "")}@${comp.version}`;
}

function copyLocal(
  comp: SbomComponent,
  sandboxDir: string,
): DownloadResult | null {
  if (!comp.resolvedPath) return null;

  const extractDir = join(sandboxDir, extractDirName(comp));
  try {
    cpSync(comp.resolvedPath, extractDir, { recursive: true });
    return { component: comp, extractedPath: extractDir };
  } catch (err) {
    process.stderr.write(
      `${th.yellow}  ⚠ ${th.reset}Failed to copy local package ${th.bold}${comp.name}@${comp.version}${th.reset}: ${(err as Error).message}\n`,
    );
    return null;
  }
}

function failWarn(comp: SbomComponent, detail: string) {
  process.stderr.write(
    `${th.yellow}  ⚠ ${th.reset}Failed to download ${th.bold}${comp.name}@${comp.version}${th.reset}: ${detail}\n`,
  );
}

// ── npm: npm pack → extract tarball ──────────────────────────────────
async function downloadNpm(
  comp: SbomComponent,
  sandboxDir: string,
): Promise<DownloadResult | null> {
  const pkgSpec = `${comp.name}@${comp.version}`;
  const tgzDir = join(sandboxDir, "_tarballs");
  mkdirSync(tgzDir, { recursive: true });

  const { code, stderr } = await exec(
    "npm",
    ["pack", pkgSpec, "--pack-destination", tgzDir],
    sandboxDir,
  );

  if (code !== 0) {
    failWarn(comp, stderr.trim().split("\n").pop() ?? "unknown error");
    return null;
  }

  const tgzFiles = readdirSync(tgzDir).filter((f) => f.endsWith(".tgz"));
  const tgzName = tgzFiles.find((f) => {
    const safeName = comp.name.replace(/\//g, "-").replace(/@/g, "");
    return f.includes(safeName);
  }) ?? tgzFiles[tgzFiles.length - 1];

  if (!tgzName) return null;

  const extractDir = join(sandboxDir, extractDirName(comp));
  mkdirSync(extractDir, { recursive: true });

  const tarResult = await exec(
    "tar",
    ["xzf", join(tgzDir, tgzName), "-C", extractDir, "--strip-components=1"],
    sandboxDir,
  );

  if (tarResult.code !== 0) {
    failWarn(comp, "tar extraction failed");
    return null;
  }

  return { component: comp, extractedPath: extractDir };
}

// ── PyPI: pip download → extract sdist ───────────────────────────────
async function findPipCommand(): Promise<[string, string[]]> {
  for (const [cmd, args] of [
    ["pip3", [] as string[]],
    ["pip", [] as string[]],
    ["python3", ["-m", "pip"]],
    ["python", ["-m", "pip"]],
  ] as const) {
    const { code } = await exec(cmd, [...args, "--version"], "/tmp");
    if (code === 0) return [cmd, [...args]];
  }
  return ["pip3", []];
}

let cachedPip: [string, string[]] | null = null;

async function downloadPypi(
  comp: SbomComponent,
  sandboxDir: string,
): Promise<DownloadResult | null> {
  if (!cachedPip) cachedPip = await findPipCommand();
  const [pipCmd, pipArgs] = cachedPip;

  const dlDir = join(sandboxDir, "_pypi_dl");
  mkdirSync(dlDir, { recursive: true });

  const { code, stderr } = await exec(
    pipCmd,
    [...pipArgs, "download", `${comp.name}==${comp.version}`, "--no-deps", "--no-binary", ":all:", "-d", dlDir],
    sandboxDir,
  );

  if (code !== 0) {
    const { code: c2, stderr: s2 } = await exec(
      pipCmd,
      [...pipArgs, "download", `${comp.name}==${comp.version}`, "--no-deps", "-d", dlDir],
      sandboxDir,
    );
    if (c2 !== 0) {
      failWarn(comp, s2.trim().split("\n").pop() ?? "pip download failed");
      return null;
    }
  }

  const files = readdirSync(dlDir);
  const archive = files.find((f) =>
    f.toLowerCase().includes(comp.name.toLowerCase().replace(/-/g, "_")) ||
    f.toLowerCase().includes(comp.name.toLowerCase())
  ) ?? files[0];

  if (!archive) return null;

  const extractDir = join(sandboxDir, extractDirName(comp));
  mkdirSync(extractDir, { recursive: true });
  const archivePath = join(dlDir, archive);

  if (archive.endsWith(".whl") || archive.endsWith(".zip")) {
    const { code: uc } = await exec("unzip", ["-q", "-o", archivePath, "-d", extractDir], sandboxDir);
    if (uc !== 0) { failWarn(comp, "unzip failed"); return null; }
  } else {
    const { code: tc } = await exec(
      "tar", ["xzf", archivePath, "-C", extractDir, "--strip-components=1"], sandboxDir,
    );
    if (tc !== 0) { failWarn(comp, "tar extraction failed"); return null; }
  }

  return { component: comp, extractedPath: extractDir };
}

// ── Go: download from proxy.golang.org ───────────────────────────────
async function downloadGolang(
  comp: SbomComponent,
  sandboxDir: string,
): Promise<DownloadResult | null> {
  const modulePath = comp.name;
  const version = comp.version.startsWith("v") ? comp.version : `v${comp.version}`;
  const escapedModule = modulePath.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`);
  const url = `https://proxy.golang.org/${escapedModule}/@v/${version}.zip`;

  const dlDir = join(sandboxDir, "_go_dl");
  mkdirSync(dlDir, { recursive: true });
  const zipPath = join(dlDir, `${extractDirName(comp)}.zip`);

  try {
    await httpDownload(url, zipPath);
  } catch (err) {
    failWarn(comp, (err as Error).message);
    return null;
  }

  const extractDir = join(sandboxDir, extractDirName(comp));
  mkdirSync(extractDir, { recursive: true });

  const { code } = await exec("unzip", ["-q", "-o", zipPath, "-d", extractDir], sandboxDir);
  if (code !== 0) { failWarn(comp, "unzip failed"); return null; }

  return { component: comp, extractedPath: extractDir };
}

// ── Maven: download source JAR from Maven Central ────────────────────
async function downloadMaven(
  comp: SbomComponent,
  sandboxDir: string,
): Promise<DownloadResult | null> {
  const group = comp.group ?? comp.name.split("/")[0] ?? comp.name;
  const artifact = comp.name.includes("/") ? comp.name.split("/")[1] : comp.name;
  const groupPath = group.replace(/\./g, "/");

  const sourcesUrl = `https://repo1.maven.org/maven2/${groupPath}/${artifact}/${comp.version}/${artifact}-${comp.version}-sources.jar`;
  const plainUrl = `https://repo1.maven.org/maven2/${groupPath}/${artifact}/${comp.version}/${artifact}-${comp.version}.jar`;

  const dlDir = join(sandboxDir, "_maven_dl");
  mkdirSync(dlDir, { recursive: true });
  const jarPath = join(dlDir, `${extractDirName(comp)}.jar`);

  let downloaded = false;
  for (const url of [sourcesUrl, plainUrl]) {
    try {
      await httpDownload(url, jarPath);
      downloaded = true;
      break;
    } catch { /* try next */ }
  }

  if (!downloaded) {
    failWarn(comp, "not found on Maven Central");
    return null;
  }

  const extractDir = join(sandboxDir, extractDirName(comp));
  mkdirSync(extractDir, { recursive: true });

  const { code } = await exec("unzip", ["-q", "-o", jarPath, "-d", extractDir], sandboxDir);
  if (code !== 0) { failWarn(comp, "unzip failed"); return null; }

  return { component: comp, extractedPath: extractDir };
}

// ── Cargo: download crate from crates.io ─────────────────────────────
async function downloadCargo(
  comp: SbomComponent,
  sandboxDir: string,
): Promise<DownloadResult | null> {
  const url = `https://crates.io/api/v1/crates/${comp.name}/${comp.version}/download`;

  const dlDir = join(sandboxDir, "_cargo_dl");
  mkdirSync(dlDir, { recursive: true });
  const tgzPath = join(dlDir, `${extractDirName(comp)}.tar.gz`);

  try {
    await httpDownload(url, tgzPath);
  } catch (err) {
    failWarn(comp, (err as Error).message);
    return null;
  }

  const extractDir = join(sandboxDir, extractDirName(comp));
  mkdirSync(extractDir, { recursive: true });

  const { code } = await exec(
    "tar", ["xzf", tgzPath, "-C", extractDir, "--strip-components=1"], sandboxDir,
  );
  if (code !== 0) { failWarn(comp, "tar extraction failed"); return null; }

  return { component: comp, extractedPath: extractDir };
}

// ── Dispatcher ───────────────────────────────────────────────────────
async function downloadOne(
  comp: SbomComponent,
  sandboxDir: string,
): Promise<DownloadResult | null> {
  if (!comp.isRegistryDependency) {
    return copyLocal(comp, sandboxDir);
  }

  switch (comp.ecosystem) {
    case "npm":    return downloadNpm(comp, sandboxDir);
    case "pypi":   return downloadPypi(comp, sandboxDir);
    case "golang": return downloadGolang(comp, sandboxDir);
    case "maven":  return downloadMaven(comp, sandboxDir);
    case "cargo":  return downloadCargo(comp, sandboxDir);
    default:       return null;
  }
}

export async function runWithConcurrency<T, R>(
  items: T[],
  limit: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = [];
  let idx = 0;

  async function worker() {
    while (idx < items.length) {
      const i = idx++;
      results[i] = await fn(items[i]);
    }
  }

  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

export function createSandbox(): string {
  return mkdtempSync(join(tmpdir(), "securedep-sandbox-"));
}

export function cleanupSandbox(sandboxDir: string): void {
  try {
    rmSync(sandboxDir, { recursive: true, force: true });
  } catch {
    /* best-effort cleanup */
  }
}

export type DownloadProgressFn = (name: string, version: string, ok: boolean) => void;

export async function downloadAll(
  components: SbomComponent[],
  sandboxDir: string,
  onProgress?: DownloadProgressFn,
): Promise<DownloadResult[]> {
  status("▸", `Downloading ${th.bold}${components.length}${th.reset} packages to sandbox`);

  const results = await runWithConcurrency(
    components,
    CONCURRENCY,
    async (comp) => {
      const res = await downloadOne(comp, sandboxDir);
      if (res) {
        status("  ✓", `${th.dim}${comp.name}@${comp.version}${th.reset}`);
      }
      onProgress?.(comp.name, comp.version, !!res);
      return res;
    },
  );

  const successful = results.filter((r): r is DownloadResult => r !== null);
  status(
    "▸",
    `Downloaded ${th.bold}${successful.length}${th.reset}/${components.length} packages`,
  );
  return successful;
}
