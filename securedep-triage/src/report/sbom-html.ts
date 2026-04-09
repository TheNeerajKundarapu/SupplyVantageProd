import type { SbomReport, SbomPackageResult } from "../types.js";

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderInlineMarkdown(str: string): string {
  return escapeHtml(str)
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, '<code class="inline-code">$1</code>');
}

function verdictClass(verdict: string): string {
  return verdict === "COMPROMISED" ? "danger" : "safe";
}

function riskClass(level: string): string {
  const l = level.toLowerCase();
  if (l === "critical" || l === "high") return "critical";
  if (l === "medium") return "medium";
  return "low";
}

interface TriageReport {
  packageName?: string;
  verdict?: string;
  verdictReason?: string;
  riskLevel?: string;
  malwareAnalysis?: {
    summary?: string;
    attackChain?: string[];
    triggerPoint?: string;
    capabilities?: string[];
    impactScope?: string;
  };
  findings?: {
    path: string;
    line: number;
    severity: string;
    validation: string;
    validationReason: string;
    codeSnippet?: string;
    impact: string;
  }[];
  agentFindings?: {
    path: string;
    line: number;
    severity: string;
    category: string;
    description: string;
    evidence: string;
    impact: string;
  }[];
  summary?: {
    totalScannerFindings: number;
    truePositives: number;
    falsePositives: number;
    agentDiscoveries: number;
  };
  recommendations?: string[];
}

function buildAttackChainHtml(chain: string[]): string {
  if (!chain.length) return "";
  const isHeading = (s: string) => /^\*\*.*\*\*:?$/.test(s.trim());
  const steps = chain.map((s, i) => {
    const cleaned = s.replace(/^\d+\.\s*/, "");
    const last = i === chain.length - 1;
    if (isHeading(cleaned)) {
      return `<div class="chain-phase">${renderInlineMarkdown(cleaned)}</div>`;
    }
    return `
      <div class="chain-node${last ? " chain-node--last" : ""}">
        <div class="chain-rail">
          <div class="chain-dot"></div>
          ${last ? "" : '<div class="chain-line"></div>'}
        </div>
        <div class="chain-body">${renderInlineMarkdown(cleaned)}</div>
      </div>`;
  });
  return `<div class="chain-timeline">${steps.join("\n")}</div>`;
}

function buildCompromisedDetail(dep: SbomPackageResult): string {
  const t = dep.triageReport as TriageReport | undefined;
  if (!t) return "";

  const ma = t.malwareAnalysis;
  const sections: string[] = [];

  if (ma?.summary) {
    sections.push(`
      <div class="detail-section">
        <h4 class="label-sm">Summary</h4>
        <p class="analysis-text">${renderInlineMarkdown(ma.summary)}</p>
      </div>`);
  }

  if (ma?.triggerPoint) {
    sections.push(`<div class="trigger-tag">Triggers at ${escapeHtml(ma.triggerPoint)}</div>`);
  }

  if (ma?.capabilities?.length) {
    sections.push(`
      <div class="caps">
        ${ma.capabilities.map((c) => `<span class="cap-tag">${escapeHtml(c.replace(/_/g, " "))}</span>`).join("")}
      </div>`);
  }

  if (ma?.attackChain?.length) {
    sections.push(`
      <div class="detail-section">
        <h4 class="label-sm">Attack Chain</h4>
        ${buildAttackChainHtml(ma.attackChain)}
      </div>`);
  }

  if (ma?.impactScope) {
    sections.push(`<div class="impact-note"><strong>Impact:</strong> ${renderInlineMarkdown(ma.impactScope)}</div>`);
  }

  if (t.findings?.length) {
    sections.push(`
      <div class="detail-section">
        <h4 class="label-sm">Scanner Findings (${t.findings.length})</h4>
        ${t.findings.map((f, i) => `
          <div class="mini-finding">
            <span class="mf-num">${i + 1}</span>
            <span class="mf-loc">${escapeHtml(f.path)}:${f.line}</span>
            <span class="badge badge-${f.severity.toLowerCase()}">${f.severity}</span>
            <span class="badge ${f.validation === "true_positive" ? "badge-tp" : "badge-fp"}">${f.validation === "true_positive" ? "TP" : "FP"}</span>
            ${f.codeSnippet ? `<pre class="code mf-code">${escapeHtml(f.codeSnippet)}</pre>` : ""}
            <p class="mf-reason">${renderInlineMarkdown(f.validationReason)}</p>
          </div>`).join("\n")}
      </div>`);
  }

  if (t.agentFindings?.length) {
    sections.push(`
      <div class="detail-section">
        <h4 class="label-sm">AI-Discovered (${t.agentFindings.length})</h4>
        ${t.agentFindings.map((f) => `
          <div class="mini-finding mini-finding--ai">
            <span class="mf-num ai-num">AI</span>
            <span class="mf-loc">${escapeHtml(f.path)}:${f.line}</span>
            <span class="badge badge-${f.severity.toLowerCase()}">${f.severity}</span>
            <span class="badge badge-cat">${escapeHtml(f.category)}</span>
            <pre class="code mf-code">${escapeHtml(f.evidence)}</pre>
            <p class="mf-reason">${renderInlineMarkdown(f.description)}</p>
          </div>`).join("\n")}
      </div>`);
  }

  if (t.recommendations?.length) {
    sections.push(`
      <div class="detail-section">
        <h4 class="label-sm">Recommendations</h4>
        <ul class="rec-list">
          ${t.recommendations.map((r) => `<li>${escapeHtml(r)}</li>`).join("\n")}
        </ul>
      </div>`);
  }

  return sections.join("\n");
}

function buildDependencyRow(dep: SbomPackageResult, idx: number): string {
  const isCompromised = dep.verdict === "COMPROMISED";
  const detail = isCompromised ? buildCompromisedDetail(dep) : "";
  const hasDetail = detail.length > 0;

  return `
    <details class="dep-row ${isCompromised ? "dep-row--danger" : ""}">
      <summary class="dep-summary">
        <span class="dep-idx">${idx + 1}</span>
        <span class="dep-name">${escapeHtml(dep.name)}</span>
        <span class="dep-ver">${escapeHtml(dep.version)}</span>
        ${dep.isDirect ? '<span class="badge badge-direct">direct</span>' : '<span class="badge badge-trans">transitive</span>'}
        <span class="verdict-badge verdict-badge--${verdictClass(dep.verdict)}">${dep.verdict}</span>
        <span class="badge badge-risk-${riskClass(dep.riskLevel)}">${escapeHtml(dep.riskLevel)}</span>
        ${dep.findingsCount > 0 ? `<span class="findings-count">${dep.findingsCount} finding${dep.findingsCount > 1 ? "s" : ""}</span>` : ""}
        ${hasDetail ? '<svg class="caret" viewBox="0 0 16 16"><path d="M6 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>' : ""}
      </summary>
      ${hasDetail ? `<div class="dep-detail">${detail}</div>` : ""}
    </details>`;
}

export function generateSbomHtmlReport(report: SbomReport): string {
  const r = report;
  const timestamp = r.scanTimestamp
    ? new Date(r.scanTimestamp).toISOString().replace("T", " ").slice(0, 19) + " UTC"
    : new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";

  const safePercent = r.totalDependencies > 0
    ? Math.round((r.safeCount / r.totalDependencies) * 100)
    : 100;
  const compromisedPercent = 100 - safePercent;

  const compromisedDeps = r.dependencies.filter((d) => d.verdict === "COMPROMISED");
  const safeDeps = r.dependencies.filter((d) => d.verdict === "SAFE");
  const directCount = r.dependencies.filter((d) => d.isDirect).length;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SecureDep SBOM — ${escapeHtml(r.projectName)}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;450;500;600;700&family=Source+Code+Pro:wght@400;500&display=swap');

*,*::before,*::after{margin:0;padding:0;box-sizing:border-box}

:root {
  --bg: #F8F9FA;
  --surface: #FFFFFF;
  --border: #E5E7EB;
  --text: #111827;
  --text-muted: #6B7280;
  --brand-primary: #4B11A8;
  --brand-secondary: #00C7B7;
  --success: #16A34A;
  --danger: #DC2626;
  --warning: #EA580C;
  --r: 12px;
  --sh: 0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1);
}

body {
  font-family: 'Inter', system-ui, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.6;
}

.wrap {
  max-width: 1200px;
  margin: 0 auto;
  padding: 0;
}

/* ── Header ─────── */
header { 
  background: var(--brand-primary);
  color: white;
  padding: 3rem 2rem;
  margin-bottom: 2rem;
  box-shadow: var(--sh);
}
.brand {
  font-size: 14px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.1em;
  opacity: 0.8;
  margin-bottom: 0.5rem;
}
.proj-name {
  font-size: 32px;
  font-weight: 800;
  letter-spacing: -0.025em;
}
.proj-meta {
  font-size: 13px;
  font-family: 'Source Code Pro', monospace;
  margin-top: 1rem;
  display: flex;
  gap: 1.5rem;
  opacity: 0.9;
}

.content-body { padding: 0 2rem 5rem; }

/* ── Summary cards ─── */
.summary-row {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 1.5rem;
  margin-bottom: 2rem;
}
.scard {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 1.5rem;
  box-shadow: var(--sh);
  display: flex;
  flex-direction: column;
  justify-content: center;
}
.scard-n {
  font-size: 32px;
  font-weight: 800;
  color: var(--text);
  line-height: 1;
}
.scard-l {
  font-size: 11px;
  font-weight: 700;
  color: var(--text-muted);
  text-transform: uppercase;
  letter-spacing: 0.05em;
  margin-top: 0.5rem;
}

/* ── Risk bar ─────── */
.risk-bar-wrap {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 1.5rem;
  box-shadow: var(--sh);
  margin-bottom: 2.5rem;
}
.risk-bar-label {
  font-size: 12px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  margin-bottom: 1rem;
}
.risk-bar {
  display: flex;
  height: 16px;
  border-radius: 8px;
  overflow: hidden;
  background: #F3F4F6;
}
.risk-bar-safe { background: var(--success); }
.risk-bar-danger { background: var(--danger); }

.risk-bar-legend {
  display: flex;
  gap: 2rem;
  margin-top: 1rem;
  font-size: 13px;
  font-weight: 500;
  color: var(--text-muted);
}
.legend-dot {
  display: inline-block;
  width: 10px;
  height: 10px;
  border-radius: 50%;
  margin-right: 0.5rem;
}

/* ── Dep table ────── */
.section-title {
  font-size: 18px;
  font-weight: 800;
  color: var(--text);
  margin-bottom: 1rem;
  display: flex;
  align-items: center;
  gap: 0.75rem;
}
.section-subtitle {
  font-size: 14px;
  color: var(--text-muted);
  margin-bottom: 1.5rem;
}

.dep-row {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  margin-bottom: 0.5rem;
  box-shadow: 0 1px 2px 0 rgb(0 0 0 / 0.05);
  transition: all 0.2s;
}
.dep-row:hover { border-color: var(--brand-primary); }
.dep-row--danger { border-left: 4px solid var(--danger); }

/* ── Badges ────── */
.badge {
  font-size: 10px;
  font-weight: 700;
  padding: 0.2rem 0.6rem;
  border-radius: 6px;
  text-transform: uppercase;
}
.badge-direct { background: #EEF2FF; color: #4338CA; }
.badge-trans { background: #F3F4F6; color: #4B5563; }
.badge-risk-critical { background: #FEE2E2; color: #991B1B; }
.badge-risk-medium { background: var(--warn-bg); color: var(--warn); }
.badge-risk-low { background: var(--success-bg); color: var(--success); }
.badge-tp { background: var(--danger-bg); color: var(--danger); }
.badge-fp { background: var(--success-bg); color: var(--success); }
.badge-cat { background: var(--accent-bg); color: var(--accent); }

.findings-count {
  font-size: 11px;
  color: var(--text-3);
  font-family: 'Source Code Pro', monospace;
}

.caret {
  width: 14px;
  height: 14px;
  color: var(--text-3);
  transition: transform 0.2s;
  flex-shrink: 0;
}
.dep-row[open] .caret { transform: rotate(90deg); }

/* ── Detail pane ──── */
.dep-detail {
  padding: 0.85rem 1rem 1rem;
  border-top: 1px solid var(--border-light);
}
.detail-section {
  margin-bottom: 1rem;
}
.detail-section:last-child { margin-bottom: 0; }

.label-sm {
  font-size: 13px;
  font-weight: 600;
  color: var(--text-2);
  margin-bottom: 0.4rem;
}
.analysis-text {
  font-size: 13px;
  color: var(--text-2);
  line-height: 1.7;
}

.trigger-tag {
  display: inline-flex;
  font-size: 11px;
  font-weight: 600;
  color: var(--warn);
  background: var(--warn-bg);
  border: 1px solid var(--warn-border);
  padding: 0.2rem 0.6rem;
  border-radius: var(--r-sm);
  margin-bottom: 0.5rem;
}

.caps {
  display: flex;
  flex-wrap: wrap;
  gap: 0.3rem;
  margin-bottom: 0.5rem;
}
.cap-tag {
  font-size: 11px;
  font-weight: 600;
  padding: 0.2rem 0.55rem;
  border-radius: 100px;
  background: var(--danger-bg);
  color: var(--danger);
  border: 1px solid var(--danger-border);
}

.impact-note {
  background: var(--bg);
  border-radius: var(--r-sm);
  padding: 0.55rem 0.75rem;
  font-size: 12.5px;
  color: var(--text-2);
  line-height: 1.6;
  margin-top: 0.5rem;
}

.inline-code {
  font-family: 'Source Code Pro', monospace;
  font-size: 0.9em;
  background: rgba(45,42,38,0.06);
  padding: 0.1em 0.35em;
  border-radius: 3px;
  color: var(--danger);
}

/* ── Mini findings ── */
.mini-finding {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.35rem;
  padding: 0.4rem 0;
  border-bottom: 1px solid var(--border-light);
  font-size: 12px;
}
.mini-finding:last-child { border-bottom: none; }
.mini-finding--ai { border-left: 2px solid var(--accent); padding-left: 0.5rem; }

.mf-num {
  font-family: 'Source Code Pro', monospace;
  font-size: 10px;
  font-weight: 600;
  color: var(--text-3);
  min-width: 1.2rem;
  text-align: center;
}
.ai-num {
  background: var(--accent-bg);
  color: var(--accent);
  border: 1px solid var(--accent-border);
  padding: 0rem 0.25rem;
  border-radius: 3px;
  font-family: 'Inter', sans-serif;
  font-size: 9px;
  font-weight: 700;
}
.mf-loc {
  font-family: 'Source Code Pro', monospace;
  font-size: 11px;
  color: var(--text-2);
}
.mf-code {
  width: 100%;
  font-size: 11px;
  padding: 0.4rem 0.6rem;
  margin: 0.25rem 0;
}
.mf-reason {
  width: 100%;
  font-size: 11.5px;
  color: var(--text-2);
  line-height: 1.5;
}

.code {
  background: #2D2A26;
  border-radius: 5px;
  padding: 0.5rem 0.75rem;
  overflow-x: auto;
  font-family: 'Source Code Pro', monospace;
  font-size: 12px;
  line-height: 1.5;
  color: #E8E2D9;
}

.rec-list {
  list-style: decimal;
  padding-left: 1.5rem;
  font-size: 12.5px;
  color: var(--text-2);
  line-height: 1.7;
}

/* ── Attack chain ──── */
.chain-timeline { padding-left: 0.25rem; }
.chain-phase {
  font-size: 12px;
  font-weight: 600;
  color: var(--text);
  padding: 0.4rem 0 0.2rem;
}
.chain-phase:first-child { padding-top: 0; }
.chain-node {
  display: flex;
  gap: 0.65rem;
  min-height: 2rem;
}
.chain-node--last .chain-rail { align-items: flex-start; }
.chain-rail {
  display: flex;
  flex-direction: column;
  align-items: center;
  width: 12px;
  flex-shrink: 0;
  padding-top: 0.12rem;
}
.chain-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--surface);
  border: 2px solid var(--danger);
  flex-shrink: 0;
  position: relative;
  z-index: 1;
}
.chain-line {
  width: 2px;
  flex: 1;
  background: var(--danger-border);
  margin: 1px 0;
}
.chain-body {
  flex: 1;
  font-size: 12px;
  color: var(--text-2);
  line-height: 1.55;
  padding-bottom: 0.5rem;
}

/* ── Filter bar ────── */
.filter-bar {
  display: flex;
  gap: 0.5rem;
  margin-bottom: 0.75rem;
}
.filter-btn {
  font-family: 'Inter', sans-serif;
  font-size: 12px;
  font-weight: 500;
  padding: 0.35rem 0.75rem;
  border-radius: 100px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text-2);
  cursor: pointer;
  transition: all 0.15s;
}
.filter-btn:hover { border-color: var(--text-3); }
.filter-btn.active {
  background: var(--text);
  color: var(--surface);
  border-color: var(--text);
}

hr {
  border: none;
  height: 1px;
  background: var(--border);
  margin: 1.5rem 0;
}

footer {
  text-align: center;
  padding-top: 2rem;
  font-size: 11px;
  color: var(--text-3);
}

@media (max-width: 768px) {
  .summary-row { grid-template-columns: repeat(2, 1fr); }
  .filter-bar { flex-wrap: wrap; }
}
</style>
</head>
<body>
<div class="wrap">

  <header>
    <div class="brand">SecureDep — AI Triage Agent</div>
    <h1 class="proj-name">${escapeHtml(r.projectName)}</h1>
    <div class="proj-meta">
      <span>${escapeHtml(r.sbomFormat)}</span>
      <span>${timestamp}</span>
    </div>
  </header>

  <div class="content-body">
    <!-- Summary cards -->
    <div class="summary-row">
      <div class="scard">
        <div class="scard-n">${r.totalDependencies}</div>
        <div class="scard-l">Total Assets</div>
      </div>
      <div class="scard">
        <div class="scard-n">${directCount}</div>
        <div class="scard-l">Direct</div>
      </div>
      <div class="scard">
        <div class="scard-n" style="color:var(--success)">${r.safeCount}</div>
        <div class="scard-l">Verified Safe</div>
      </div>
      <div class="scard">
        <div class="scard-n" style="color:${r.compromisedCount > 0 ? "var(--danger)" : "var(--success)"}">${r.compromisedCount}</div>
        <div class="scard-l">Compromised</div>
      </div>
    </div>

    <!-- Risk bar -->
    <div class="risk-bar-wrap">
      <div class="risk-bar-label">Supply Chain Health Index</div>
      <div class="risk-bar">
        <div class="risk-bar-safe" style="width:0%" data-w="${safePercent}%"></div>
        <div class="risk-bar-danger" style="width:0%" data-w="${compromisedPercent}%"></div>
      </div>
      <div class="risk-bar-legend">
        <span><span class="legend-dot" style="background:var(--success)"></span>Verified Safe ${safePercent}%</span>
        ${r.compromisedCount > 0 ? `<span><span class="legend-dot" style="background:var(--danger)"></span>Compromised ${compromisedPercent}%</span>` : ""}
      </div>
    </div>

    ${r.compromisedCount > 0 ? `
    <!-- Compromised packages -->
    <h2 class="section-title">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="color:var(--danger)"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
      Compromised Dependencies &middot; ${compromisedDeps.length}
    </h2>
    <p class="section-subtitle">These packages contain confirmed malicious patterns or high-risk AI-discovered vulnerabilities.</p>
    ${compromisedDeps.map((d, i) => buildDependencyRow(d, i)).join("\n")}
    <hr>
    ` : ""}

    <!-- All dependencies -->
    <h2 class="section-title">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="color:var(--brand-primary)"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>
      Inventory Analysis &middot; ${r.dependencies.length}
    </h2>

    <div class="filter-bar">
      <button class="filter-btn active" data-filter="all">All Assets (${r.dependencies.length})</button>
      <button class="filter-btn" data-filter="safe">Safe (${r.safeCount})</button>
      ${r.compromisedCount > 0 ? `<button class="filter-btn" data-filter="compromised">Compromised (${r.compromisedCount})</button>` : ""}
      <button class="filter-btn" data-filter="direct">Direct (${directCount})</button>
    </div>

    <div id="dep-list">
      ${r.dependencies.map((d, i) => {
        const tags = [
          d.verdict === "COMPROMISED" ? "compromised" : "safe",
          d.isDirect ? "direct" : "transitive",
        ].join(" ");
        return `<div class="dep-item" data-tags="${tags}">${buildDependencyRow(d, i)}</div>`;
      }).join("\n")}
    </div>

    <footer>SupplyVantage SecureDep &middot; Professional Supply Chain Risk Intelligence</footer>
  </div>

</div>

<script>
document.querySelectorAll('.risk-bar-safe, .risk-bar-danger').forEach(b => {
  const w = b.getAttribute('data-w');
  requestAnimationFrame(() => requestAnimationFrame(() => { b.style.width = w; }));
});

document.querySelectorAll('.filter-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const filter = btn.getAttribute('data-filter');
    document.querySelectorAll('.dep-item').forEach(item => {
      const tags = item.getAttribute('data-tags') || '';
      item.style.display = (filter === 'all' || tags.includes(filter)) ? '' : 'none';
    });
  });
});
</script>
</body>
</html>`;
}
