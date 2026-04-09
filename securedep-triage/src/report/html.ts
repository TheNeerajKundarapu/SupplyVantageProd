interface Finding {
  path: string;
  line: number;
  severity: string;
  validation: string;
  validationReason: string;
  codeSnippet?: string;
  impact: string;
}

interface AgentFinding {
  path: string;
  line: number;
  severity: string;
  category: string;
  description: string;
  evidence: string;
  impact: string;
}

interface MalwareAnalysis {
  summary: string;
  attackChain: string[];
  triggerPoint: string;
  capabilities: string[];
  impactScope: string;
}

interface Summary {
  totalScannerFindings: number;
  truePositives: number;
  falsePositives: number;
  agentDiscoveries: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
}

interface Report {
  packageName: string;
  verdict: string;
  verdictReason: string;
  riskLevel: string;
  malwareAnalysis: MalwareAnalysis;
  findings: Finding[];
  agentFindings: AgentFinding[];
  summary: Summary;
  recommendations: string[];
}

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

function buildFindingsHtml(findings: Finding[]): string {
  if (!findings.length) return `<p class="empty">No scanner findings.</p>`;
  return findings
    .map(
      (f, i) => `
    <details class="finding">
      <summary class="finding-row">
        <span class="finding-num">${i + 1}</span>
        <span class="finding-loc">${escapeHtml(f.path)}:${f.line}</span>
        <span class="badge badge-${f.severity.toLowerCase()}">${f.severity}</span>
        <span class="badge ${f.validation === "true_positive" ? "badge-tp" : "badge-fp"}">${f.validation === "true_positive" ? "True Positive" : "False Positive"}</span>
        <svg class="caret" viewBox="0 0 16 16"><path d="M6 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>
      </summary>
      <div class="finding-detail">
        ${f.codeSnippet ? `<pre class="code">${escapeHtml(f.codeSnippet)}</pre>` : ""}
        <div class="detail-cols">
          <div class="kv"><span class="kv-key">Validation</span><span class="kv-val">${renderInlineMarkdown(f.validationReason)}</span></div>
          <div class="kv"><span class="kv-key">Impact</span><span class="kv-val">${renderInlineMarkdown(f.impact)}</span></div>
        </div>
      </div>
    </details>`,
    )
    .join("\n");
}

function buildAgentFindingsHtml(findings: AgentFinding[]): string {
  if (!findings.length)
    return `<p class="empty">No additional issues discovered by the agent.</p>`;
  return findings
    .map(
      (f) => `
    <details class="finding finding-agent">
      <summary class="finding-row">
        <span class="finding-num ai-num">AI</span>
        <span class="finding-loc">${escapeHtml(f.path)}:${f.line}</span>
        <span class="badge badge-${f.severity.toLowerCase()}">${f.severity}</span>
        <span class="badge badge-cat">${escapeHtml(f.category)}</span>
        <svg class="caret" viewBox="0 0 16 16"><path d="M6 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>
      </summary>
      <div class="finding-detail">
        <pre class="code">${escapeHtml(f.evidence)}</pre>
        <div class="detail-cols">
          <div class="kv"><span class="kv-key">Description</span><span class="kv-val">${renderInlineMarkdown(f.description)}</span></div>
          <div class="kv"><span class="kv-key">Impact</span><span class="kv-val">${renderInlineMarkdown(f.impact)}</span></div>
        </div>
      </div>
    </details>`,
    )
    .join("\n");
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

  return `
    <div class="chain">
      <h3 class="label-sm">Attack Chain</h3>
      <div class="chain-timeline">
        ${steps.join("\n        ")}
      </div>
    </div>`;
}

export function generateHtmlReport(report: Report): string {
  const r = report;
  const isCompromised = r.verdict === "COMPROMISED";
  const totalMalicious = r.summary.truePositives + r.summary.agentDiscoveries;
  const timestamp = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";

  const sevRows = [
    { label: "Critical", count: r.summary.criticalCount, color: "#c4441a" },
    { label: "High", count: r.summary.highCount, color: "#d97706" },
    { label: "Medium", count: r.summary.mediumCount, color: "#ca8a04" },
    { label: "Low", count: r.summary.lowCount, color: "#16a34a" },
  ];
  const maxSev = Math.max(...sevRows.map((d) => d.count), 1);

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SecureDep — ${escapeHtml(r.packageName)}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;450;500;600;700&family=Source+Code+Pro:wght@400;500&display=swap');

*,*::before,*::after{margin:0;padding:0;box-sizing:border-box}

:root {
  --bg: #F9F6F1;
  --surface: #FFFFFF;
  --border: #E8E2D9;
  --border-light: #F0EBE3;
  --text: #2D2A26;
  --text-2: #5C574F;
  --text-3: #9B9389;
  --danger: #C4441A;
  --danger-bg: #FDF0EC;
  --danger-border: #F2D5C9;
  --success: #1A7A3A;
  --success-bg: #EEF8F1;
  --success-border: #C7E6CF;
  --warn: #9A6C00;
  --warn-bg: #FEF9EB;
  --warn-border: #F0DFA0;
  --accent: #8B5CF6;
  --accent-bg: #F3F0FE;
  --accent-border: #DDD6FE;
  --r: 10px;
  --r-sm: 6px;
  --sh: 0 1px 3px rgba(0,0,0,0.04), 0 1px 2px rgba(0,0,0,0.02);
}

html { -webkit-font-smoothing: antialiased; }

body {
  font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
  font-size: 14px;
}

.wrap {
  max-width: 1060px;
  margin: 0 auto;
  padding: 2.5rem 2rem 5rem;
}

/* ── Header ─────── */
header { margin-bottom: 1.5rem; }
.brand {
  font-size: 13px;
  font-weight: 600;
  color: var(--text-3);
}
.pkg-name {
  font-size: 26px;
  font-weight: 700;
  letter-spacing: -0.02em;
  margin-top: 0.15rem;
}
.ts {
  font-size: 12px;
  color: var(--text-3);
  font-family: 'Source Code Pro', monospace;
  margin-top: 0.15rem;
}

/* ── Top row: verdict + stats ─── */
.top-row {
  display: grid;
  grid-template-columns: 1fr 320px;
  gap: 0.75rem;
  margin-bottom: 0.75rem;
}

.verdict-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 1.5rem 1.75rem;
  box-shadow: var(--sh);
  display: flex;
  flex-direction: column;
  justify-content: center;
}
.verdict-card--danger {
  border-color: var(--danger-border);
  background: linear-gradient(135deg, var(--danger-bg), var(--surface) 60%);
}
.verdict-card--safe {
  border-color: var(--success-border);
  background: linear-gradient(135deg, var(--success-bg), var(--surface) 60%);
}
.verdict-eyebrow {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-3);
  margin-bottom: 0.25rem;
}
.verdict-word {
  font-size: 28px;
  font-weight: 700;
  letter-spacing: -0.025em;
}
.verdict-word--danger { color: var(--danger); }
.verdict-word--safe { color: var(--success); }
.verdict-desc {
  margin-top: 0.5rem;
  font-size: 13px;
  color: var(--text-2);
  line-height: 1.65;
}
.risk-tag {
  display: inline-block;
  margin-top: 0.6rem;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  padding: 0.2rem 0.6rem;
  border-radius: 100px;
}
.risk-tag--critical,.risk-tag--high { background: var(--danger-bg); color: var(--danger); border: 1px solid var(--danger-border); }
.risk-tag--medium { background: var(--warn-bg); color: var(--warn); border: 1px solid var(--warn-border); }
.risk-tag--low,.risk-tag--none { background: var(--success-bg); color: var(--success); border: 1px solid var(--success-border); }

/* ── Stats sidebar ──── */
.stats-col {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0.75rem;
}
.stat {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 0.85rem 1rem;
  box-shadow: var(--sh);
}
.stat-n {
  font-size: 22px;
  font-weight: 700;
  font-family: 'Source Code Pro', monospace;
  letter-spacing: -0.02em;
  line-height: 1;
}
.stat-l {
  font-size: 10px;
  font-weight: 500;
  color: var(--text-3);
  text-transform: uppercase;
  letter-spacing: 0.05em;
  margin-top: 0.2rem;
}

/* ── Severity row ───── */
.sev-strip {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 0.85rem 1.25rem;
  box-shadow: var(--sh);
  margin-bottom: 1.5rem;
  display: flex;
  gap: 1.5rem;
}
.sev-item {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  flex: 1;
}
.sev-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}
.sev-name {
  font-size: 12px;
  font-weight: 500;
  color: var(--text-2);
}
.sev-bar-wrap {
  flex: 1;
  height: 4px;
  background: var(--border-light);
  border-radius: 2px;
  overflow: hidden;
}
.sev-bar {
  height: 100%;
  border-radius: 2px;
  transition: width 0.7s cubic-bezier(0.22,1,0.36,1);
}
.sev-ct {
  font-size: 13px;
  font-weight: 600;
  font-family: 'Source Code Pro', monospace;
  color: var(--text-2);
  min-width: 16px;
  text-align: right;
}

/* ── Analysis 2-col ─── */
.analysis-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0.75rem;
  margin-bottom: 1.5rem;
}
.analysis-left, .analysis-right {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 1.25rem 1.35rem;
  box-shadow: var(--sh);
}
.analysis-full {
  grid-column: 1 / -1;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 1.25rem 1.35rem;
  box-shadow: var(--sh);
}
.analysis-text {
  font-size: 13px;
  color: var(--text-2);
  line-height: 1.7;
}

.section-title {
  font-size: 16px;
  font-weight: 600;
  margin-bottom: 0.75rem;
}
.label-sm {
  font-size: 13px;
  font-weight: 600;
  color: var(--text-2);
  margin-bottom: 0.5rem;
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
  margin-bottom: 0.75rem;
}

.caps {
  display: flex;
  flex-wrap: wrap;
  gap: 0.3rem;
  margin-bottom: 0.75rem;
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

.inline-code {
  font-family: 'Source Code Pro', monospace;
  font-size: 0.9em;
  background: rgba(45,42,38,0.06);
  padding: 0.1em 0.35em;
  border-radius: 3px;
  color: var(--danger);
}

.chain-timeline { padding-left: 0.25rem; }

.chain-phase {
  font-size: 12px;
  font-weight: 600;
  color: var(--text);
  padding: 0.5rem 0 0.25rem;
}
.chain-phase:first-child { padding-top: 0; }

.chain-node {
  display: flex;
  gap: 0.75rem;
  min-height: 2.5rem;
}
.chain-node--last .chain-rail { align-items: flex-start; }

.chain-rail {
  display: flex;
  flex-direction: column;
  align-items: center;
  width: 14px;
  flex-shrink: 0;
  padding-top: 0.15rem;
}
.chain-dot {
  width: 10px;
  height: 10px;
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
  margin: 2px 0;
}

.chain-body {
  flex: 1;
  font-size: 12.5px;
  color: var(--text-2);
  line-height: 1.6;
  padding-bottom: 0.65rem;
}

.impact-note {
  background: var(--bg);
  border-radius: var(--r-sm);
  padding: 0.65rem 0.85rem;
  font-size: 12.5px;
  color: var(--text-2);
  line-height: 1.6;
  margin-top: 0.75rem;
}

/* ── Findings ───── */
.findings-section { margin-bottom: 1.5rem; }

.finding {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-sm);
  margin-bottom: 0.35rem;
  box-shadow: var(--sh);
}
.finding-agent { border-left: 2px solid var(--accent); }

.finding-row {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.55rem 0.85rem;
  cursor: pointer;
  list-style: none;
  user-select: none;
  font-size: 13px;
}
.finding-row::-webkit-details-marker { display: none; }
.finding-row::marker { content: ''; }

.caret {
  width: 14px;
  height: 14px;
  color: var(--text-3);
  transition: transform 0.2s;
  flex-shrink: 0;
}
.finding[open] .caret { transform: rotate(90deg); }

.finding-num {
  font-family: 'Source Code Pro', monospace;
  font-size: 11px;
  font-weight: 600;
  color: var(--text-3);
  min-width: 1.4rem;
  text-align: center;
}
.ai-num {
  background: var(--accent-bg);
  color: var(--accent);
  border: 1px solid var(--accent-border);
  padding: 0rem 0.3rem;
  border-radius: 3px;
  font-family: 'Inter', sans-serif;
  font-size: 10px;
  font-weight: 700;
}
.finding-loc {
  font-family: 'Source Code Pro', monospace;
  font-size: 12px;
  color: var(--text);
  flex: 1;
}

.badge {
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.03em;
  padding: 0.1rem 0.45rem;
  border-radius: 3px;
}
.badge-critical,.badge-high { background: var(--danger-bg); color: var(--danger); }
.badge-medium { background: var(--warn-bg); color: var(--warn); }
.badge-low { background: var(--success-bg); color: var(--success); }
.badge-tp { background: var(--danger-bg); color: var(--danger); }
.badge-fp { background: var(--success-bg); color: var(--success); }
.badge-cat { background: var(--accent-bg); color: var(--accent); }

.finding-detail {
  padding: 0 0.85rem 0.85rem;
  border-top: 1px solid var(--border-light);
}
.detail-cols {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0 1rem;
}

.code {
  background: #2D2A26;
  border-radius: 5px;
  padding: 0.6rem 0.85rem;
  margin: 0.6rem 0;
  overflow-x: auto;
  font-family: 'Source Code Pro', monospace;
  font-size: 12px;
  line-height: 1.5;
  color: #E8E2D9;
}

.kv { padding: 0.3rem 0; font-size: 13px; }
.kv-key {
  display: block;
  font-weight: 500;
  color: var(--text-3);
  font-size: 10px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  margin-bottom: 0.1rem;
}
.kv-val { color: var(--text-2); line-height: 1.6; }

/* ── Recommendations ── */
.rec-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0.35rem;
}
.rec-item {
  position: relative;
  padding: 0.6rem 0.85rem 0.6rem 2.25rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-sm);
  font-size: 12.5px;
  color: var(--text-2);
  line-height: 1.6;
  box-shadow: var(--sh);
}
.rec-item::before {
  content: attr(data-n);
  position: absolute;
  left: 0.65rem;
  top: 0.6rem;
  width: 18px;
  height: 18px;
  border-radius: 50%;
  background: var(--accent-bg);
  border: 1px solid var(--accent-border);
  color: var(--accent);
  font-size: 10px;
  font-weight: 700;
  display: flex;
  align-items: center;
  justify-content: center;
}

.empty {
  color: var(--text-3);
  font-size: 13px;
  padding: 1rem;
  text-align: center;
  background: var(--surface);
  border-radius: var(--r-sm);
  border: 1px dashed var(--border);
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
  .top-row { grid-template-columns: 1fr; }
  .stats-col { grid-template-columns: repeat(4, 1fr); }
  .analysis-grid { grid-template-columns: 1fr; }
  .detail-cols { grid-template-columns: 1fr; }
  .rec-grid { grid-template-columns: 1fr; }
  .sev-strip { flex-direction: column; gap: 0.5rem; }
}
</style>
</head>
<body>
<div class="wrap">

  <header>
    <div class="brand">SecureDep</div>
    <h1 class="pkg-name">${escapeHtml(r.packageName)}</h1>
    <div class="ts">${timestamp}</div>
  </header>

  <!-- Verdict + Stats -->
  <div class="top-row">
    <div class="verdict-card ${isCompromised ? "verdict-card--danger" : "verdict-card--safe"}">
      <div class="verdict-eyebrow">Package Verdict</div>
      <div class="verdict-word ${isCompromised ? "verdict-word--danger" : "verdict-word--safe"}">${r.verdict}</div>
      <div class="verdict-desc">${escapeHtml(r.verdictReason)}</div>
      <span class="risk-tag risk-tag--${r.riskLevel.toLowerCase()}">${r.riskLevel} Risk</span>
    </div>
    <div class="stats-col">
      <div class="stat">
        <div class="stat-n" style="color:${isCompromised ? "var(--danger)" : "var(--success)"}">${totalMalicious}</div>
        <div class="stat-l">Threats</div>
      </div>
      <div class="stat">
        <div class="stat-n">${r.summary.totalScannerFindings}</div>
        <div class="stat-l">Scanner</div>
      </div>
      <div class="stat">
        <div class="stat-n" style="color:var(--success)">${r.summary.falsePositives}</div>
        <div class="stat-l">False Pos.</div>
      </div>
      <div class="stat">
        <div class="stat-n" style="color:var(--accent)">${r.summary.agentDiscoveries}</div>
        <div class="stat-l">AI Found</div>
      </div>
    </div>
  </div>

  <!-- Severity strip -->
  <div class="sev-strip">
    ${sevRows
      .map(
        (d) => `
    <div class="sev-item">
      <div class="sev-dot" style="background:${d.color}"></div>
      <div class="sev-name">${d.label}</div>
      <div class="sev-bar-wrap"><div class="sev-bar" style="width:${d.count ? (d.count / maxSev) * 100 : 0}%;background:${d.color}"></div></div>
      <div class="sev-ct">${d.count}</div>
    </div>`,
      )
      .join("")}
  </div>

  ${
    isCompromised
      ? `
  <!-- Analysis 2-col -->
  <h2 class="section-title">Malware Analysis</h2>
  <div class="analysis-grid">
    <div class="analysis-left">
      <div class="analysis-text">${renderInlineMarkdown(r.malwareAnalysis.summary)}</div>
      <div style="margin-top:0.75rem">
        <div class="trigger-tag">Triggers at ${escapeHtml(r.malwareAnalysis.triggerPoint)}</div>
      </div>
      ${r.malwareAnalysis.capabilities.length ? `<div class="caps">${r.malwareAnalysis.capabilities.map((c) => `<span class="cap-tag">${escapeHtml(c.replace(/_/g, " "))}</span>`).join("")}</div>` : ""}
      <div class="impact-note"><strong>Impact:</strong> ${renderInlineMarkdown(r.malwareAnalysis.impactScope)}</div>
    </div>
    <div class="analysis-right">
      ${buildAttackChainHtml(r.malwareAnalysis.attackChain)}
    </div>
  </div>`
      : `
  <h2 class="section-title">Analysis</h2>
  <div class="analysis-grid">
    <div class="analysis-full">
      <div class="analysis-text">${renderInlineMarkdown(r.malwareAnalysis.summary)}</div>
    </div>
  </div>`
  }

  <hr>

  <!-- Findings -->
  <div class="findings-section">
    <h2 class="section-title">Scanner Findings · ${r.findings.length}</h2>
    ${buildFindingsHtml(r.findings)}
  </div>

  <div class="findings-section">
    <h2 class="section-title">AI-Discovered · ${r.agentFindings.length}</h2>
    ${buildAgentFindingsHtml(r.agentFindings)}
  </div>

  <hr>

  <!-- Recommendations -->
  <h2 class="section-title">Recommendations</h2>
  <div class="rec-grid">
    ${r.recommendations.map((rec, i) => `<div class="rec-item" data-n="${i + 1}">${escapeHtml(rec)}</div>`).join("\n    ")}
  </div>

  <footer>SecureDep · Supply Chain Risk Triage</footer>

</div>

<script>
document.querySelectorAll('.sev-bar').forEach(b => {
  const w = b.style.width;
  b.style.width = '0';
  requestAnimationFrame(() => requestAnimationFrame(() => { b.style.width = w; }));
});
</script>
</body>
</html>`;
}
