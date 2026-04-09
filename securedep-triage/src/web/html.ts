export function getFrontendHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SecureDep — Supply Chain Risk Analysis</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;450;500;600;700&family=Source+Code+Pro:wght@400;500&display=swap');

*,*::before,*::after{margin:0;padding:0;box-sizing:border-box}

:root {
  --bg: #F9F6F1;
  --surface: #FFFFFF;
  --surface-2: #F5F2ED;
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
  --accent: #C96442;
  --accent-light: #F6E8E1;
  --thinking-bg: #FAF8F5;
  --thinking-border: #EDE8E0;
  --r: 16px;
  --r-sm: 10px;
  --sh: 0 1px 3px rgba(0,0,0,0.04), 0 1px 2px rgba(0,0,0,0.02);
}

html { -webkit-font-smoothing: antialiased; }

body {
  font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.6;
  font-size: 14px;
  min-height: 100vh;
}

.app {
  max-width: 760px;
  margin: 0 auto;
  padding: 0 1.25rem 6rem;
}

/* ── Header ───────────────────────────────── */
.header {
  display: flex;
  align-items: center;
  gap: 0.6rem;
  padding: 1.25rem 0;
  border-bottom: 1px solid var(--border);
  margin-bottom: 2rem;
}
.header-icon {
  width: 32px;
  height: 32px;
  border-radius: 8px;
  background: var(--accent);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.header-icon svg { color: #fff; }
.header-text {
  font-size: 15px;
  font-weight: 600;
  color: var(--text);
  letter-spacing: -0.01em;
}

/* ── Upload Zone ──────────────────────────── */
#upload-section { padding-top: 2rem; }
.upload-zone {
  background: var(--surface);
  border: 2px dashed var(--border);
  border-radius: var(--r);
  padding: 3.5rem 2rem;
  text-align: center;
  cursor: pointer;
  transition: all 0.2s;
}
.upload-zone:hover, .upload-zone.dragover {
  border-color: var(--accent);
  background: var(--accent-light);
}
.upload-zone.has-file {
  border-style: solid;
  border-color: var(--accent);
  background: var(--accent-light);
}
.upload-icon {
  width: 44px;
  height: 44px;
  margin: 0 auto 1rem;
  color: var(--text-3);
  transition: color 0.2s;
}
.upload-zone:hover .upload-icon { color: var(--accent); }
.upload-title {
  font-size: 16px;
  font-weight: 600;
  margin-bottom: 0.3rem;
}
.upload-sub {
  font-size: 13px;
  color: var(--text-3);
}
.file-tag {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  margin-top: 0.75rem;
  font-family: 'Source Code Pro', monospace;
  font-size: 13px;
  font-weight: 500;
  color: var(--accent);
}
.upload-input { display: none; }

.analyze-btn {
  display: block;
  margin: 1.5rem auto 0;
  padding: 0.7rem 2rem;
  font-family: 'Inter', sans-serif;
  font-size: 14px;
  font-weight: 600;
  color: #fff;
  background: var(--text);
  border: none;
  border-radius: 100px;
  cursor: pointer;
  transition: all 0.15s;
}
.analyze-btn:hover { background: #1a1816; transform: translateY(-1px); box-shadow: 0 4px 12px rgba(0,0,0,0.12); }
.analyze-btn:disabled { opacity: 0.35; cursor: not-allowed; transform: none; box-shadow: none; }

/* ── Conversation ─────────────────────────── */
#conversation { display: none; }
#conversation.active { display: block; }

.msg {
  margin-bottom: 1.25rem;
  animation: msgIn 0.3s ease;
}
@keyframes msgIn {
  from { opacity: 0; transform: translateY(8px); }
  to { opacity: 1; transform: translateY(0); }
}

/* Agent message bubble */
.agent-msg {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 1rem 1.25rem;
  box-shadow: var(--sh);
  font-size: 14px;
  line-height: 1.65;
  color: var(--text);
}
.agent-msg strong { font-weight: 600; }
.agent-msg.danger-msg {
  border-left: 3px solid var(--danger);
}
.agent-msg.warn-msg {
  border-left: 3px solid var(--warn);
}

/* Status chip (inline with conversation) */
.status-chip {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  padding: 0.35rem 0.85rem;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 100px;
  font-size: 12px;
  font-weight: 500;
  color: var(--text-2);
  margin-bottom: 0.75rem;
}
.status-chip.done { color: var(--success); border-color: var(--success-border); background: var(--success-bg); }
.status-chip.running { color: var(--accent); }
.chip-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: currentColor;
  flex-shrink: 0;
}
.chip-dot.pulsing {
  animation: chipPulse 1.5s ease-in-out infinite;
}
@keyframes chipPulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.3; }
}

/* ── Download progress ────────────────────── */
.dl-progress {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-sm);
  padding: 0.75rem 1rem;
  margin-bottom: 1rem;
  box-shadow: var(--sh);
}
.dl-bar-wrap {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  margin-bottom: 0.5rem;
}
.dl-bar-track {
  flex: 1;
  height: 6px;
  border-radius: 3px;
  background: var(--border-light);
  overflow: hidden;
}
.dl-bar-fill {
  height: 100%;
  border-radius: 3px;
  background: var(--accent);
  transition: width 0.3s ease;
  width: 0%;
}
.dl-bar-fill.complete { background: var(--success); }
.dl-count {
  font-family: 'Source Code Pro', monospace;
  font-size: 12px;
  font-weight: 500;
  color: var(--text-2);
  min-width: 4.5rem;
  text-align: right;
}
.dl-log {
  font-family: 'Source Code Pro', monospace;
  font-size: 11.5px;
  line-height: 1.5;
  color: var(--text-3);
  max-height: 140px;
  overflow-y: auto;
  padding-top: 0.25rem;
}
.dl-log-line { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.dl-log-line.ok::before { content: '\\2713 '; color: var(--success); }
.dl-log-line.fail::before { content: '\\2717 '; color: var(--danger); }

/* ── Scan results summary ─────────────────── */
.scan-flags {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem;
  margin-top: 0.5rem;
}
.scan-flag {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
  font-family: 'Source Code Pro', monospace;
  font-size: 11px;
  font-weight: 500;
  padding: 0.2rem 0.55rem;
  border-radius: 100px;
  background: var(--danger-bg);
  color: var(--danger);
  border: 1px solid var(--danger-border);
}

/* ── Thinking block (Claude-style) ────────── */
.thinking-wrap {
  margin-bottom: 1rem;
}
.thinking-box {
  background: var(--thinking-bg);
  border: 1px solid var(--thinking-border);
  border-radius: var(--r-sm);
  overflow: hidden;
}
.thinking-header {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  padding: 0.55rem 0.9rem;
  cursor: pointer;
  user-select: none;
  font-size: 12px;
  font-weight: 500;
  color: var(--text-3);
  transition: color 0.15s;
}
.thinking-header:hover { color: var(--text-2); }
.thinking-caret {
  width: 12px;
  height: 12px;
  transition: transform 0.2s;
  flex-shrink: 0;
}
.thinking-box.open .thinking-caret { transform: rotate(90deg); }
.thinking-label { flex: 1; }
.thinking-spinner {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--accent);
  animation: spinBlink 1s ease-in-out infinite;
}
@keyframes spinBlink {
  0%, 100% { opacity: 0.25; }
  50% { opacity: 1; }
}
.thinking-body {
  display: none;
  padding: 0 0.9rem 0.7rem;
  font-family: 'Source Code Pro', monospace;
  font-size: 12px;
  line-height: 1.7;
  color: var(--text-3);
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 350px;
  overflow-y: auto;
}
.thinking-box.open .thinking-body { display: block; }

/* ── Output stream ────────────────────────── */
.output-stream {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-sm);
  padding: 0.85rem 1rem;
  margin-bottom: 1rem;
  box-shadow: var(--sh);
  font-family: 'Source Code Pro', monospace;
  font-size: 12px;
  line-height: 1.7;
  color: var(--text-2);
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 300px;
  overflow-y: auto;
}

/* ── Verdict card ─────────────────────────── */
.verdict-card {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  padding: 0.85rem 1.1rem;
  border-radius: var(--r-sm);
  margin-bottom: 0.5rem;
  font-size: 14px;
  font-weight: 500;
  animation: msgIn 0.3s ease;
}
.verdict-card.safe {
  background: var(--success-bg);
  border: 1px solid var(--success-border);
  color: var(--success);
}
.verdict-card.compromised {
  background: var(--danger-bg);
  border: 1px solid var(--danger-border);
  color: var(--danger);
}
.verdict-icon {
  width: 20px;
  height: 20px;
  flex-shrink: 0;
}
.verdict-name {
  font-family: 'Source Code Pro', monospace;
  font-size: 13px;
  font-weight: 600;
}
.verdict-label {
  margin-left: auto;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

/* ── Final Report ─────────────────────────── */
.report { display: none; margin-top: 1.5rem; }
.report.active { display: block; animation: msgIn 0.4s ease; }

.report-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 0.65rem;
  margin-bottom: 0.65rem;
}
.rcard {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-sm);
  padding: 0.85rem 1rem;
  box-shadow: var(--sh);
}
.rcard-n {
  font-size: 26px;
  font-weight: 700;
  font-family: 'Source Code Pro', monospace;
  line-height: 1;
}
.rcard-l {
  font-size: 10px;
  font-weight: 500;
  color: var(--text-3);
  text-transform: uppercase;
  letter-spacing: 0.05em;
  margin-top: 0.2rem;
}

.rbar-wrap {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-sm);
  padding: 0.85rem 1rem;
  box-shadow: var(--sh);
  margin-bottom: 1.25rem;
}
.rbar-label {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-3);
  margin-bottom: 0.4rem;
}
.rbar {
  display: flex;
  height: 10px;
  border-radius: 5px;
  overflow: hidden;
  background: var(--border-light);
}
.rbar-safe { background: var(--success); transition: width 0.8s cubic-bezier(0.22,1,0.36,1); }
.rbar-danger { background: var(--danger); transition: width 0.8s cubic-bezier(0.22,1,0.36,1); }
.rbar-legend {
  display: flex;
  gap: 1.25rem;
  margin-top: 0.4rem;
  font-size: 12px;
  color: var(--text-2);
}
.ldot {
  display: inline-block;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  margin-right: 0.3rem;
  vertical-align: middle;
}

.dep-row {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-sm);
  margin-bottom: 0.25rem;
  box-shadow: var(--sh);
}
.dep-row.danger { border-left: 3px solid var(--danger); }
.dep-sum {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.5rem 0.85rem;
  cursor: pointer;
  list-style: none;
  user-select: none;
  font-size: 13px;
}
.dep-sum::-webkit-details-marker { display: none; }
.dep-sum::marker { content: ''; }
.dn { font-family: 'Source Code Pro', monospace; font-size: 13px; font-weight: 500; }
.dv { font-family: 'Source Code Pro', monospace; font-size: 12px; color: var(--text-3); }
.vb {
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  padding: 0.15rem 0.55rem;
  border-radius: 100px;
  margin-left: auto;
}
.vb-safe { background: var(--success-bg); color: var(--success); border: 1px solid var(--success-border); }
.vb-danger { background: var(--danger-bg); color: var(--danger); border: 1px solid var(--danger-border); }
.dep-det {
  padding: 0.75rem 1rem;
  border-top: 1px solid var(--border-light);
  font-size: 12.5px;
  line-height: 1.7;
  color: var(--text-2);
}

.act-row {
  display: flex;
  gap: 0.5rem;
  margin-top: 1.25rem;
}
.btn-dl, .btn-new {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  padding: 0.5rem 1.15rem;
  font-family: 'Inter', sans-serif;
  font-size: 13px;
  font-weight: 500;
  border-radius: 100px;
  cursor: pointer;
  transition: all 0.15s;
}
.btn-dl {
  color: var(--text);
  background: var(--surface);
  border: 1px solid var(--border);
}
.btn-dl:hover { border-color: var(--text-3); box-shadow: var(--sh); }
.btn-new {
  color: #fff;
  background: var(--text);
  border: none;
}
.btn-new:hover { background: #1a1816; }

/* Typing indicator */
.typing {
  display: inline-flex;
  gap: 4px;
  padding: 0.6rem 1rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 100px;
  margin-bottom: 1rem;
  box-shadow: var(--sh);
}
.typing-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--text-3);
  animation: typeBounce 1.4s ease-in-out infinite;
}
.typing-dot:nth-child(2) { animation-delay: 0.2s; }
.typing-dot:nth-child(3) { animation-delay: 0.4s; }
@keyframes typeBounce {
  0%, 60%, 100% { transform: translateY(0); opacity: 0.4; }
  30% { transform: translateY(-4px); opacity: 1; }
}

footer {
  text-align: center;
  padding-top: 2.5rem;
  font-size: 11px;
  color: var(--text-3);
}

@media (max-width: 600px) {
  .app { padding: 0 0.75rem 4rem; }
  .report-grid { grid-template-columns: repeat(2, 1fr); }
}
</style>
</head>
<body>
<div class="app">

  <div class="header">
    <div class="header-icon">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
    </div>
    <div class="header-text">SecureDep</div>
  </div>

  <!-- Upload -->
  <div id="upload-section">
    <div class="upload-zone" id="drop-zone">
      <svg class="upload-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
        <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/>
        <polyline points="17 8 12 3 7 8"/>
        <line x1="12" y1="3" x2="12" y2="15"/>
      </svg>
      <div class="upload-title">Upload SBOM</div>
      <div class="upload-sub">Drop a CycloneDX SBOM or package.json here, or click to browse</div>
      <div class="file-tag" id="file-tag"></div>
      <input type="file" class="upload-input" id="file-input" accept=".json,application/json">
    </div>
    <button class="analyze-btn" id="analyze-btn" disabled>Analyze</button>
  </div>

  <!-- Conversation -->
  <div id="conversation">
    <div id="conv-stream"></div>
    <div id="typing-indicator" class="typing" style="display:none">
      <div class="typing-dot"></div>
      <div class="typing-dot"></div>
      <div class="typing-dot"></div>
    </div>
  </div>

  <!-- Report -->
  <div class="report" id="report"></div>

  <footer>SecureDep &middot; Supply Chain Risk Analysis</footer>
</div>

<script>
(function() {
  const dropZone = document.getElementById('drop-zone');
  const fileInput = document.getElementById('file-input');
  const fileTag = document.getElementById('file-tag');
  const analyzeBtn = document.getElementById('analyze-btn');
  const uploadSection = document.getElementById('upload-section');
  const conversation = document.getElementById('conversation');
  const convStream = document.getElementById('conv-stream');
  const typingInd = document.getElementById('typing-indicator');
  const reportEl = document.getElementById('report');

  let selectedFile = null;
  let finalReport = null;
  let currentSessionId = null;

  // ── File selection ──────────────────────
  dropZone.addEventListener('click', () => fileInput.click());
  dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('dragover'); });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
  dropZone.addEventListener('drop', e => {
    e.preventDefault();
    dropZone.classList.remove('dragover');
    if (e.dataTransfer.files.length) pickFile(e.dataTransfer.files[0]);
  });
  fileInput.addEventListener('change', () => { if (fileInput.files.length) pickFile(fileInput.files[0]); });

  function pickFile(f) {
    if (!f.name.endsWith('.json')) return alert('Please select a JSON file.');
    selectedFile = f;
    fileTag.textContent = f.name;
    dropZone.classList.add('has-file');
    analyzeBtn.disabled = false;
  }

  // ── Analyze ─────────────────────────────
  analyzeBtn.addEventListener('click', go);

  async function go() {
    if (!selectedFile) return;
    analyzeBtn.disabled = true;
    const form = new FormData();
    form.append('sbom', selectedFile);
    let sid;
    try {
      const r = await fetch('/api/analyze', { method: 'POST', body: form });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || 'Upload failed');
      sid = d.sessionId;
    } catch (e) {
      alert('Upload failed: ' + e.message);
      analyzeBtn.disabled = false;
      return;
    }
    currentSessionId = sid;
    uploadSection.style.display = 'none';
    conversation.classList.add('active');
    showTyping();
    listen(sid);
  }

  // helpers
  function showTyping() { typingInd.style.display = ''; }
  function hideTyping() { typingInd.style.display = 'none'; }

  function scrollDown() {
    window.scrollTo({ top: document.body.scrollHeight, behavior: 'smooth' });
  }

  function md(s) {
    return s.replace(/\\*\\*(.+?)\\*\\*/g, '<strong>$1</strong>').replace(/\`([^\`]+)\`/g, '<code style="font-family:Source Code Pro,monospace;font-size:0.9em;background:rgba(0,0,0,0.04);padding:0.1em 0.3em;border-radius:3px">$1</code>');
  }

  function esc(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

  function addEl(html) {
    const d = document.createElement('div');
    d.innerHTML = html;
    const el = d.firstElementChild;
    convStream.appendChild(el);
    scrollDown();
    return el;
  }

  // ── SSE ─────────────────────────────────
  let dlBox = null;
  let dlLog = null;
  let dlBar = null;
  let dlCount = null;
  let scanFlagsEl = null;
  const thinkingEls = {};
  const outputEls = {};

  function listen(sid) {
    const es = new EventSource('/api/stream/' + sid);

    es.addEventListener('step', e => {
      const d = JSON.parse(e.data);
      handleStep(d);
    });

    es.addEventListener('log', e => {
      const d = JSON.parse(e.data);
      hideTyping();
      const cls = d.type === 'danger' ? ' danger-msg' : d.type === 'warn' ? ' warn-msg' : '';
      addEl('<div class="msg"><div class="agent-msg' + cls + '">' + md(esc(d.message)) + '</div></div>');
      showTyping();
    });

    es.addEventListener('download_progress', e => {
      const d = JSON.parse(e.data);
      handleDownload(d);
    });

    es.addEventListener('scan_result', e => {
      const d = JSON.parse(e.data);
      handleScanResult(d);
    });

    es.addEventListener('thinking', e => {
      const d = JSON.parse(e.data);
      handleThinking(d);
    });

    es.addEventListener('output', e => {
      const d = JSON.parse(e.data);
      handleOutput(d);
    });

    es.addEventListener('package_result', e => {
      const d = JSON.parse(e.data);
      handleVerdict(d);
    });

    es.addEventListener('complete', e => {
      const d = JSON.parse(e.data);
      finalReport = d.report;
      hideTyping();
      renderReport(d.report, !!d.htmlReportReady);
    });

    es.addEventListener('error', e => {
      try {
        const d = JSON.parse(e.data);
        hideTyping();
        addEl('<div class="msg"><div class="agent-msg warn-msg">' + esc(d.message) + '</div></div>');
        showTyping();
      } catch {}
    });

    es.addEventListener('done', () => es.close());
    es.onerror = () => { es.close(); hideTyping(); };
  }

  // ── Step chips ──────────────────────────
  const chips = {};
  function handleStep(d) {
    let chip = chips[d.phase];
    if (!chip) {
      hideTyping();
      chip = addEl(
        '<div class="msg"><div class="status-chip running">' +
          '<span class="chip-dot pulsing"></span>' +
          '<span class="chip-text"></span>' +
        '</div></div>'
      ).querySelector('.status-chip');
      chips[d.phase] = chip;
      showTyping();
    }
    chip.querySelector('.chip-text').textContent = d.message;
    if (d.status === 'done') {
      chip.className = 'status-chip done';
      chip.querySelector('.chip-dot').classList.remove('pulsing');
    }
  }

  // ── Download progress ───────────────────
  function handleDownload(d) {
    if (!dlBox) {
      hideTyping();
      const el = addEl(
        '<div class="msg"><div class="dl-progress">' +
          '<div class="dl-bar-wrap">' +
            '<div class="dl-bar-track"><div class="dl-bar-fill" id="dlbar"></div></div>' +
            '<div class="dl-count" id="dlcount">0/' + d.total + '</div>' +
          '</div>' +
          '<div class="dl-log" id="dllog"></div>' +
        '</div></div>'
      );
      dlBox = el;
      dlBar = document.getElementById('dlbar');
      dlCount = document.getElementById('dlcount');
      dlLog = document.getElementById('dllog');
      showTyping();
    }
    const pct = Math.round((d.done / d.total) * 100);
    dlBar.style.width = pct + '%';
    if (d.done === d.total) dlBar.classList.add('complete');
    dlCount.textContent = d.done + '/' + d.total;

    const line = document.createElement('div');
    line.className = 'dl-log-line ' + (d.ok ? 'ok' : 'fail');
    line.textContent = d.name + '@' + d.version;
    dlLog.appendChild(line);
    dlLog.scrollTop = dlLog.scrollHeight;
  }

  // ── Scan results ────────────────────────
  function handleScanResult(d) {
    if (!scanFlagsEl) {
      hideTyping();
      const el = addEl(
        '<div class="msg"><div class="agent-msg">Flagged packages:<div class="scan-flags" id="scan-flags"></div></div></div>'
      );
      scanFlagsEl = document.getElementById('scan-flags');
      showTyping();
    }
    const tag = document.createElement('span');
    tag.className = 'scan-flag';
    tag.textContent = d.name + '@' + d.version + ' (' + d.findings + ')';
    scanFlagsEl.appendChild(tag);
  }

  // ── AI Thinking ─────────────────────────
  function getThinkingEl(pkg, pass) {
    const key = pkg + ':' + pass;
    if (thinkingEls[key]) return thinkingEls[key];

    hideTyping();
    const el = addEl(
      '<div class="msg thinking-wrap"><div class="thinking-box" id="tb-' + key.replace(/[^a-z0-9]/gi,'_') + '">' +
        '<div class="thinking-header">' +
          '<svg class="thinking-caret" viewBox="0 0 16 16"><path d="M6 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>' +
          '<span class="thinking-label">Thinking — Pass ' + pass + '</span>' +
          '<span class="thinking-spinner"></span>' +
        '</div>' +
        '<div class="thinking-body"></div>' +
      '</div></div>'
    );
    const box = el.querySelector('.thinking-box');
    const body = box.querySelector('.thinking-body');
    box.querySelector('.thinking-header').addEventListener('click', () => box.classList.toggle('open'));
    showTyping();
    thinkingEls[key] = { box, body };
    return thinkingEls[key];
  }

  function handleThinking(d) {
    const t = getThinkingEl(d.package, d.pass);
    t.body.textContent += d.text;
    t.body.scrollTop = t.body.scrollHeight;
  }

  // ── AI Output ───────────────────────────
  function getOutputEl(pkg, pass) {
    const key = pkg + ':' + pass;
    if (outputEls[key]) return outputEls[key];

    // close thinking spinner for this pass
    const tkey = pkg + ':' + pass;
    if (thinkingEls[tkey]) {
      const sp = thinkingEls[tkey].box.querySelector('.thinking-spinner');
      if (sp) sp.remove();
    }

    hideTyping();
    const el = addEl(
      '<div class="msg"><div class="output-stream"></div></div>'
    );
    const body = el.querySelector('.output-stream');
    showTyping();
    outputEls[key] = body;
    return body;
  }

  function handleOutput(d) {
    const el = getOutputEl(d.package, d.pass);
    el.textContent += d.text;
    el.scrollTop = el.scrollHeight;
  }

  // ── Verdict cards ───────────────────────
  function handleVerdict(d) {
    hideTyping();
    const safe = d.verdict !== 'COMPROMISED';
    addEl(
      '<div class="msg"><div class="verdict-card ' + (safe ? 'safe' : 'compromised') + '">' +
        '<svg class="verdict-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
          (safe
            ? '<path d="M22 11.08V12a10 10 0 11-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>'
            : '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>'
          ) +
        '</svg>' +
        '<span class="verdict-name">' + esc(d.name) + '@' + esc(d.version) + '</span>' +
        '<span class="verdict-label">' + d.verdict + '</span>' +
      '</div></div>'
    );
    showTyping();
  }

  // ── Report ──────────────────────────────
  function renderReport(r, hasHtmlReport) {
    reportEl.classList.add('active');

    const dir = r.dependencies.filter(x => x.isDirect).length;
    const sp = r.totalDependencies > 0 ? Math.round((r.safeCount / r.totalDependencies) * 100) : 100;
    const dp = 100 - sp;

    let h = '<h2 style="font-size:18px;font-weight:700;margin-bottom:1rem;letter-spacing:-0.02em">' + esc(r.projectName) + ' — Results</h2>';

    h += '<div class="report-grid">';
    h += '<div class="rcard"><div class="rcard-n">' + r.totalDependencies + '</div><div class="rcard-l">Dependencies</div></div>';
    h += '<div class="rcard"><div class="rcard-n">' + dir + '</div><div class="rcard-l">Direct</div></div>';
    h += '<div class="rcard"><div class="rcard-n" style="color:var(--success)">' + r.safeCount + '</div><div class="rcard-l">Safe</div></div>';
    h += '<div class="rcard"><div class="rcard-n" style="color:' + (r.compromisedCount > 0 ? 'var(--danger)' : 'var(--success)') + '">' + r.compromisedCount + '</div><div class="rcard-l">Compromised</div></div>';
    h += '</div>';

    h += '<div class="rbar-wrap">';
    h += '<div class="rbar-label">Dependency Health</div>';
    h += '<div class="rbar"><div class="rbar-safe" style="width:' + sp + '%"></div><div class="rbar-danger" style="width:' + dp + '%"></div></div>';
    h += '<div class="rbar-legend"><span><span class="ldot" style="background:var(--success)"></span>Safe ' + sp + '%</span>';
    if (r.compromisedCount > 0) h += '<span><span class="ldot" style="background:var(--danger)"></span>Compromised ' + dp + '%</span>';
    h += '</div></div>';

    r.dependencies.forEach(function(dep) {
      const isC = dep.verdict === 'COMPROMISED';
      h += '<details class="dep-row' + (isC ? ' danger' : '') + '">';
      h += '<summary class="dep-sum">';
      h += '<span class="dn">' + esc(dep.name) + '</span>';
      h += '<span class="dv">' + esc(dep.version) + '</span>';
      h += '<span class="vb ' + (isC ? 'vb-danger' : 'vb-safe') + '">' + dep.verdict + '</span>';
      h += '</summary>';
      if (dep.triageReport) {
        const t = dep.triageReport;
        let det = '';
        if (t.malwareAnalysis && t.malwareAnalysis.summary) det += '<p style="margin-bottom:0.5rem">' + esc(t.malwareAnalysis.summary) + '</p>';
        if (t.verdictReason) det += '<p style="margin-bottom:0.5rem"><strong>Reason:</strong> ' + esc(t.verdictReason) + '</p>';
        if (t.recommendations && t.recommendations.length) {
          det += '<p style="font-weight:600;margin-bottom:0.2rem">Recommendations</p><ul style="padding-left:1.25rem">';
          t.recommendations.forEach(function(x) { det += '<li>' + esc(x) + '</li>'; });
          det += '</ul>';
        }
        if (det) h += '<div class="dep-det">' + det + '</div>';
      }
      h += '</details>';
    });

    h += '<div class="act-row">';
    h += '<button class="btn-dl" id="btn-dl-json">Download JSON</button>';
    if (hasHtmlReport) {
      h += '<button class="btn-dl" id="btn-view-html">View Full Report</button>';
    }
    h += '<button class="btn-new" id="btn-new-scan">New Scan</button>';
    h += '</div>';

    reportEl.innerHTML = h;

    document.getElementById('btn-dl-json').addEventListener('click', function() {
      const b = new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(b);
      a.download = (r.projectName || 'report') + '.json';
      a.click();
      URL.revokeObjectURL(a.href);
    });
    if (hasHtmlReport && currentSessionId) {
      document.getElementById('btn-view-html').addEventListener('click', function() {
        window.open('/api/report/' + currentSessionId, '_blank');
      });
    }
    document.getElementById('btn-new-scan').addEventListener('click', function() { location.reload(); });

    scrollDown();
  }
})();
</script>
</body>
</html>`;
}
