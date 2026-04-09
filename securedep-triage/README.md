<p align="center">
  <h1 align="center">SecureDep</h1>
  <p align="center">
    <strong>AI-powered supply chain security agent that detects malicious code in open-source dependencies</strong>
  </p>
  <p align="center">
    <a href="#quick-start">Quick Start</a> · <a href="#how-the-agent-works">Architecture</a> · <a href="#agent-traversal--step-by-step">Agent Flow</a> · <a href="#benchmarking">Benchmarks</a> · <a href="#collaborators">Collaborators</a> · <a href="#presentation--demo">Presentation & Demo</a>
  </p>
  <p align="center">
    <img src="https://img.shields.io/badge/ecosystems-JS%20%7C%20Python%20%7C%20Go%20%7C%20Ruby-blue" alt="Ecosystems">
    <img src="https://img.shields.io/badge/accuracy-97.5%25-brightgreen" alt="Accuracy">
    <img src="https://img.shields.io/badge/recall-100%25-brightgreen" alt="Recall">
    <img src="https://img.shields.io/badge/test%20cases-40-purple" alt="Test Cases">
  </p>
</p>

---

## Collaborators

| Collaborator |
|--------------|
| [@akash1212-crypto](https://github.com/akash1212-crypto) |
| [@nived-cdx](https://github.com/nived-cdx) |
| [@neerajkundarapu-secaus](https://github.com/neerajkundarapu-secaus) |

---

## What It Does

SecureDep is an **agentic AI system** that autonomously detects compromised packages in your dependency tree. It combines static analysis ([OpenGrep](https://github.com/opengrep/opengrep)) with a 2-pass AI reasoning pipeline ([Gemini](https://ai.google.dev/)) to produce verdicts with full attack chain breakdowns.

| Mode | Input | Output |
|------|-------|--------|
| **Single-package** | A dependency directory | Risk report (JSON + HTML) |
| **SBOM** | CycloneDX SBOM file | Multi-package dashboard |

> **Warning:** Do not run the example malicious packages in production. They exist solely for testing.

---

## Quick Start

### 1. Prerequisites

| Tool | Version | Install |
|------|---------|---------|
| **Node.js** | >= 18 | [nodejs.org](https://nodejs.org/) |
| **OpenGrep** | latest | `brew install opengrep` (macOS) or [opengrep/opengrep](https://github.com/opengrep/opengrep) |
| **Gemini API Key** | — | [aistudio.google.com](https://aistudio.google.com/app/apikey) |

### 2. Clone & Install

```bash
git clone https://github.com/<your-org>/SecureDep.git
cd SecureDep
npm install
```

### 3. Configure API Key

```bash
export GEMINI_API_KEY=your-api-key
```

Or create a `.env` file in the project root:

```env
GEMINI_API_KEY=your-api-key
```

### 4. Run

```bash
# Scan + AI triage on a single package
npm run triage -- examples/npm-modules/compromised-pkg

# SBOM mode — analyze entire dependency tree
npm run triage -- --sbom examples/sample-project/sbom.json

# Scan only (no AI triage, just OpenGrep)
npm run scan -- examples/npm-modules/compromised-pkg
```

Reports are written to `.securedep/` in the working directory (JSON + HTML).

### 5. Run Tests & Benchmarks

```bash
# Automation test suite (34 end-to-end tests)
npm test

# Accuracy benchmark across all ecosystems
npm run benchmark

# Performance load test (requires Locust)
pip install -r Performance/requirements.txt
npm run perf
```

---

## How the Agent Works

```mermaid
graph LR
    A[/"Package Source<br/>or SBOM"/] --> B["OpenGrep<br/>Static Analysis"]
    B --> C["Pass 1<br/>Security Analyst"]
    C --> D["Pass 2<br/>Senior Reviewer"]
    D --> E[/"Risk Report<br/>(JSON + HTML)"/]
```

The agent orchestrates a complete analysis pipeline:

1. **Triggers OpenGrep** — runs detection rules against the package source
2. **Reviews findings** — reads the full source, validates each scanner hit as true/false positive
3. **Hunts independently** — audits source line-by-line for threats the scanner missed
4. **Self-reviews** — a second pass cross-checks the draft, removes hallucinations, corrects severity
5. **Delivers verdict** — SAFE or COMPROMISED with evidence, attack chain, and recommendations

---

## Agent Traversal — Step by Step

This is exactly how the agent reasons through a package, from raw source code to final verdict.

### Single-Package Flow

```mermaid
flowchart TD
    A([Start]) --> B[Load OpenGrep rules]
    B --> C[Scan all source files]
    C --> D{Findings?}
    D -- No --> E([SAFE — no suspicious patterns])
    D -- Yes --> F[Read full source code of<br/>every flagged file]
    F --> G[Build findings summary +<br/>source dump for agent]

    G --> H["<b>Pass 1 — Security Analyst</b>"]
    H --> H1[Validate each scanner finding]
    H1 --> H2[Independent line-by-line audit]
    H2 --> H3[Build attack chain]
    H3 --> H4[Produce draft report]

    H4 --> I["<b>Pass 2 — Senior Reviewer</b>"]
    I --> I1[Cross-check every finding<br/>against source code]
    I1 --> I2[Remove hallucinated findings]
    I2 --> I3[Correct severity ratings]
    I3 --> I4[Lock final verdict]

    I4 --> J[Write JSON report]
    J --> K[Generate HTML report]
    K --> L([Done])

    style E fill:#238636,color:#fff
    style H fill:#1f6feb,color:#fff
    style I fill:#8957e5,color:#fff
    style L fill:#238636,color:#fff
```

### SBOM Mode Flow

```mermaid
flowchart TD
    A([CycloneDX SBOM]) --> B[Parse components]
    B --> C["Download each to sandbox<br/>(npm pack — no install scripts)"]
    C --> D[Scan each package<br/>with OpenGrep]
    D --> E{Findings?}
    E -- Clean --> F[Auto-mark SAFE]
    E -- Flagged --> G["AI Triage<br/>(2-pass per package)"]
    F --> H[Aggregate results]
    G --> H
    H --> I[Sort: compromised → direct → alpha]
    I --> J([SBOM Dashboard — HTML])

    style F fill:#238636,color:#fff
    style G fill:#1f6feb,color:#fff
    style J fill:#238636,color:#fff
```

### Why Two Passes?

LLMs hallucinate. A single-pass agent might invent findings that don't exist in source code, or miss patterns because it focused too narrowly on scanner results.

```mermaid
graph LR
    subgraph "Pass 1 — Analyst"
        P1A[Scanner findings<br/>+ full source code]
        P1B[Validate each hit<br/>TP vs FP]
        P1C[Hunt for hidden threats<br/>obfuscation · exfil · shells]
        P1D[Draft report + attack chain]
        P1A --> P1B --> P1C --> P1D
    end

    subgraph "Pass 2 — Reviewer"
        P2A[Draft report<br/>+ source code]
        P2B["Cross-check: does code<br/>at file:line match?"]
        P2C[Remove hallucinations<br/>fix severity]
        P2D[Final locked verdict]
        P2A --> P2B --> P2C --> P2D
    end

    P1D --> P2A
```

| Pass | Role | Purpose |
|------|------|---------|
| **Pass 1** | Security Analyst | Catch what rules miss — obfuscated payloads, dynamic execution, novel techniques |
| **Pass 2** | Senior Reviewer | Eliminate false positives, ensure every reported line actually exists in source |

---

## Verdicts

| Verdict | Meaning |
|---------|---------|
| **SAFE** | No confirmed malicious behavior. Only benign build/test tooling. |
| **COMPROMISED** | Confirmed malicious behavior. Full attack chain, capabilities, and impact scope provided. |

---

## Ecosystem Coverage

| Ecosystem | Benchmark | Key Detection Patterns |
|-----------|-----------|----------------------|
| **JavaScript / npm** | 10 cases | postinstall hooks, exfiltration, hex obfuscation, fetch→eval, dynamic child_process |
| **Python / PyPI** | 10 cases | setup.py exec, base64+exec, env exfil, compile+exec, obfuscated eval |
| **Go** | 10 cases | base64→exec.Command, download→chmod→exec, credential exfiltration |
| **Ruby / RubyGems** | 10 cases | install hooks, base64→eval, ENV serialization, system() in extconf.rb |

### Benchmark Results

```
  Overall     97.5% accuracy · 95.2% precision · 100% recall · 97.6% F1

  Go          100% accuracy · 100% precision · 100% recall
  JavaScript  100% accuracy · 100% precision · 100% recall
  Ruby        100% accuracy · 100% precision · 100% recall
  Python       90% accuracy ·  83% precision · 100% recall
```

Each ecosystem includes both **malicious** and **benign** test cases to validate the agent correctly separates real threats from legitimate build patterns.

---

## Detection Rules

OpenGrep rules organized by threat category:

| Category | Examples |
|----------|---------|
| **Dynamic code execution** | `eval()`, `exec()`, `system()`, `exec.Command()`, `compile()` |
| **Obfuscation** | Base64/hex encoding → exec, string reconstruction, indirect eval |
| **Data exfiltration** | Env var harvesting, credential theft, HTTP POST beacons |
| **Install hooks** | npm `postinstall`, RubyGems extensions, Python `setup.py` |
| **Download & execute** | Fetch binary → chmod +x → run, curl\|bash pipes |
| **Dynamic dispatch** | `require("child_process")[var](...)`, `globals()['eval'](...)` |
| **Persistence** | Cron jobs, DLL hijacking, command overwriting |

---

## CLI Reference

### Flags

| Flag | Mode | Effect |
|------|------|--------|
| *(positional)* | Single-pkg | Target directory to scan |
| `--sbom <path>` | SBOM | Path to CycloneDX SBOM JSON |
| `--scan-only` | Single-pkg | Run OpenGrep scan, skip AI triage |
| `--skip-scan` | Single-pkg | Skip scanning, triage existing results |

### Environment Variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `GEMINI_API_KEY` | *(required)* | API key for the AI agent |
| `SCAN_RULES` | `rulesets` | Path to rulesets directory |
| `RESULTS_PATH` | `.securedep/results.json` | Override scan output path |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Model used by the agent |
| `PROJECT_TITLE` | *(inferred)* | Title shown in the report |

---

## Performance Testing

Locust-based load tests measure throughput and latency of the OpenGrep scanning pipeline under concurrent load.

```bash
pip install -r Performance/requirements.txt

# Headless (4 users, ramp 2/s, 60s)
npm run perf

# Web UI at http://localhost:8089
npm run perf:ui
```

![Performance Test Results](Performance/perf-test.png)

---

## Automation Testing

34 end-to-end tests across 7 suites validate every stage of the pipeline:

| Suite | Tests | Validates |
|-------|-------|-----------|
| Config Parsing | 5 | CLI flags, env vars, defaults |
| Scanner Rule Resolution | 3 | Directory/file handling, errors |
| OpenGrep Scan Execution | 3 | Malicious + benign scanning |
| Findings Parsing | 5 | JSON loading, summary building |
| SBOM Parsing | 4 | CycloneDX validation, extraction |
| HTML Report Generation | 3 | Both verdicts, XSS escaping |
| Multi-Ecosystem Coverage | 11 | All 4 ecosystems, cross-scanning |

```bash
npm test
```

![Automation Test Results](Automation/automation-test.png)

---

## Project Layout

```
├── src/                       # Application source
│   ├── index.ts               # Entry point
│   ├── config.ts              # CLI flags & env config
│   ├── types.ts               # Shared types
│   ├── scanner/opengrep.ts    # OpenGrep runner
│   ├── parser/findings.ts     # Scan result parser
│   ├── agent/
│   │   ├── triage.ts          # 2-pass AI triage
│   │   └── prompt.ts          # System prompts
│   ├── sbom/
│   │   ├── parser.ts          # CycloneDX parser
│   │   ├── downloader.ts      # Package downloader
│   │   └── orchestrator.ts    # SBOM pipeline
│   ├── report/
│   │   ├── html.ts            # Single-pkg report
│   │   └── sbom-html.ts       # SBOM dashboard
│   └── ui/                    # Terminal helpers
│
├── rulesets/                   # OpenGrep detection rules
├── benchmark/                  # Accuracy benchmark
│   ├── corpus/{js,py,go,rb}/  # Malicious + benign test packages
│   └── ground-truth.json
├── Performance/                # Locust load tests
├── Automation/                 # E2E test suite
├── examples/                   # Demo packages & SBOM
│   ├── npm-modules/
│   └── sample-project/
└── presentation-artifacts/     # Slides & presentation materials
```

---

## Presentation & Demo

| Resource | Link |
|----------|------|
| **Presentation (MOV)** | [presentation.mov](demo/presentation.mov) |
| **PPT** | [Secure Dep.pdf](presentation-artifacts/Secure%20Dep.pdf) |
| **Demo (Confluence)** | [Confluence](https://coindcx.atlassian.net/wiki/x/8oAp_/) |

Project slides and architecture diagrams are in the [`presentation-artifacts/`](presentation-artifacts/) folder.

---

## Benchmarking

```bash
# All ecosystems
npm run benchmark

# Single ecosystem
npm run benchmark:js
npm run benchmark:py
npm run benchmark:go
npm run benchmark:ruby
```
