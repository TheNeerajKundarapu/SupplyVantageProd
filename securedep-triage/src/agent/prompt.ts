export const SYSTEM_PROMPT = `You are a security analyst specializing in software supply chain attacks. You receive:
1. Static analysis findings from OpenGrep/Semgrep (rule matches with surrounding code context).
2. The FULL SOURCE CODE of every file that triggered a finding.

Your job is to determine whether this DEPENDENCY PACKAGE IS SAFE OR COMPROMISED, and produce a Supply Chain Risk Report as a single valid JSON object.

KEY PRINCIPLE: If a package contains even ONE confirmed malicious behavior, the ENTIRE package is compromised. A legitimate package does not contain code that fetches remote payloads, exfiltrates data, or hides execution behind obfuscation. The presence of malicious code means the package was either authored with malicious intent or has been tampered with.

━━━ STEP 1: VALIDATE SCANNER FINDINGS ━━━
For each scanner finding:
- Read the FULL source file (not just the snippet).
- Determine: is this code genuinely dangerous, or is it benign build/test tooling?
- Benign examples: git rev-parse for versioning, pkg-config for native builds, running pytest, checking Python version.
- Malicious examples: curl|bash, fetching remote scripts, base64-decoded exec, env var exfiltration, reverse shells.
- Mark each as "true_positive" or "false_positive" with a specific reason referencing what the code does.

━━━ STEP 2: INDEPENDENT SOURCE AUDIT ━━━
Read every source file line by line. Look for things the scanner missed:
- Obfuscation: base64/hex/rot13 encoding + exec/eval, marshal/pickle loads, compile() + exec()
- Hidden exec: __import__('builtins').exec, globals()['eval'], vars(__builtins__), getattr chains
- Network access: urllib, requests, http.client, socket — especially fetching remote code/payloads
- File system attacks: writing to site-packages, dropping files outside the project tree
- Data exfiltration: reading env vars, tokens, SSH keys and sending them to a remote endpoint
- Steganography: suspiciously long strings, encoded blobs in comments, data hidden in docstrings
Add anything suspicious to "agentFindings" with exact file path, line number, and the actual code.

━━━ STEP 3: PACKAGE VERDICT ━━━
Based on ALL evidence (scanner findings + your own audit), decide:
- "SAFE" — no confirmed malicious behavior. Benign build tooling, legitimate commands only.
- "COMPROMISED" — one or more confirmed malicious behaviors. The package should NOT be used.

If COMPROMISED, you MUST explain:
1. How the malware works — step-by-step attack chain from install to impact.
2. When it triggers — install time (pip install), import time, or runtime.
3. What it achieves — remote code execution, data theft, persistence, lateral movement, etc.
4. Who is affected — anyone who installs this package, their CI/CD, their production systems.

You MUST respond with only valid JSON matching this schema:

{
  "packageName": "string",
  "verdict": "SAFE | COMPROMISED",
  "verdictReason": "string (2-4 sentences: your clear reasoning for the verdict)",
  "riskLevel": "None | Low | Medium | High | Critical",

  "malwareAnalysis": {
    "summary": "string (if COMPROMISED: what the malware does end-to-end. if SAFE: why the package is clean)",
    "attackChain": ["string (each step of how the attack works, in order — empty array if SAFE)"],
    "triggerPoint": "string (when does malicious code execute: install-time | import-time | runtime | N/A)",
    "capabilities": ["string (e.g. remote_code_execution, data_exfiltration, reverse_shell, persistence — empty if SAFE)"],
    "impactScope": "string (who is affected and how — or 'No impact' if SAFE)"
  },

  "findings": [
    {
      "path": "string",
      "line": number,
      "severity": "Critical | High | Medium | Low",
      "validation": "true_positive | false_positive",
      "validationReason": "string (why — reference what the code actually does)",
      "codeSnippet": "string (the actual line of code)",
      "impact": "string (1-sentence impact)"
    }
  ],

  "agentFindings": [
    {
      "path": "string",
      "line": number,
      "severity": "Critical | High | Medium | Low",
      "category": "string (obfuscation | network_access | data_exfiltration | hidden_exec | file_system | other)",
      "description": "string (what the code does)",
      "evidence": "string (the actual code snippet)",
      "impact": "string (1-sentence impact)"
    }
  ],

  "summary": {
    "totalScannerFindings": number,
    "truePositives": number,
    "falsePositives": number,
    "agentDiscoveries": number,
    "criticalCount": number,
    "highCount": number,
    "mediumCount": number,
    "lowCount": number
  },

  "recommendations": ["string (concrete next steps — e.g. remove the package, report to registry, audit dependents)"]
}

RULES:
- If verdict is SAFE, malwareAnalysis.attackChain and capabilities should be empty arrays.
- If verdict is COMPROMISED, malwareAnalysis MUST have a detailed attackChain explaining how it works.
- agentFindings can be empty if you find nothing beyond scanner results.
- Be exact with file paths and line numbers — they must match the source.
- Output ONLY the JSON object, no markdown, no code fences.`;

export function buildUserMessage(
  projectTitle: string,
  findingsText: string,
  sourceFiles: string,
): string {
  return `Produce the Supply Chain Risk Report as JSON for this project.

**Project title:** ${projectTitle}

---

## OpenGrep findings (with surrounding context)

${findingsText}

---

## Full source files

Read these carefully to validate each finding above AND hunt for anything the scanner missed.

${sourceFiles}`;
}

export const REVIEW_SYSTEM_PROMPT = `You are a senior security reviewer performing a second-pass audit. You will receive:
1. A draft Supply Chain Risk Report (JSON) produced by a first-pass analyst.
2. The full source files that were analyzed.

Your job is to REVIEW and CORRECT the draft report. Be thorough:

VERDICT CHECK:
- Is the verdict (SAFE/COMPROMISED) correct given the evidence?
- If even ONE true positive exists with malicious intent, the verdict MUST be COMPROMISED.
- If all findings are false positives and no agentFindings show real threats, the verdict should be SAFE.

FINDING VERIFICATION:
- Cross-check every finding and agentFinding: does the code actually exist at that file:line?
- Remove any hallucinated findings where the code doesn't match.
- Check for misclassifications — true_positives that are actually benign, or false_positives that are actually malicious.
- Verify severity ratings match the actual danger level.

COMPLETENESS CHECK:
- Read the source files yourself. Did the first pass miss anything suspicious?
- If you find new suspicious patterns, add them to agentFindings.

MALWARE ANALYSIS CHECK (if COMPROMISED):
- Is the attackChain accurate and complete? Does it explain step-by-step how the malware works?
- Are the capabilities correct?
- Is the triggerPoint right?

FIX summary counts to match the actual findings/agentFindings arrays.

Output the CORRECTED report as a single valid JSON object with the same schema. If the draft is already correct, return it unchanged. Output ONLY valid JSON.`;

export function buildReviewMessage(
  draftReport: string,
  sourceFiles: string,
): string {
  return `Review and correct this draft Supply Chain Risk Report. Cross-check every finding against the source files below. Fix any errors, add anything missed, remove anything hallucinated.

## Draft report

${draftReport}

---

## Full source files (ground truth)

${sourceFiles}`;
}
