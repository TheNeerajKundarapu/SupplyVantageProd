import type { GoogleGenAI } from "@google/genai";
import { th } from "../ui/theme.js";
import { sectionHeader, status } from "../ui/output.js";
import {
  SYSTEM_PROMPT,
  REVIEW_SYSTEM_PROMPT,
  buildUserMessage,
  buildReviewMessage,
} from "./prompt.js";

function extractJson(text: string): string {
  let trimmed = text.trim();
  const codeBlock = trimmed.match(/^```(?:json)?\s*([\s\S]*?)```$/m);
  if (codeBlock) return codeBlock[1].trim();
  trimmed = trimmed.replace(/^```(?:json)?\s*/i, "").replace(/\s*```\s*$/, "");
  return trimmed.trim();
}

export type TriageChunkType = "thinking" | "output";
export type OnTriageChunk = (type: TriageChunkType, pass: number, text: string) => void;

interface StreamOpts {
  ai: GoogleGenAI;
  model: string;
  systemPrompt: string;
  userMessage: string;
  label: string;
  thinkingLabel: string;
  pass: number;
  onChunk?: OnTriageChunk;
}

async function streamGenerate(opts: StreamOpts): Promise<string> {
  const showThinking = process.env.SECUREDEP_SHOW_THINKING !== "false";
  const params = {
    model: opts.model,
    contents: opts.userMessage,
    config: {
      systemInstruction: opts.systemPrompt,
      temperature: 0.2,
      ...(process.env.SECUREDEP_THINKING !== "false" && {
        thinkingConfig: {
          includeThoughts: true,
          thinkingBudget: 8192,
        },
      }),
    },
  };

  const stream = await opts.ai.models.generateContentStream(params);

  let fullText = "";
  let inThinking = false;
  let inOutput = false;

  for await (const chunk of stream) {
    const parts = chunk.candidates?.[0]?.content?.parts;
    if (!parts) continue;

    for (const part of parts) {
      const p = part as { thought?: boolean; text?: string };
      if (!p.text) continue;

      if (p.thought) {
        opts.onChunk?.("thinking", opts.pass, p.text);
        if (showThinking) {
          if (!inThinking) {
            process.stderr.write(sectionHeader(opts.thinkingLabel));
            inThinking = true;
          }
          process.stderr.write(`${th.dimCyan}${p.text}${th.reset}`);
        }
      } else {
        opts.onChunk?.("output", opts.pass, p.text);
        if (!inOutput) {
          process.stderr.write(sectionHeader(opts.label));
          inOutput = true;
        }
        fullText += p.text;
        process.stderr.write(`${th.dim}${p.text}${th.reset}`);
      }
    }
  }

  if (inThinking || inOutput) process.stderr.write("\n");
  return fullText.trim();
}

function parseReport(raw: string, passName: string): object {
  if (!raw) throw new Error(`Empty model response in ${passName}`);
  const json = extractJson(raw);
  try {
    return JSON.parse(json) as object;
  } catch {
    throw new Error(
      `${passName} did not return valid JSON. Raw: ${json.slice(0, 200)}`,
    );
  }
}

export async function runTriage(
  ai: GoogleGenAI,
  findingsText: string,
  sourceFiles: string,
  model: string,
  projectTitle: string,
  onChunk?: OnTriageChunk,
): Promise<object> {
  // ── Pass 1: Analyze + validate + hunt ──────────────────────────
  status("▸", `Pass 1: Analyzing and validating findings`);

  const pass1Raw = await streamGenerate({
    ai,
    model,
    systemPrompt: SYSTEM_PROMPT,
    userMessage: buildUserMessage(projectTitle, findingsText, sourceFiles),
    label: "Pass 1 — Generating Report",
    thinkingLabel: "Pass 1 — Thinking",
    pass: 1,
    onChunk,
  });

  const draftReport = parseReport(pass1Raw, "Pass 1");

  // ── Pass 2: Self-review and correction ─────────────────────────
  status("▸", `Pass 2: Reviewing and verifying report`);

  const pass2Raw = await streamGenerate({
    ai,
    model,
    systemPrompt: REVIEW_SYSTEM_PROMPT,
    userMessage: buildReviewMessage(
      JSON.stringify(draftReport, null, 2),
      sourceFiles,
    ),
    label: "Pass 2 — Reviewing Report",
    thinkingLabel: "Pass 2 — Thinking",
    pass: 2,
    onChunk,
  });

  return parseReport(pass2Raw, "Pass 2");
}
