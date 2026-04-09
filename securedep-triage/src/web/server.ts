import "dotenv/config";
import express from "express";
import multer from "multer";
import { createServer } from "http";
import { randomUUID } from "crypto";
import { mkdirSync, unlinkSync, copyFileSync } from "fs";
import { join, resolve, dirname } from "path";
import { tmpdir } from "os";

import type { AppConfig } from "../config.js";
import { runWebPipeline, type SseEvent, type EmitFn } from "./pipeline.js";
import { getFrontendHtml } from "./html.js";

const PORT = parseInt(process.env.PORT ?? "3000", 10);
const UPLOAD_DIR = join(tmpdir(), "securedep-uploads");

const sessions = new Map<
  string,
  { clients: Set<express.Response>; events: SseEvent[]; done: boolean; htmlReport?: string }
>();

function getConfig(): Omit<AppConfig, "sbomPath"> {
  return {
    skipScan: process.env.SKIP_SCAN === "true" || false,
    scanOnly: false,
    scanTarget: ".",
    scanRules: process.env.SCAN_RULES ?? "rulesets",
    resultsPath: ".securedep/results.json",
    outputPath: ".securedep/supply-chain-risk-report.json",
    apiKey: process.env.GEMINI_API_KEY,
    model: process.env.GEMINI_MODEL ?? "gemini-2.5-flash",
    projectTitle: undefined,
  };
}

const app = express();

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.header("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") {
    res.sendStatus(200);
  } else {
    next();
  }
});

const upload = multer({ dest: UPLOAD_DIR });
mkdirSync(UPLOAD_DIR, { recursive: true });

app.get("/", (_req, res) => {
  res.setHeader("Content-Type", "text/html");
  res.send(getFrontendHtml());
});

app.post("/api/analyze", upload.single("sbom"), (req, res) => {
  const file = req.file;
  if (!file) {
    res.status(400).json({ error: "No file uploaded" });
    return;
  }

  // Copy the upload into .securedep/uploads/ inside the project so that
  // relative paths embedded in the SBOM (e.g. cdx:npm:resolvedPath) still
  // resolve correctly against the project tree.
  const sessionId = randomUUID();
  const localDir = resolve(process.cwd(), ".securedep", "uploads", sessionId);
  mkdirSync(localDir, { recursive: true });
  const originalName = file.originalname && file.originalname.endsWith(".json") ? file.originalname : "sbom.json";
  const localPath = join(localDir, originalName);
  copyFileSync(file.path, localPath);
  try { unlinkSync(file.path); } catch {}

  const session: { clients: Set<express.Response>; events: SseEvent[]; done: boolean; htmlReport?: string } = {
    clients: new Set<express.Response>(), events: [] as SseEvent[], done: false,
  };
  sessions.set(sessionId, session);

  const cfg: AppConfig = { ...getConfig(), sbomPath: localPath };

  const emit: EmitFn = (ev) => {
    session.events.push(ev);
    for (const client of session.clients) {
      client.write(`event: ${ev.event}\ndata: ${JSON.stringify(ev.data)}\n\n`);
    }
    if (ev.event === "complete") {
      session.done = true;
      for (const client of session.clients) {
        client.write(`event: done\ndata: {}\n\n`);
      }
    }
  };

  runWebPipeline(localPath, cfg, emit).then((html) => {
    if (html) session.htmlReport = html;
  }).finally(() => {
    try { unlinkSync(localPath); } catch {}
    if (!session.done) {
      session.done = true;
      for (const client of session.clients) {
        client.write(`event: done\ndata: {}\n\n`);
      }
    }
    setTimeout(() => sessions.delete(sessionId), 5 * 60 * 1000);
  });

  res.json({ sessionId });
});

app.get("/api/stream/:id", (req, res) => {
  const session = sessions.get(req.params.id);
  if (!session) {
    res.status(404).json({ error: "Session not found" });
    return;
  }

  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders();

  for (const ev of session.events) {
    res.write(`event: ${ev.event}\ndata: ${JSON.stringify(ev.data)}\n\n`);
  }

  if (session.done) {
    res.write(`event: done\ndata: {}\n\n`);
    res.end();
    return;
  }

  session.clients.add(res);
  req.on("close", () => {
    session.clients.delete(res);
  });
});

app.get("/api/report/:id", (req, res) => {
  const session = sessions.get(req.params.id);
  if (!session?.htmlReport) {
    res.status(404).json({ error: "Report not found" });
    return;
  }
  res.setHeader("Content-Type", "text/html");
  res.send(session.htmlReport);
});

const server = createServer(app);
server.listen(PORT, () => {
  console.log(`\n  SecureDep Web UI → http://localhost:${PORT}\n`);
});
