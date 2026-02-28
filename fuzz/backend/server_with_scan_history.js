
const express = require('express');
const cors = require('cors');
const { exec } = require('child_process');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = 5000;

app.use(cors());
app.use(express.json());

// Paths
const baseDir = path.resolve(__dirname, '../fuzz');
const toolsPath = path.join(baseDir, 'tools');
const wordlistsPath = path.join(baseDir, 'wordlists');
const scanHistoryFile = path.join(__dirname, 'scan_history.json');

const subfinderPath = path.join(toolsPath, 'subfinder.exe');
const gobusterPath = path.join(toolsPath, 'gobuster.exe');

// Load or initialize scan history
let scanHistory = [];
if (fs.existsSync(scanHistoryFile)) {
  scanHistory = JSON.parse(fs.readFileSync(scanHistoryFile));
}

// Save scan record to history
const saveScanHistory = (type, domain, count) => {
  const record = {
    tool: type,
    domain,
    results: count,
    time: new Date().toISOString()
  };
  scanHistory.push(record);
  fs.writeFileSync(scanHistoryFile, JSON.stringify(scanHistory, null, 2));
};

// Subfinder API
app.post('/api/subdomains', (req, res) => {
  const { domain } = req.body;
  if (!domain) return res.status(400).json({ error: 'Domain is required.' });

  const cmd = `"${subfinderPath}" -d ${domain} -silent`;
  console.log(`[Subfinder] Running: ${cmd}`);

  exec(cmd, (err, stdout, stderr) => {
    if (err) return res.status(500).json({ error: stderr || err.message });
    const results = stdout.split('\n').filter(Boolean);
    saveScanHistory('subfinder', domain, results.length);
    res.json({ subdomains: results });
  });
});

// Gobuster API
app.post('/api/fuzz', (req, res) => {
  const { domain, wordlist } = req.body;
  if (!domain) return res.status(400).json({ error: 'Domain is required.' });

  const wl = wordlist || 'common.txt';
  const wlPath = path.join(wordlistsPath, wl);
  if (!fs.existsSync(wlPath)) return res.status(404).json({ error: 'Wordlist not found.' });

  const cmd = `"${gobusterPath}" dir -u ${domain} -w "${wlPath}" -q -b 301`;
  console.log(`[Gobuster] Running: ${cmd}`);

  exec(cmd, (err, stdout, stderr) => {
    if (err) return res.status(500).json({ error: stderr || err.message });
    const results = stdout.split('\n').filter(Boolean);
    saveScanHistory('gobuster', domain, results.length);
    res.json({ results });
  });
});

// List available wordlists
app.get('/api/wordlists', (req, res) => {
  fs.readdir(wordlistsPath, (err, files) => {
    if (err) return res.status(500).json({ error: 'Cannot read wordlist directory.' });
    const txtFiles = files.filter(f => f.endsWith('.txt'));
    res.json({ wordlists: txtFiles });
  });
});

// Get scan history
app.get('/api/scan-history', (req, res) => {
  res.json({ history: scanHistory });
});

app.listen(PORT, () => {
  console.log(`🚀 Server running at http://localhost:${PORT}`);
});
