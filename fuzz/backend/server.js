
const express = require('express');
const cors = require('cors');
const { exec, spawn } = require('child_process');
const path = require('path');
const fs = require('fs');
const axios = require('axios');
const semver = require('semver');

const multer = require('multer');
const csv = require('csv-parser');

const app = express();
const PORT = 5000;

app.use(cors());
app.use(express.json());

const upload = multer({ storage: multer.memoryStorage() });

const baseDir = path.resolve(__dirname, '../');
const toolsPath = path.join(baseDir, 'tools');
const wordlistsPath = path.join(baseDir, 'wordlists');
const scanHistoryFile = path.join(__dirname, 'scan_history.json');
const vulnCatalogFile = path.join(__dirname, 'vulnerability_catalog.json');
const csvCatalogFile = path.resolve(__dirname, '../../project/sbom_vulnerability_data.csv');

const subfinderPath = path.join(toolsPath, 'subfinder');
const gobusterPath = path.join(toolsPath, 'gobuster');
const katanaPath = path.join(toolsPath, 'katana');

let scanHistory = [];
if (fs.existsSync(scanHistoryFile)) {
  scanHistory = JSON.parse(fs.readFileSync(scanHistoryFile));
}

let vulnCatalog = [];
if (fs.existsSync(vulnCatalogFile)) {
  vulnCatalog = JSON.parse(fs.readFileSync(vulnCatalogFile));
}

// Load CSV Catalog and merge
if (fs.existsSync(csvCatalogFile)) {
    fs.createReadStream(csvCatalogFile)
      .pipe(csv())
      .on('data', (row) => {
          // Row format: Dependency Name,Detected Version,Associated CVE ID,CVSS Score & Severity,Recommended Safe / Stable Patch Version
          // We can add this to vulnCatalog if it's not already there
          // For simplicity, we'll treat these as single vulnerable versions
          
          const name = row['Dependency Name'];
          const version = row['Detected Version'];
          const cve = row['Associated CVE ID'];
          const severityRaw = row['CVSS Score & Severity'] || '';
          const recommended = row['Recommended Safe / Stable Patch Version'];

          // Parse severity "7.5 High"
          const scoreMatch = severityRaw.match(/([\d\.]+)/);
          const score = scoreMatch ? parseFloat(scoreMatch[1]) : 0;
          const severity = severityRaw.replace(/[\d\.\s]/g, '') || 'Unknown';

          // Check for existing entry to avoid duplicates
          const existing = vulnCatalog.find(v => v.name === name && v.cve === cve);
          if (existing) {
              // If exists, check if version is already in vulnerable_versions
              if (!existing.vulnerable_versions.includes(version)) {
                  existing.vulnerable_versions.push(version);
              }
          } else {
              vulnCatalog.push({
                  name,
                  vulnerable_versions: [version], // Exact match for CSV entries
                  cve,
                  cvss: score,
                  severity,
                  recommended_version: recommended
              });
          }
      })
      .on('end', () => {
          console.log('CSV Vulnerability Data loaded.');
      });
}

const saveScanHistory = (type, domain, count, dataArray) => {
  const record = {
    tool: type,
    domain,
    results: count,
    data: dataArray || [],
    time: new Date().toISOString()
  };
  scanHistory.push(record);
  fs.writeFileSync(scanHistoryFile, JSON.stringify(scanHistory, null, 2));
};

// --- SBOM Scanning Logic ---

const getRawUrl = (repoUrl, file = 'package.json') => {
  // Convert https://github.com/user/repo to https://raw.githubusercontent.com/user/repo/main/package.json
  // Handles .git extension, trailing slashes, etc.
  let cleanUrl = repoUrl.replace(/\.git$/, '').replace(/\/$/, '');
  
  // Support direct file links (blob)
  if (cleanUrl.includes('github.com') && cleanUrl.includes('/blob/')) {
    return cleanUrl.replace('github.com', 'raw.githubusercontent.com').replace('/blob/', '/');
  }
  
  if (cleanUrl.includes('github.com')) {
    const parts = cleanUrl.split('github.com/');
    if (parts.length === 2) {
      return `https://raw.githubusercontent.com/${parts[1]}/main/${file}`;
    }
  }
  return null;
};

const parseDependencies = (content, filename) => {
    const lowerFilename = filename.toLowerCase();
    let dependencies = {};

    if (lowerFilename.endsWith('.json') || lowerFilename.endsWith('lock')) {
        try {
            const json = typeof content === 'string' ? JSON.parse(content) : content;
            if (json.dependencies || json.devDependencies) {
                dependencies = { ...json.dependencies, ...json.devDependencies };
            } else {
                const isFlatObject = Object.values(json).every(v => typeof v === 'string');
                if (isFlatObject) {
                     dependencies = json;
                }
            }
        } catch (e) {
            console.error('JSON parse error:', e);
        }
    } 
    
    if (Object.keys(dependencies).length === 0 && (lowerFilename.endsWith('.txt') || lowerFilename === 'pipfile')) {
        const lines = content.toString().split('\n');
        lines.forEach(line => {
            line = line.trim();
            if (line && !line.startsWith('#')) {
                // Support patterns like: package==1.0.0, package>=1.0.0, package~=1.0.0
                // Allow dots in names, handle extras [security], and strip comments/markers
                const match = line.match(/^([a-zA-Z0-9_\-\.\[\]]+)\s*(?:==|>=|<=|>|<|~=)\s*([^;#\s]+)/);
                if (match) {
                    dependencies[match[1]] = match[2];
                }
            }
        });
    } else if (Object.keys(dependencies).length === 0 && lowerFilename === 'go.mod') {
         const lines = content.toString().split('\n');
         lines.forEach(line => {
             line = line.trim();
             if (line && !line.startsWith('//')) {
                 // Match: module/path v1.2.3
                 const match = line.match(/([a-zA-Z0-9_\-\.\/]+)\s+v([0-9\.\-\w]+)/);
                 if (match) {
                      dependencies[match[1]] = match[2];
                 }
             }
         });
    } else if (Object.keys(dependencies).length === 0 && lowerFilename === 'pom.xml') {
         const lines = content.toString().split('\n');
         let currentArtifact = null;
         lines.forEach(line => {
             const artMatch = line.match(/<artifactId>(.*?)<\/artifactId>/);
             const verMatch = line.match(/<version>(.*?)<\/version>/);
             if (artMatch) currentArtifact = artMatch[1];
             if (verMatch && currentArtifact) {
                 dependencies[currentArtifact] = verMatch[1];
                 currentArtifact = null;
             }
             if (line.includes('</dependency>')) currentArtifact = null;
         });
    }
    return dependencies;
};

app.post('/api/scan-sbom', async (req, res) => {
  const { repoUrl } = req.body;
  if (!repoUrl) return res.status(400).json({ error: 'Repository URL required' });

  try {
    // 1. Try to fetch file from main branch
    // Default to package.json if not specified in URL
    let rawUrl = getRawUrl(repoUrl, 'package.json');
    if (!rawUrl) return res.status(400).json({ error: 'Invalid GitHub URL' });

    // Determine filename from URL
    const urlParts = rawUrl.split('/');
    const filename = urlParts[urlParts.length - 1];

    let fileContent;
    try {
      const response = await axios.get(rawUrl, { transformResponse: [data => data] }); // Force raw data
      fileContent = response.data;
    } catch (error) {
      // Retry with master branch if main fails (only for constructed URLs, not direct blob URLs)
      if (rawUrl.includes('/main/')) {
          rawUrl = rawUrl.replace('/main/', '/master/');
          try {
            const response = await axios.get(rawUrl, { transformResponse: [data => data] });
            fileContent = response.data;
          } catch (err) {
            return res.status(404).json({ error: 'Could not find manifest file in main or master branch.' });
          }
      } else {
           return res.status(404).json({ error: 'Could not fetch file from GitHub.' });
      }
    }

    // 2. Analyze dependencies
    const dependencies = parseDependencies(fileContent, filename);
    const report = [];

    for (const [depName, depVersion] of Object.entries(dependencies)) {
      const vulns = vulnCatalog.filter(v => v.name === depName);
      let foundVulnerabilities = [];
      
      for (const vuln of vulns) {
        // Check if the detected version satisfies the vulnerable range
        // Clean version string (remove ^, ~, etc. for simple check, or use semver.coerce)
        const cleanVersion = semver.coerce(depVersion);
        
        if (cleanVersion) {
            // Check if any vulnerable version range matches
            const ranges = Array.isArray(vuln.vulnerable_versions) ? vuln.vulnerable_versions : [vuln.vulnerable_versions];
            
            const isVulnerable = ranges.some(range => {
                if (semver.validRange(range)) {
                    return semver.satisfies(cleanVersion, range);
                } else {
                    return cleanVersion.version === range;
                }
            });
            
            if (isVulnerable) {
              foundVulnerabilities.push(vuln);
            }
        }
      }

      if (foundVulnerabilities.length > 0) {
          foundVulnerabilities.forEach(vuln => {
              report.push({
                dependency_name: depName,
                detected_version: depVersion,
                cve_id: vuln.cve,
                cvss_score: vuln.cvss,
                severity: vuln.severity,
                recommended_patch: vuln.recommended_version,
                status: vuln.severity.toLowerCase().includes('critical') ? 'critical' : 'warning'
              });
          });
      } else {
          // Add safe dependency
          report.push({
              dependency_name: depName,
              detected_version: depVersion,
              cve_id: null,
              cvss_score: null,
              severity: 'None',
              recommended_patch: null,
              status: 'secure'
          });
      }
    }

    // Deduplicate report
    const uniqueReport = Array.from(new Map(report.map(item => [item.dependency_name + (item.cve_id || 'safe') + item.detected_version, item])).values());

    saveScanHistory('sbom-scan', repoUrl, uniqueReport.length, uniqueReport);

    res.json({ 
      repo: repoUrl,
      scanned_files: [filename], // Use dynamic filename
      vulnerabilities: uniqueReport 
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Internal server error during scan.' });
  }
});

app.post('/api/upload-sbom', upload.single('file'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded.' });
    
    const filename = req.file.originalname;
    const lowerFilename = filename.toLowerCase();
    const content = req.file.buffer.toString();
    const report = [];
    
    try {
        const dependencies = parseDependencies(content, filename);
        
        if (Object.keys(dependencies).length === 0) {
            // Only return error if we really found nothing and it's not a known text format we just failed to parse
             // Check if we already tried to parse it as text/xml/mod above
             const knownTextFormats = ['requirements.txt', 'pipfile', 'go.mod', 'pom.xml'];
             const isKnownText = knownTextFormats.includes(lowerFilename) || lowerFilename.endsWith('.txt');

             if (!isKnownText && !lowerFilename.endsWith('.json') && !lowerFilename.endsWith('lock')) {
                 return res.status(400).json({ error: `Unsupported file type: ${filename}. Currently supporting package.json, requirements.txt, go.mod, pom.xml` });
             }
        }
  
        // Scan logic
        for (const [depName, depVersion] of Object.entries(dependencies)) {
          const vulns = vulnCatalog.filter(v => v.name === depName);
          let foundVulnerabilities = [];
          
          for (const vuln of vulns) {
            let isVulnerable = false;

            // Clean version string
            const cleanVersion = semver.coerce(depVersion);
            
            if (cleanVersion) {
                // Check if any vulnerable version range matches
                // Handle the array of ranges from JSON and single version from CSV
                const ranges = Array.isArray(vuln.vulnerable_versions) ? vuln.vulnerable_versions : [vuln.vulnerable_versions];
                
                isVulnerable = ranges.some(range => {
                    if (semver.validRange(range)) {
                        return semver.satisfies(cleanVersion, range);
                    } else {
                        return cleanVersion.version === range;
                    }
                });
            }
            
            if (isVulnerable) {
              foundVulnerabilities.push(vuln);
            }
          }

          if (foundVulnerabilities.length > 0) {
              foundVulnerabilities.forEach(vuln => {
                  report.push({
                    dependency_name: depName,
                    detected_version: depVersion,
                    cve_id: vuln.cve,
                    cvss_score: vuln.cvss,
                    severity: vuln.severity,
                    recommended_patch: vuln.recommended_version,
                    status: vuln.severity.toLowerCase().includes('critical') ? 'critical' : 'warning'
                  });
              });
          } else {
              // Add safe dependency
              report.push({
                  dependency_name: depName,
                  detected_version: depVersion,
                  cve_id: null,
                  cvss_score: null,
                  severity: 'None',
                  recommended_patch: null,
                  status: 'secure'
              });
          }
        }
        
        // Deduplicate report
        const uniqueReport = Array.from(new Map(report.map(item => [item.dependency_name + (item.cve_id || 'safe') + item.detected_version, item])).values());

        saveScanHistory('sbom-upload', filename, uniqueReport.length, uniqueReport);
        res.json({ 
            filename, 
            scanned_files: [filename], 
            vulnerabilities: uniqueReport 
        });
  
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Failed to process file.' });
    }
  });

// --- End SBOM Logic ---

// --- Helper for Streaming Command Output ---
const streamCommand = (cmdPath, args, res, toolName, domain) => {
  res.setHeader('Content-Type', 'text/plain');
  res.write(`[*] Starting ${toolName} scan on ${domain}...\n`);
  
  console.log(`[${toolName}] Starting: ${cmdPath} ${args.join(' ')}`);
  // Use stdio: ['ignore', 'pipe', 'pipe'] to prevent tools from waiting on stdin
  const child = spawn(cmdPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  let fullOutput = '';

  child.stdout.on('data', (chunk) => {
    const text = chunk.toString();
    res.write(text);
    fullOutput += text;
  });

  child.stderr.on('data', (chunk) => {
    const text = chunk.toString();
    console.error(`[${toolName}] stderr:`, text);
    // Stream stderr to frontend so user sees errors/banners if they occur
    // (Use -silent flag in tool args to suppress banners if desired)
    res.write(text); 
  });

  child.on('close', (code) => {
    console.log(`[${toolName}] Finished with code ${code}`);
    res.end();
    // Parse results for history based on tool type if needed, or just save raw lines
    // Most tools output one result per line
    const results = fullOutput.split('\n').map(l => l.trim()).filter(Boolean);
    saveScanHistory(toolName, domain, results.length, results);
  });

  child.on('error', (err) => {
    console.error(`[${toolName}] Spawn error:`, err);
    res.write(`\n[System Error] Failed to start tool: ${err.message}\n`);
    res.end();
  });
};

app.post('/api/subdomains', (req, res) => {
  const { domain } = req.body;
  if (!domain) return res.status(400).send('Domain required');

  streamCommand(subfinderPath, ['-d', domain, '-silent'], res, 'subfinder', domain);
});

app.post('/api/fuzz', (req, res) => {
  const { domain, wordlist } = req.body;
  if (!domain) return res.status(400).send('Domain required');
  const wl = wordlist || 'common.txt';
  const wlPath = path.join(wordlistsPath, wl);
  if (!fs.existsSync(wlPath)) return res.status(404).send('Wordlist not found.');

  streamCommand(gobusterPath, ['dir', '-u', domain, '-w', wlPath, '-q', '-b', '404,301'], res, 'gobuster', domain);
});

app.post('/api/curl', (req, res) => {
  const { domain } = req.body;
  if (!domain) return res.status(400).send('Domain required');
  
  // Use system curl
  streamCommand('curl', ['-I', domain], res, 'curl', domain);
});

app.post('/api/katana', (req, res) => {
  const { domain } = req.body;
  if (!domain) return res.status(400).send('Domain required');

  let target = domain;
  if (!target.startsWith('http://') && !target.startsWith('https://')) {
    target = 'http://' + target;
  }

  // katana -u https://example.com (added -silent for clean output)
  streamCommand(katanaPath, ['-u', target, '-silent'], res, 'katana', domain);
});

app.get('/api/scan-history', (req, res) => {
  res.json({ history: scanHistory });
});

app.get('/api/wordlists', (req, res) => {
  fs.readdir(wordlistsPath, (err, files) => {
    if (err) return res.status(500).json({ error: 'Cannot read wordlist directory.' });
    const txtFiles = files.filter(f => f.endsWith('.txt'));
    res.json({ wordlists: txtFiles });
  });
});

app.get('/api/cve-feed', async (req, res) => {
  try {
    const response = await axios.get('https://cve.circl.lu/api/last');
    // Optimization: Only send the first 10 items to the frontend to reduce payload size (was ~11MB)
    const rawData = Array.isArray(response.data) ? response.data.slice(0, 10) : [];
    
    const latestCVEs = rawData.map(item => {
        let id = 'Unknown ID';
        let desc = 'No description available';
        let severity = 'Unknown';

        // 1. CVE JSON 5.0
        if (item.cveMetadata) {
             id = item.cveMetadata.cveId || id;
             desc = item.containers?.cna?.descriptions?.[0]?.value || desc;
             
             const metrics = item.containers?.cna?.metrics || [];
             for (const metric of metrics) {
                  if (metric.cvssV3_1?.baseSeverity) {
                      severity = metric.cvssV3_1.baseSeverity;
                      break;
                  }
                  if (metric.cvssV3_0?.baseSeverity) {
                      severity = metric.cvssV3_0.baseSeverity;
                      break;
                  }
                  if (metric.cvssV2_0?.baseSeverity) {
                      severity = metric.cvssV2_0.baseSeverity;
                      break;
                  }
                  if (metric.other?.type && metric.other?.content?.value) {
                       severity = metric.other.content.value;
                  }
             }
        }
        // 2. Legacy / Simple
        else if (item.id || item.cve) {
            id = item.id || item.cve;
            desc = item.summary || item.title || desc;
            severity = item.cvss || item.severity || severity;
        }
        // 3. CSAF / Advisory
         else if (item.document) {
             if (item.document.tracking?.id) {
                 id = item.document.tracking.id;
             } else if (item.document.title) {
                  id = item.document.title.split(':')[0] || 'Advisory';
             } else {
                 id = 'Advisory';
             }
             
             desc = item.document.notes?.find(n => n.category === 'summary')?.text || item.document.title || desc;
             
             if (item.document.aggregate_severity?.text) {
                 severity = item.document.aggregate_severity.text;
             }
         }

        // Normalize severity case
        if (typeof severity === 'string') {
            severity = severity.charAt(0).toUpperCase() + severity.slice(1).toLowerCase();
        } else {
            severity = String(severity);
        }
        
        // Return full description (Frontend will handle truncation)
        return { id, desc, severity };
    });

    res.json(latestCVEs);
  } catch (error) {
    console.error('CVE Feed Error:', error.message);
    res.status(500).json({ error: 'Failed to fetch CVE feed' });
  }
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 Server running at http://0.0.0.0:${PORT}`);
});
