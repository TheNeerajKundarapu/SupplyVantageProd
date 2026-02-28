import React, { useState, useEffect } from 'react';
import { Search, Globe, FileCode, Download, History, Terminal } from 'lucide-react';
import { useNotification } from '../context/NotificationContext';
import { API_BASE_URL } from '../config';

const Enumeration = () => {
  const { addNotification } = useNotification();
  const [domain, setDomain] = useState('');
  const [subdomains, setSubdomains] = useState<string[]>([]);
  const [fuzzResults, setFuzzResults] = useState<string[]>([]);
  const [curlOutput, setCurlOutput] = useState<string[]>([]);
  const [katanaResults, setKatanaResults] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [statusMessage, setStatusMessage] = useState('');
  const [terminalOutput, setTerminalOutput] = useState('');
  const [scanHistory, setScanHistory] = useState<any[]>([]);

  useEffect(() => { fetchScanHistory(); }, []);

  const fetchScanHistory = async () => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/scan-history`);
      const data = await res.json();
      setScanHistory(data.history || []);
    } catch (e) {
      console.error("Failed to fetch history", e);
    }
  };

  const runStreamingScan = async (url: string, body: any, onComplete: (lines: string[]) => void, onError: () => void) => {
    setLoading(true);
    setTerminalOutput('');
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });

      const reader = res.body?.getReader();
      const decoder = new TextDecoder();
      let accumulated = '';

      if (reader) {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          const text = decoder.decode(value, { stream: true });
          accumulated += text;
          setTerminalOutput(prev => prev + text);
        }
      }
      
      const lines = accumulated.split('\n').map(l => l.trim()).filter(Boolean);
      onComplete(lines);
    } catch (e) {
      console.error(e);
      setTerminalOutput(prev => prev + '\n[Error] Scan failed.');
      onError();
    } finally {
      setLoading(false);
      fetchScanHistory();
    }
  };

  const handleSubfinder = () => {
    setStatusMessage('Running Subfinder enumeration...');
    setSubdomains([]);
    runStreamingScan(`${API_BASE_URL}/api/subdomains`, { domain }, 
      (lines) => {
        setSubdomains(lines);
        setStatusMessage('Subfinder scan complete.');
        addNotification(`Subfinder scan completed for ${domain}`, 'success');
      },
      () => {
        setStatusMessage('Subfinder enumeration failed.');
        addNotification(`Subfinder scan failed for ${domain}`, 'error');
      }
    );
  };

  const handleFuzz = () => {
    setStatusMessage('Running Directory Fuzzing...');
    setFuzzResults([]);
    runStreamingScan(`${API_BASE_URL}/api/fuzz`, { domain, wordlist: 'common.txt' },
      (lines) => {
        setFuzzResults(lines);
        setStatusMessage('Directory Fuzzing complete.');
        addNotification(`Directory fuzzing completed for ${domain}`, 'success');
      },
      () => {
        setStatusMessage('Directory Fuzzing failed.');
        addNotification(`Directory fuzzing failed for ${domain}`, 'error');
      }
    );
  };

  const handleCurl = () => {
    setStatusMessage('Fetching CURL Headers...');
    setCurlOutput([]);
    runStreamingScan(`${API_BASE_URL}/api/curl`, { domain },
      (lines) => {
        setCurlOutput(lines);
        setStatusMessage('CURL Headers fetch complete.');
        addNotification(`CURL headers fetched for ${domain}`, 'success');
      },
      () => {
        setStatusMessage('CURL Headers fetch failed.');
        addNotification(`CURL headers fetch failed for ${domain}`, 'error');
      }
    );
  };

  const handleKatana = () => {
    setStatusMessage('Running Katana Crawler...');
    setKatanaResults([]);
    runStreamingScan(`${API_BASE_URL}/api/katana`, { domain },
      (lines) => {
        setKatanaResults(lines);
        setStatusMessage('Katana scan complete.');
        addNotification(`Katana crawl completed for ${domain}`, 'success');
      },
      () => {
        setStatusMessage('Katana Crawler failed.');
        addNotification(`Katana crawl failed for ${domain}`, 'error');
      }
    );
  };

  const exportToFile = (data: string[], filename: string, type = 'txt') => {
    const content = data.join('\n');
    const blob = new Blob([content], { type: 'text/plain' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    link.click();
  };

  const exportHistory = (format = 'txt') => {
    let content = '';
    if (format === 'csv') {
      content += 'Tool,Domain,Results,Time,Data\n';
      scanHistory.forEach(entry => {
        const dataItems = (entry.data || []).join(';');
        content += `${entry.tool},${entry.domain},${entry.results},${new Date(entry.time).toLocaleString()},${dataItems}\n`;
      });
    } else {
      scanHistory.forEach(entry => {
        content += `Tool: ${entry.tool.toUpperCase()}\nDomain: ${entry.domain}\nResults: ${entry.results}\nTime: ${new Date(entry.time).toLocaleString()}\nData:\n${(entry.data || []).join('\n') || 'None'}\n\n`;
      });
    }

    const blob = new Blob([content], { type: 'text/plain' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = format === 'csv' ? 'scan_history.csv' : 'scan_history.txt';
    link.click();
  };

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
           <h1 className="text-2xl font-bold text-ui-text-main">Enumeration Tools</h1>
           <p className="text-ui-text-muted mt-1">Reconnaissance and information gathering</p>
        </div>
      </div>

      <div className="bg-ui-card rounded-lg shadow-sm border border-ui-border p-6">
        <h2 className="text-lg font-semibold text-ui-text-main mb-4">Target Configuration</h2>
        <div className="flex flex-col md:flex-row gap-4">
          <div className="flex-1 relative">
            <Globe className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 dark:text-gray-500 w-5 h-5" />
            <input 
              type="text" 
              className="snyk-input pl-10" 
              placeholder="example.com" 
              value={domain} 
              onChange={(e) => setDomain(e.target.value)} 
            />
          </div>
          <div className="flex gap-2">
            <button onClick={handleSubfinder} disabled={loading || !domain} className="snyk-button flex items-center">
              <Search className="w-4 h-4 mr-2" /> Subdomains
            </button>
            <button onClick={handleFuzz} disabled={loading || !domain} className="snyk-button-secondary flex items-center">
              <FileCode className="w-4 h-4 mr-2" /> Dir Fuzz
            </button>
            <button onClick={handleCurl} disabled={loading || !domain} className="snyk-button-secondary flex items-center">
              <Terminal className="w-4 h-4 mr-2" /> CURL Headers
            </button>
            <button onClick={handleKatana} disabled={loading || !domain} className="snyk-button-secondary flex items-center">
              <Globe className="w-4 h-4 mr-2" /> Katana Crawler
            </button>
          </div>
        </div>
        
        {/* Terminal Output Section */}
        {(loading || terminalOutput) && (
          <div className="mt-6 bg-gray-900 rounded-lg shadow-lg overflow-hidden border border-gray-700">
             <div className="flex justify-between items-center px-4 py-2 bg-gray-800 border-b border-gray-700">
                <div className="flex items-center gap-2">
                   <Terminal className="w-4 h-4 text-gray-400" />
                   <span className="text-xs font-mono text-gray-300">Terminal Output</span>
                </div>
                {terminalOutput && !loading && (
                   <button onClick={() => exportToFile(terminalOutput.split('\n'), 'scan-output.txt')} className="text-xs text-brand-primary hover:text-brand-secondary flex items-center transition-colors">
                      <Download className="w-3 h-3 mr-1" /> Save Output
                   </button>
                )}
             </div>
             <pre className="p-4 font-mono text-xs text-green-400 h-64 overflow-y-auto whitespace-pre-wrap">
                {terminalOutput || 'Initializing scan...'}
                {loading && <span className="animate-pulse">_</span>}
             </pre>
          </div>
        )}

        {(loading || statusMessage) && (
          <div className="mt-4 flex items-center text-brand-primary text-sm font-medium">
            {loading && <div className="w-2 h-2 bg-brand-primary rounded-full mr-2 animate-pulse"></div>}
            {statusMessage || 'Scanning target...'}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Subdomains */}
        {subdomains.length > 0 && (
          <div className="bg-ui-card rounded-lg shadow-sm border border-ui-border p-6">
            <div className="flex justify-between items-center mb-4">
              <h2 className="text-lg font-semibold text-ui-text-main flex items-center">
                <Globe className="w-5 h-5 mr-2 text-brand-secondary" />
                Subdomains
                <span className="ml-2 bg-gray-100 text-gray-600 px-2 py-0.5 rounded-full text-xs dark:bg-gray-800 dark:text-gray-400">{subdomains.length}</span>
              </h2>
              <div className="flex gap-2">
                <button onClick={() => exportToFile(subdomains, 'subdomains.txt')} className="p-1.5 text-gray-500 hover:text-brand-primary hover:bg-gray-50 dark:hover:bg-gray-800 rounded-md" title="Export TXT">
                  <Download className="w-4 h-4" />
                </button>
              </div>
            </div>
            <div className="bg-ui-bg rounded-md p-4 max-h-60 overflow-y-auto border border-ui-border">
              <ul className="text-sm font-mono text-gray-700 dark:text-gray-300 space-y-1">
                {subdomains.map((s, i) => <li key={i}>{s}</li>)}
              </ul>
            </div>
          </div>
        )}

        {/* Fuzz Results */}
        {fuzzResults.length > 0 && (
          <div className="bg-ui-card rounded-lg shadow-sm border border-ui-border p-6">
            <div className="flex justify-between items-center mb-4">
              <h2 className="text-lg font-semibold text-ui-text-main flex items-center">
                <FileCode className="w-5 h-5 mr-2 text-purple-500" />
                Directory Fuzzing
                <span className="ml-2 bg-gray-100 text-gray-600 px-2 py-0.5 rounded-full text-xs dark:bg-gray-800 dark:text-gray-400">{fuzzResults.length}</span>
              </h2>
              <div className="flex gap-2">
                <button onClick={() => exportToFile(fuzzResults, 'fuzz-results.txt')} className="p-1.5 text-gray-500 hover:text-brand-primary hover:bg-gray-50 dark:hover:bg-gray-800 rounded-md" title="Export TXT">
                  <Download className="w-4 h-4" />
                </button>
              </div>
            </div>
            <div className="bg-ui-bg rounded-md p-4 max-h-60 overflow-y-auto border border-ui-border">
              <ul className="text-sm font-mono text-gray-700 dark:text-gray-300 space-y-1">
                {fuzzResults.map((line, i) => <li key={i}>{line}</li>)}
              </ul>
            </div>
          </div>
        )}

        {/* Katana Results */}
        {katanaResults.length > 0 && (
          <div className="bg-ui-card rounded-lg shadow-sm border border-ui-border p-6 lg:col-span-2">
            <div className="flex justify-between items-center mb-4">
              <h2 className="text-lg font-semibold text-ui-text-main flex items-center">
                <Globe className="w-5 h-5 mr-2 text-pink-500" />
                Katana Crawler Results
                <span className="ml-2 bg-gray-100 text-gray-600 px-2 py-0.5 rounded-full text-xs dark:bg-gray-800 dark:text-gray-400">{katanaResults.length}</span>
              </h2>
              <div className="flex gap-2">
                <button onClick={() => exportToFile(katanaResults, 'katana-results.txt')} className="p-1.5 text-gray-500 hover:text-brand-primary hover:bg-gray-50 dark:hover:bg-gray-800 rounded-md" title="Export TXT">
                  <Download className="w-4 h-4" />
                </button>
              </div>
            </div>
            <div className="bg-ui-bg rounded-md p-4 max-h-60 overflow-y-auto border border-ui-border">
              <ul className="text-sm font-mono text-gray-700 dark:text-gray-300 space-y-1">
                {katanaResults.map((line, i) => <li key={i}>{line}</li>)}
              </ul>
            </div>
          </div>
        )}

        {/* CURL Output */}
        {curlOutput.length > 0 && (
          <div className="bg-ui-card rounded-lg shadow-sm border border-ui-border p-6 lg:col-span-2">
            <div className="flex justify-between items-center mb-4">
              <h2 className="text-lg font-semibold text-ui-text-main flex items-center">
                <Terminal className="w-5 h-5 mr-2 text-teal-500" />
                CURL Headers
              </h2>
              <div className="flex gap-2">
                <button onClick={() => exportToFile(curlOutput, 'curl-output.txt')} className="p-1.5 text-gray-500 hover:text-brand-primary hover:bg-gray-50 dark:hover:bg-gray-800 rounded-md" title="Export TXT">
                  <Download className="w-4 h-4" />
                </button>
              </div>
            </div>
            <div className="bg-gray-900 rounded-md p-4 max-h-60 overflow-y-auto border border-gray-800">
              <ul className="text-sm font-mono text-green-400 space-y-1">
                {curlOutput.map((line, i) => <li key={i}>{line}</li>)}
              </ul>
            </div>
          </div>
        )}

        {/* Scan History */}
        {scanHistory.length > 0 && (
          <div className="bg-ui-card rounded-lg shadow-sm border border-ui-border p-6 lg:col-span-2">
            <div className="flex justify-between items-center mb-4">
              <h2 className="text-lg font-semibold text-ui-text-main flex items-center">
                <History className="w-5 h-5 mr-2 text-gray-500 dark:text-gray-400" />
                Scan History
              </h2>
              <div className="flex gap-2">
                <button onClick={() => exportHistory('txt')} className="snyk-button-secondary text-xs py-1 px-2 h-8">Export TXT</button>
                <button onClick={() => exportHistory('csv')} className="snyk-button-secondary text-xs py-1 px-2 h-8">Export CSV</button>
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-ui-border">
                <thead className="bg-ui-bg">
                  <tr>
                    <th className="px-6 py-3 text-left text-xs font-medium text-ui-text-muted uppercase tracking-wider">Tool</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-ui-text-muted uppercase tracking-wider">Domain</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-ui-text-muted uppercase tracking-wider">Results</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-ui-text-muted uppercase tracking-wider">Time</th>
                  </tr>
                </thead>
                <tbody className="bg-ui-card divide-y divide-ui-border">
                  {scanHistory.map((entry, idx) => (
                    <tr key={idx} className="hover:bg-ui-bg transition-colors">
                      <td className="px-6 py-4 whitespace-nowrap text-sm font-medium text-ui-text-main">{entry.tool ? entry.tool.toUpperCase() : 'UNKNOWN'}</td>
                      <td className="px-6 py-4 whitespace-nowrap text-sm text-ui-text-muted">{entry.domain}</td>
                      <td className="px-6 py-4 whitespace-nowrap text-sm text-ui-text-muted">{entry.results}</td>
                      <td className="px-6 py-4 whitespace-nowrap text-sm text-ui-text-muted">{new Date(entry.time).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default Enumeration;
