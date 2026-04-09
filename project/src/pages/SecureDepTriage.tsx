import React, { useState, useRef, useEffect } from 'react';
import { Package, Upload, Activity, Shield, Terminal, AlertTriangle, ShieldAlert, CheckCircle, BrainCircuit, Download, FileJson, ChevronDown, ChevronUp, Eye, Search, ExternalLink, ListFilter } from 'lucide-react';
import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import SBOM from './SBOM';

// Define the shape of SSE events and logs
interface LogEntry {
  id: string;
  type: 'log' | 'step' | 'thinking' | 'output' | 'error';
  message: string;
  metadata?: any;
}

interface PackageResult {
  name: string;
  version: string;
  purl: string;
  isDirect: boolean;
  verdict: 'SAFE' | 'COMPROMISED';
  riskLevel: string;
  findingsCount: number;
  triageReport?: any;
}

const SecureDepTriage = () => {
  const [dragActive, setDragActive] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [showTerminal, setShowTerminal] = useState(true);
  const [selectedResult, setSelectedResult] = useState<PackageResult | null>(null);
  const [filter, setFilter] = useState('');
  const [activeTab, setActiveTab] = useState<'securedep' | 'sbom'>('securedep');
  
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [results, setResults] = useState<PackageResult[]>([]);
  const [currentStep, setCurrentStep] = useState<string | null>(null);
  
  const fileInputRef = useRef<HTMLInputElement>(null);
  const terminalEndRef = useRef<HTMLDivElement>(null);
  const eventSourceRef = useRef<EventSource | null>(null);

  // Auto-scroll terminal
  useEffect(() => {
    if (terminalEndRef.current) {
      terminalEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [logs]);

  // Clean up SSE on unmount
  useEffect(() => {
    return () => {
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
      }
    };
  }, []);

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") setDragActive(true);
    else if (e.type === "dragleave") setDragActive(false);
  };

  const handleDrop = async (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      await processFile(e.dataTransfer.files[0]);
    }
  };

  const processFile = async (file: File) => {
    // Reset state
    setLogs([]);
    setResults([]);
    setCurrentStep('uploading');
    setIsScanning(true);
    setSessionId(null);
    setShowTerminal(true);
    
    // Upload phase
    const formData = new FormData();
    formData.append('sbom', file);

    try {
      addLog({ type: 'log', message: `Uploading ${file.name} to SecureDep AI pipeline...` });
      
      const res = await fetch(`${import.meta.env.VITE_SECUREDEP_API_URL || import.meta.env.VITE_API_URL || 'http://localhost:3005'}/api/analyze`, {
        method: 'POST',
        body: formData,
      });
      const data = await res.json();
      
      if (!res.ok) throw new Error(data.error || 'Upload failed');
      
      setSessionId(data.sessionId);
      listenToStream(data.sessionId);
    } catch (err: any) {
      addLog({ type: 'error', message: `Error: ${err.message}` });
      setIsScanning(false);
      setCurrentStep(null);
    }
  };

  const listenToStream = (id: string) => {
    if (eventSourceRef.current) eventSourceRef.current.close();
    
    const es = new EventSource(`${import.meta.env.VITE_SECUREDEP_API_URL || import.meta.env.VITE_API_URL || 'http://localhost:3005'}/api/stream/${id}`);
    eventSourceRef.current = es;

    es.addEventListener('step', (e) => {
      const d = JSON.parse((e as any).data);
      setCurrentStep(d.message);
    });

    es.addEventListener('log', (e) => {
      const d = JSON.parse((e as any).data);
      addLog({ type: 'log', message: d.message, metadata: { type: d.type } });
    });

    es.addEventListener('thinking', (e) => {
      const d = JSON.parse((e as any).data);
      addLog({ type: 'thinking', message: `[AI Reasoning] ${d.package}\n${d.text}` });
    });
    
    es.addEventListener('output', (e) => {
      const d = JSON.parse((e as any).data);
      addLog({ type: 'output', message: `[AI Output] ${d.package}\n${d.text}` });
    });

    es.addEventListener('package_result', (e) => {
      const d = JSON.parse((e as any).data);
      setResults(prev => {
        if (prev.find(p => p.name === d.name && p.version === d.version)) return prev;
        return [...prev, d];
      });
    });

    es.addEventListener('error', (e) => {
      try {
        const d = JSON.parse((e as any).data);
        addLog({ type: 'error', message: d.message });
      } catch {}
    });

    es.addEventListener('complete', (e) => {
      addLog({ type: 'log', message: 'Triage complete. Pipeline finalized.' });
      setCurrentStep(null);
      setIsScanning(false);
      // es.close(); // Keep it open for 'done'
    });

    es.addEventListener('done', () => {
      es.close();
      setCurrentStep(null);
      setIsScanning(false);
    });
    
    es.onerror = () => {
      es.close();
      setCurrentStep(null);
      setIsScanning(false);
    };
  };

  const addLog = (log: Omit<LogEntry, 'id'>) => {
    setLogs(prev => [...prev, { ...log, id: Math.random().toString(36).substring(7) }]);
  };

  const exportPDF = () => {
    const doc = new jsPDF();
    const pageWidth = doc.internal.pageSize.width;
    const date = new Date().toLocaleDateString();

    // -- Header Section --
    doc.setFillColor(76, 53, 222); // brand-primary
    doc.rect(0, 0, pageWidth, 40, 'F');

    doc.setTextColor(255, 255, 255);
    doc.setFontSize(22);
    doc.setFont('helvetica', 'bold');
    doc.text('SupplyVantage / SecureDep', 14, 20);
    
    doc.setFontSize(12);
    doc.setFont('helvetica', 'normal');
    doc.text('AI Supply Chain Triage Report', 14, 28);
    doc.text(`Generated: ${date}`, pageWidth - 14, 20, { align: 'right' });

    // -- Summary Section --
    const compromisedCount = results.filter(r => r.verdict === 'COMPROMISED').length;
    doc.setFontSize(14);
    doc.setFont('helvetica', 'bold');
    doc.text('Analysis Summary', 14, 55);

    doc.setFontSize(10);
    doc.setFont('helvetica', 'normal');
    doc.text(`Total Assets Scanned: ${results.length}`, 14, 62);
    doc.setTextColor(220, 38, 38);
    doc.text(`Compromised Packages Detected: ${compromisedCount}`, 14, 68);
    doc.setTextColor(22, 163, 74);
    doc.text(`Safe Packages: ${results.length - compromisedCount}`, 14, 74);

    // -- Table Section --
    autoTable(doc, {
      startY: 85,
      head: [['Package', 'Version', 'Findings', 'Risk Level', 'Verdict']],
      body: results.map(r => [
        r.name, 
        r.version, 
        r.findingsCount, 
        r.riskLevel, 
        r.verdict
      ]),
      theme: 'grid',
      headStyles: { fillColor: [76, 53, 222], textColor: [255, 255, 255] },
      didParseCell: (data) => {
        if (data.section === 'body' && data.column.index === 4) {
          const v = data.cell.raw as string;
          data.cell.styles.textColor = v === 'COMPROMISED' ? [220, 38, 38] : [22, 163, 74];
          data.cell.styles.fontStyle = 'bold';
        }
      }
    });

    const pageCount = doc.getNumberOfPages();
    for(let i = 1; i <= pageCount; i++) {
        doc.setPage(i);
        doc.setFontSize(8);
        doc.setTextColor(150);
        doc.text(`Page ${i} of ${pageCount} - AI Generated Threat Intelligence`, pageWidth / 2, doc.internal.pageSize.height - 10, { align: 'center' });
    }

    doc.save(`securedep-triage-report-${Date.now()}.pdf`);
  };

  const downloadHtmlReport = () => {
    if (!sessionId) return;
    window.open(`${import.meta.env.VITE_SECUREDEP_API_URL || import.meta.env.VITE_API_URL || 'http://localhost:3005'}/api/report/${sessionId}`, '_blank');
  };

  const compromisedCount = results.filter(r => r.verdict === 'COMPROMISED').length;
  const safeCount = results.filter(r => r.verdict === 'SAFE').length;

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-12 animate-fade-in">
      {/* Tab Navigation */}
      <div className="flex border-b border-ui-border mb-6">
        <button 
          onClick={() => setActiveTab('securedep')}
          className={`px-6 py-3 font-bold text-sm transition-all border-b-2 flex items-center space-x-2 ${
            activeTab === 'securedep' 
              ? 'border-brand-primary text-brand-primary bg-brand-primary/5' 
              : 'border-transparent text-ui-text-muted hover:text-ui-text-main'
          }`}
        >
          <BrainCircuit className="w-4 h-4" />
          <span>Sec-Dep Agent</span>
        </button>
        <button 
          onClick={() => setActiveTab('sbom')}
          className={`px-6 py-3 font-bold text-sm transition-all border-b-2 flex items-center space-x-2 ${
            activeTab === 'sbom' 
              ? 'border-brand-primary text-brand-primary bg-brand-primary/5' 
              : 'border-transparent text-ui-text-muted hover:text-ui-text-main'
          }`}
        >
          <ListFilter className="w-4 h-4" />
          <span>SBOM Manager</span>
        </button>
      </div>

      {activeTab === 'sbom' ? (
        <SBOM />
      ) : (
        <>
          {/* Page Header */}
          <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h1 className="text-3xl font-bold text-ui-text-main tracking-tight flex items-center">
             <BrainCircuit className="w-8 h-8 mr-3 text-brand-primary" />
             SecureDep <span className="text-brand-primary ml-2">AI Agent</span>
          </h1>
          <p className="text-ui-text-muted mt-1 flex items-center">
            <Shield className="w-4 h-4 mr-2" />
            Active Supply Chain Triage via Heuristic LLM Analysis
          </p>
        </div>
        <div className="flex gap-3">
          {sessionId && (
            <button className="snyk-button-secondary flex items-center" onClick={downloadHtmlReport}>
               <FileJson className="w-4 h-4 mr-2" /> Download HTML
            </button>
          )}
          <button 
            className="snyk-button flex items-center" 
            onClick={exportPDF}
            disabled={results.length === 0}
          >
            <Download className="w-4 h-4 mr-2" /> Export PDF
          </button>
        </div>
      </div>

      {/* Summary Metrics Row */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="snyk-card !p-5 flex items-center space-x-4">
           <div className="bg-brand-primary/10 p-3 rounded-lg">
             <Package className="w-6 h-6 text-brand-primary" />
           </div>
           <div>
              <p className="text-xs text-ui-text-muted uppercase font-bold tracking-wider">Total Scanned</p>
              <p className="text-2xl font-bold text-ui-text-main">{results.length}</p>
           </div>
        </div>
        <div className="snyk-card !p-5 flex items-center space-x-4">
           <div className="bg-status-danger/10 p-3 rounded-lg">
             <ShieldAlert className="w-6 h-6 text-status-danger" />
           </div>
           <div>
              <p className="text-xs text-ui-text-muted uppercase font-bold tracking-wider">Compromised</p>
              <p className="text-2xl font-bold text-status-danger">{compromisedCount}</p>
           </div>
        </div>
        <div className="snyk-card !p-5 flex items-center space-x-4">
           <div className="bg-status-success/10 p-3 rounded-lg">
             <CheckCircle className="w-6 h-6 text-status-success" />
           </div>
           <div>
              <p className="text-xs text-ui-text-muted uppercase font-bold tracking-wider">Verified Safe</p>
              <p className="text-2xl font-bold text-status-success">{safeCount}</p>
           </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Column: Actions */}
        <div className="lg:col-span-4 space-y-6">
          <div className="snyk-card">
            <h3 className="text-sm font-bold text-ui-text-main mb-4 uppercase tracking-wide flex items-center">
               <Upload className="w-4 h-4 mr-2" /> Analyze New Package
            </h3>
            <div 
              className={`border-2 border-dashed rounded-xl p-8 text-center transition-all cursor-pointer ${
                dragActive ? 'border-brand-primary bg-brand-primary/5' : 'border-ui-border hover:border-brand-primary/50'
              }`}
              onDragEnter={handleDrag}
              onDragLeave={handleDrag}
              onDragOver={handleDrag}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
            >
              <FileJson className={`w-12 h-12 mx-auto mb-3 ${dragActive ? 'text-brand-primary' : 'text-gray-400'}`} />
              <p className="text-sm text-ui-text-main font-bold">Drag Package.json here</p>
              <p className="text-xs text-ui-text-muted mt-1">Or click to browse SBOM files</p>
              <input 
                type="file" 
                ref={fileInputRef}
                className="hidden" 
                onChange={(e) => e.target.files && processFile(e.target.files[0])}
                accept=".json,application/json"
              />
            </div>
            
            {currentStep && (
              <div className="mt-6 p-3 bg-brand-primary/5 rounded-lg border border-brand-primary/20 flex items-center space-x-3">
                 <Activity className="w-4 h-4 text-brand-primary animate-spin" />
                 <span className="text-xs font-mono text-brand-primary font-bold uppercase">{currentStep}</span>
              </div>
            )}
          </div>

          {currentStep && (
            <div className="snyk-card !p-4 bg-brand-primary/5 border-brand-primary/20 flex items-center space-x-3">
               <Activity className="w-5 h-5 text-brand-primary animate-spin" />
               <div>
                 <p className="text-[10px] text-brand-primary font-bold uppercase tracking-widest leading-none mb-1">Active Pipeline</p>
                 <span className="text-xs font-mono text-ui-text-main font-bold uppercase">{currentStep}</span>
               </div>
            </div>
          )}
        </div>

        {/* Right Column: Insights & Results */}
        <div className="lg:col-span-8 space-y-6">
          {/* Collapsible Terminal */}
          <div className="bg-gray-900 dark:bg-black rounded-lg overflow-hidden shadow-2xl border border-gray-800">
             <div 
               className="bg-gray-950 px-4 py-2 border-b border-gray-800 flex items-center justify-between cursor-pointer group"
               onClick={() => setShowTerminal(!showTerminal)}
             >
                <div className="flex items-center text-gray-400 text-xs font-mono uppercase tracking-widest">
                   <Terminal className="w-4 h-4 mr-2 text-brand-primary" />
                   AI Insight Stream <span className="ml-2 text-gray-600 font-normal">({logs.length} events)</span>
                </div>
                {showTerminal ? <ChevronUp className="w-4 h-4 text-gray-600 group-hover:text-white" /> : <ChevronDown className="w-4 h-4 text-gray-600 group-hover:text-white" />}
             </div>
             {showTerminal && (
               <div className="p-4 overflow-y-auto h-[350px] font-mono text-xs space-y-2 custom-scrollbar">
                  {logs.length === 0 ? (
                    <div className="h-full flex flex-col items-center justify-center text-gray-700">
                       <Shield className="w-12 h-12 mb-3 opacity-20" />
                       <p className="italic">Analysis engine idle. Submit a local manifest to initiate triage.</p>
                    </div>
                  ) : (
                    logs.map((log) => {
                       let colorClass = 'text-gray-300';
                       if (log.type === 'error' || log.metadata?.type === 'danger') colorClass = 'text-red-400 font-bold';
                       else if (log.metadata?.type === 'warn') colorClass = 'text-orange-400';
                       else if (log.type === 'thinking') colorClass = 'text-gray-500 italic';
                       else if (log.type === 'output') colorClass = 'text-brand-secondary';

                       const msg = log.message.replace(/\*\*/g, '');

                       return (
                         <div key={log.id} className={colorClass + " whitespace-pre-wrap break-words border-l-2 border-transparent hover:border-gray-700 pl-2 transition-all"}>
                            <span className="text-gray-600 mr-2 opacity-50">❯</span>
                            {msg}
                         </div>
                       );
                    })
                  )}
                  <div ref={terminalEndRef} />
               </div>
             )}
          </div>

          {/* Results Table */}
          <div className="snyk-card !p-0 overflow-hidden min-h-[400px]">
             <div className="px-6 py-4 border-b border-ui-border flex justify-between items-center bg-ui-bg">
                <h3 className="font-bold text-ui-text-main flex items-center uppercase tracking-wide text-sm">
                  <Shield className="w-4 h-4 mr-2" /> Automated Verdicts
                  {results.length > 0 && <span className="ml-2 bg-gray-200 dark:bg-gray-700 text-ui-text-main px-2 py-0.5 rounded-full text-[10px]">{results.length}</span>}
                </h3>
                <div className="relative">
                   <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 w-4 h-4" />
                   <input 
                     type="text" 
                     placeholder="Filter packages..." 
                     className="pl-10 pr-4 py-1.5 bg-ui-card border border-ui-border rounded-md text-xs focus:outline-none focus:border-brand-primary"
                     value={filter}
                     onChange={(e) => setFilter(e.target.value)}
                   />
                </div>
             </div>
             
             <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="bg-ui-bg text-ui-text-muted font-bold text-[11px] uppercase tracking-wider border-b border-ui-border">
                    <tr>
                      <th className="px-6 py-4">Package Identity</th>
                      <th className="px-6 py-4">Engine Alert Count</th>
                      <th className="px-6 py-4">Inferred Risk</th>
                      <th className="px-6 py-4">Final Verdict</th>
                      <th className="px-6 py-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-ui-border">
                    {results.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-6 py-20 text-center text-ui-text-muted">
                          <Package className="w-16 h-16 mx-auto text-gray-200 dark:text-gray-800 mb-4" />
                          <p className="font-bold">No verdicts generated yet.</p>
                          <p className="text-xs mt-1">Upload a manifest to begin deep analysis.</p>
                        </td>
                      </tr>
                    ) : (
                      results
                        .filter(r => r.name.toLowerCase().includes(filter.toLowerCase()))
                        .map((res, i) => (
                        <tr key={i} className="hover:bg-ui-bg transition-colors duration-150">
                           <td className="px-6 py-4 font-mono font-medium text-ui-text-main truncate max-w-[180px]" title={res.purl}>
                             {res.name} <span className="text-ui-text-muted text-[10px] font-normal">@{res.version}</span>
                           </td>
                           <td className="px-6 py-4">
                             {res.findingsCount > 0 ? (
                               <span className="text-orange-500 dark:text-orange-400 font-bold flex items-center">
                                 <AlertTriangle className="w-3 h-3 mr-1" />
                                 {res.findingsCount} flags
                               </span>
                             ) : (
                               <span className="text-ui-text-muted">Clean</span>
                             )}
                           </td>
                           <td className="px-6 py-4">
                             <div className="flex flex-col">
                                <span className="text-ui-text-main font-medium">{res.riskLevel}</span>
                             </div>
                           </td>
                           <td className="px-6 py-4">
                             {res.verdict === 'COMPROMISED' ? (
                               <span className="snyk-badge snyk-badge-high">Compromised</span>
                             ) : (
                               <span className="snyk-badge snyk-badge-success">Safe</span>
                             )}
                           </td>
                           <td className="px-6 py-4 text-right">
                              <button 
                                className="text-brand-primary p-2 hover:bg-brand-primary/5 rounded-lg transition-colors group"
                                onClick={() => setSelectedResult(res)}
                              >
                                <Eye className="w-4 h-4" />
                              </button>
                           </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
             </div>
          </div>
        </div>
      </div>

      {/* Analysis Detail Sidebar/Modal (Simplified) */}
      {selectedResult && (
        <div className="fixed inset-0 z-50 flex items-center justify-end animate-in fade-in slide-in-from-right duration-300">
           <div className="absolute inset-0 bg-black/40 backdrop-blur-sm" onClick={() => setSelectedResult(null)}></div>
           <div className="relative w-full max-w-2xl h-full bg-ui-card border-l border-ui-border shadow-2xl flex flex-col">
              <div className="p-6 border-b border-ui-border flex items-center justify-between">
                 <div>
                    <h2 className="text-xl font-bold text-ui-text-main flex items-center">
                       <Shield className="w-6 h-6 mr-3 text-brand-primary" />
                       Triage Deep Dive
                    </h2>
                    <p className="text-xs font-mono text-ui-text-muted mt-1">{selectedResult.name}@{selectedResult.version}</p>
                 </div>
                 <button 
                   onClick={() => setSelectedResult(null)}
                   className="p-2 hover:bg-ui-bg rounded-lg text-ui-text-muted hover:text-ui-text-main"
                 >
                   <ChevronDown className="w-6 h-6 transform rotate-90" />
                 </button>
              </div>

              <div className="flex-1 overflow-y-auto p-6 space-y-8 custom-scrollbar">
                 <div className="space-y-4">
                    <h3 className="text-sm font-bold uppercase tracking-wider text-ui-text-main">AI Summary Verdict</h3>
                    <div className={`p-4 rounded-xl border ${
                      selectedResult.verdict === 'COMPROMISED' 
                        ? 'bg-red-50 dark:bg-red-900/10 border-red-200 dark:border-red-900/50' 
                        : 'bg-green-50 dark:bg-green-900/10 border-green-200 dark:border-green-900/50'
                    }`}>
                       <div className="flex items-center space-x-3 mb-2">
                          {selectedResult.verdict === 'COMPROMISED' 
                            ? <ShieldAlert className="w-6 h-6 text-red-600" /> 
                            : <CheckCircle className="w-6 h-6 text-green-600" />}
                          <span className={`text-lg font-bold ${
                            selectedResult.verdict === 'COMPROMISED' ? 'text-red-700' : 'text-green-700'
                          }`}>
                            {selectedResult.verdict}
                          </span>
                       </div>
                       <p className="text-sm text-ui-text-main leading-relaxed">
                          The analysis engine has determined this package is <strong>{selectedResult.verdict.toLowerCase()}</strong> with 
                          a <strong>{selectedResult.riskLevel.toLowerCase()}</strong> risk profile based on static analysis and LLM inference.
                       </p>
                    </div>
                 </div>

                 {selectedResult.triageReport && (
                   <div className="space-y-6">
                      <div className="space-y-3">
                         <h3 className="text-sm font-bold uppercase tracking-wider text-ui-text-main">Detailed Reasoning</h3>
                         <div className="bg-ui-bg p-4 rounded-lg border border-ui-border text-sm text-ui-text-main leading-relaxed whitespace-pre-wrap">
                            {(selectedResult.triageReport as any).summary || JSON.stringify(selectedResult.triageReport, null, 2)}
                         </div>
                      </div>
                      
                      <div className="space-y-3">
                         <h3 className="text-sm font-bold uppercase tracking-wider text-ui-text-main">Engine Data</h3>
                         <div className="grid grid-cols-2 gap-4">
                            <div className="p-3 bg-ui-bg rounded border border-ui-border">
                               <p className="text-[10px] text-ui-text-muted uppercase font-bold">Findings Count</p>
                               <p className="text-lg font-bold text-ui-text-main">{selectedResult.findingsCount}</p>
                            </div>
                            <div className="p-3 bg-ui-bg rounded border border-ui-border">
                               <p className="text-[10px] text-ui-text-muted uppercase font-bold">Package Context</p>
                               <p className="text-lg font-bold text-ui-text-main">{selectedResult.isDirect ? 'Direct' : 'Transitive'}</p>
                            </div>
                         </div>
                      </div>
                      
                      <div className="pt-6">
                         <button 
                           className="w-full snyk-button flex items-center justify-center"
                           onClick={() => window.open(`https://www.npmjs.com/package/${selectedResult.name}/v/${selectedResult.version}`, '_blank')}
                         >
                            Check Registry Registry <ExternalLink className="w-4 h-4 ml-2" />
                         </button>
                      </div>
                   </div>
                 )}
              </div>
           </div>
        </div>
      )}
    </>
  )}
</div>
);
};

export default SecureDepTriage;
