import React, { useState, useRef } from 'react';
import { FileText, Shield, AlertTriangle, CheckCircle, Search, Upload, Download, Package } from 'lucide-react';
import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import { API_BASE_URL } from '../config';

interface Dependency {
  name: string;
  version: string;
  license: string;
  vulnerabilities: number;
  status: 'secure' | 'warning' | 'critical';
  cveId?: string;
  cvssScore?: number;
  recommendedPatch?: string;
}

const SBOM = () => {
  const [dependencies, setDependencies] = useState<Dependency[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const [filter, setFilter] = useState('');
  const [repoUrl, setRepoUrl] = useState('');
  const [hasScanned, setHasScanned] = useState(false);
  const [dragActive, setDragActive] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  };

  const handleDrop = async (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const file = e.dataTransfer.files[0];
      await processFile(file);
    }
  };

  const processFile = async (file: File) => {
    setIsScanning(true);
    const formData = new FormData();
    formData.append('file', file);

    try {
      const response = await fetch('http://localhost:5000/api/upload-sbom', {
        method: 'POST',
        body: formData,
      });
      const data = await response.json();
      
      if (data.vulnerabilities) {
          const newDeps: Dependency[] = data.vulnerabilities.map((vuln: any) => ({
            name: vuln.dependency_name,
            version: vuln.detected_version,
            license: 'Unknown',
            vulnerabilities: vuln.cve_id ? 1 : 0,
            status: vuln.status || (vuln.severity === 'Critical' ? 'critical' : 'warning'),
            cveId: vuln.cve_id,
            cvssScore: vuln.cvss_score,
            recommendedPatch: vuln.recommended_patch
          }));
          setDependencies(newDeps);
          setHasScanned(true);
      } else if (data.error) {
          alert(data.error);
      }
    } catch (error) {
      console.error('Upload failed:', error);
      alert('Upload failed. Please check backend connection.');
    } finally {
      setIsScanning(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleScan = async () => {
    if (!repoUrl) return;
    setIsScanning(true);
    try {
      const response = await fetch(`${API_BASE_URL}/api/scan-sbom`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repoUrl }),
      });
      const data = await response.json();
      if (data.vulnerabilities) {
        const newDeps: Dependency[] = data.vulnerabilities.map((vuln: any) => ({
          name: vuln.dependency_name,
          version: vuln.detected_version,
          license: 'Unknown',
          vulnerabilities: vuln.cve_id ? 1 : 0,
          status: vuln.status || (vuln.severity === 'Critical' ? 'critical' : 'warning'),
          cveId: vuln.cve_id,
          cvssScore: vuln.cvss_score,
          recommendedPatch: vuln.recommended_patch
        }));
        setDependencies(newDeps);
        setHasScanned(true);
      }
    } catch (error) {
      console.error('Scan failed:', error);
      alert('Scan failed. Please ensure the backend is running.');
    } finally {
      setIsScanning(false);
    }
  };

  const exportPDF = () => {
    const doc = new jsPDF();
    const pageWidth = doc.internal.pageSize.width;
    const date = new Date().toLocaleDateString();

    // -- Header Section --
    // Brand Purple Background
    doc.setFillColor(76, 53, 222); // brand-primary #4C35DE
    doc.rect(0, 0, pageWidth, 40, 'F');

    // Logo / Title
    doc.setTextColor(255, 255, 255);
    doc.setFontSize(22);
    doc.setFont('helvetica', 'bold');
    doc.text('SupplyVantage', 14, 20);
    
    doc.setFontSize(12);
    doc.setFont('helvetica', 'normal');
    doc.text('Software Supply Chain Security Report', 14, 28);

    // Date on the right
    doc.setFontSize(10);
    doc.text(`Generated: ${date}`, pageWidth - 14, 20, { align: 'right' });

    // -- Summary Section --
    const criticalCount = dependencies.filter(d => d.status === 'critical').length;
    const warningCount = dependencies.filter(d => d.status === 'warning').length;
    
    doc.setTextColor(0, 0, 0);
    doc.setFontSize(14);
    doc.setFont('helvetica', 'bold');
    doc.text('Scan Summary', 14, 55);

    doc.setFontSize(10);
    doc.setFont('helvetica', 'normal');
    doc.text(`Total Dependencies: ${dependencies.length}`, 14, 62);
    
    doc.setTextColor(220, 38, 38); // Red
    doc.text(`Critical Vulnerabilities: ${criticalCount}`, 14, 68);
    
    doc.setTextColor(234, 88, 12); // Orange
    doc.text(`High Severity Issues: ${warningCount}`, 14, 74);

    // -- Table Section --
    autoTable(doc, {
      startY: 85,
      head: [['Dependency', 'Version', 'CVE ID', 'Severity', 'Recommended Patch']],
      body: dependencies.map(dep => [
        dep.name, 
        dep.version, 
        dep.cveId || 'N/A', 
        dep.status.toUpperCase(), 
        dep.recommendedPatch || 'N/A'
      ]),
      theme: 'grid',
      headStyles: {
        fillColor: [76, 53, 222], // brand-primary
        textColor: [255, 255, 255],
        fontStyle: 'bold',
        fontSize: 10,
        halign: 'center'
      },
      bodyStyles: {
        fontSize: 9,
        cellPadding: 4
      },
      alternateRowStyles: {
        fillColor: [249, 250, 251] // gray-50
      },
      columnStyles: {
        0: { fontStyle: 'bold' },
        3: { halign: 'center', fontStyle: 'bold' } // Severity column
      },
      didParseCell: function(data) {
        // Colorize Severity Text
        if (data.section === 'body' && data.column.index === 3) {
          const severity = data.cell.raw as string;
          if (severity === 'CRITICAL') {
            data.cell.styles.textColor = [220, 38, 38]; // Red
          } else if (severity === 'WARNING' || severity === 'HIGH') {
            data.cell.styles.textColor = [234, 88, 12]; // Orange
          } else {
            data.cell.styles.textColor = [22, 163, 74]; // Green
          }
        }
      }
    });

    // Footer
    const pageCount = doc.getNumberOfPages();
    for(let i = 1; i <= pageCount; i++) {
        doc.setPage(i);
        doc.setFontSize(8);
        doc.setTextColor(150);
        doc.text(`Page ${i} of ${pageCount} - Confidential Property of SupplyVantage`, pageWidth / 2, doc.internal.pageSize.height - 10, { align: 'center' });
    }

    doc.save(`supply-vantage-report-${Date.now()}.pdf`);
  };

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
           <h1 className="text-2xl font-bold text-ui-text-main">SBOM Manager</h1>
           <p className="text-ui-text-muted mt-1">Scan and monitor your software supply chain</p>
        </div>
        <button className="snyk-button-secondary flex items-center" onClick={exportPDF}>
          <Download className="w-4 h-4 mr-2" /> Export Report
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Upload / Scan Card */}
        <div className="lg:col-span-1 space-y-6">
          <div className="snyk-card p-6">
            <h2 className="text-lg font-semibold text-ui-text-main mb-4">Import Project</h2>
            
            <div className="space-y-4">
              {/* Repo Scan */}
              <div>
                <label className="block text-sm font-medium text-ui-text-main mb-1">Git Repository URL</label>
                <div className="flex space-x-2">
                  <input 
                    type="text" 
                    placeholder="https://github.com/user/repo" 
                    className="snyk-input"
                    value={repoUrl}
                    onChange={(e) => setRepoUrl(e.target.value)}
                  />
                  <button 
                    onClick={handleScan}
                    disabled={isScanning}
                    className="snyk-button"
                  >
                    {isScanning ? 'Scanning...' : 'Scan'}
                  </button>
                </div>
              </div>

              <div className="relative">
                <div className="absolute inset-0 flex items-center">
                  <div className="w-full border-t border-ui-border" />
                </div>
                <div className="relative flex justify-center text-sm">
                  <span className="px-2 bg-ui-card text-ui-text-muted">Or upload file</span>
                </div>
              </div>

              {/* Drag & Drop */}
              <div 
                className={`border-2 border-dashed rounded-lg p-6 text-center transition-colors cursor-pointer ${dragActive ? 'border-brand-primary bg-brand-primary/5' : 'border-ui-border hover:border-gray-400 dark:hover:border-gray-500'}`}
                onDragEnter={handleDrag}
                onDragLeave={handleDrag}
                onDragOver={handleDrag}
                onDrop={handleDrop}
                onClick={() => fileInputRef.current?.click()}
              >
                <Upload className={`w-8 h-8 mx-auto mb-2 ${dragActive ? 'text-brand-primary' : 'text-gray-400'}`} />
                <p className="text-sm text-ui-text-muted font-medium">Click or drag package.json</p>
                <p className="text-xs text-ui-text-muted mt-1">Supports JSON, XML, CSV</p>
                <input 
                  type="file" 
                  ref={fileInputRef}
                  className="hidden" 
                  onChange={(e) => e.target.files && processFile(e.target.files[0])}
                />
              </div>
            </div>
          </div>
        </div>

        {/* Results */}
        <div className="lg:col-span-2">
          <div className="snyk-card overflow-hidden min-h-[500px] p-0">
            <div className="px-6 py-4 border-b border-ui-border flex justify-between items-center bg-ui-bg">
              <h2 className="font-semibold text-ui-text-main flex items-center">
                <Package className="w-4 h-4 mr-2" />
                Dependencies
                {dependencies.length > 0 && <span className="ml-2 bg-gray-200 dark:bg-gray-700 text-ui-text-main px-2 py-0.5 rounded-full text-xs">{dependencies.length}</span>}
              </h2>
              <div className="relative">
                 <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 w-4 h-4" />
                 <input 
                   type="text" 
                   placeholder="Filter..." 
                   className="pl-10 pr-4 py-1.5 bg-white dark:bg-gray-800 border border-ui-border rounded-md text-sm focus:outline-none focus:border-brand-primary"
                   value={filter}
                   onChange={(e) => setFilter(e.target.value)}
                 />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="bg-ui-bg text-ui-text-muted font-medium border-b border-ui-border">
                  <tr>
                    <th className="px-6 py-3">Package</th>
                    <th className="px-6 py-3">Version</th>
                    <th className="px-6 py-3">Status</th>
                    <th className="px-6 py-3">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-ui-border">
                  {dependencies.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="px-6 py-12 text-center text-ui-text-muted">
                        <Package className="w-12 h-12 mx-auto text-gray-300 mb-3" />
                        <p>No dependencies scanned yet.</p>
                        <p className="text-xs mt-1">Upload a file or scan a repo to begin.</p>
                      </td>
                    </tr>
                  ) : (
                    dependencies
                      .filter(d => d.name.toLowerCase().includes(filter.toLowerCase()))
                      .map((dep, idx) => (
                      <tr key={idx} className="hover:bg-ui-bg transition-colors">
                        <td className="px-6 py-4 font-medium text-ui-text-main">{dep.name}</td>
                        <td className="px-6 py-4 text-ui-text-muted">{dep.version}</td>
                        <td className="px-6 py-4">
                          {dep.status === 'critical' ? (
                            <span className="snyk-badge snyk-badge-high">Critical</span>
                          ) : dep.status === 'warning' ? (
                            <span className="snyk-badge snyk-badge-medium">High</span>
                          ) : (
                            <span className="snyk-badge snyk-badge-success">Secure</span>
                          )}
                        </td>
                        <td className="px-6 py-4">
                           {dep.recommendedPatch ? (
                             <span className="text-brand-primary text-xs font-medium cursor-pointer hover:underline">
                               Fix available
                             </span>
                           ) : (
                             <span className="text-gray-400 text-xs">No fix</span>
                           )}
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
    </div>
  );
};

export default SBOM;
