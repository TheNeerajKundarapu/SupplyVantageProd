import React, { useState, useEffect } from 'react';
import { 
  Clock, 
  MapPin, 
  Shield, 
  AlertTriangle, 
  ExternalLink, 
  Lightbulb, 
  Globe, 
  Activity,
  Server,
  Search,
  Bug,
  Database,
  Eye
} from 'lucide-react';
import { API_BASE_URL } from '../config';

const Dashboard = () => {
  const [time, setTime] = useState(new Date());
  const [ipInfo, setIpInfo] = useState<any>(null);
  const [showCVEs, setShowCVEs] = useState(false);

  // Clock Timer
  useEffect(() => {
    const timer = setInterval(() => setTime(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  // IP Geolocation Fetch
  useEffect(() => {
    fetch('http://ip-api.com/json/')
      .then(res => res.json())
      .then(data => setIpInfo(data))
      .catch(err => console.error('IP Info Error:', err));
  }, []);

  // Tool Categories Data
  const toolCategories = [
    {
      title: "Recon & Subdomain Discovery",
      icon: Search,
      tools: [
        { name: "DNSDumpster", desc: "Subdomain Mapping", url: "https://dnsdumpster.com/" },
        { name: "CRT.sh", desc: "Certificate Transparency", url: "https://crt.sh/" },
        { name: "SecurityTrails", desc: "IP & Domain Intelligence", url: "https://securitytrails.com/" },
        { name: "Subfinder", desc: "CLI Tool", url: "https://github.com/projectdiscovery/subfinder" },
        { name: "OWASP Amass", desc: "Recon Framework", url: "https://github.com/owasp-amass/amass" }
      ]
    },
    {
      title: "URL & Malware Analysis",
      icon: Bug,
      tools: [
        { name: "URLScan.io", desc: "URL Investigation", url: "https://urlscan.io/" },
        { name: "VirusTotal", desc: "URL/File Analysis", url: "https://www.virustotal.com/" },
        { name: "Any.Run", desc: "Live Malware Sandbox", url: "https://any.run/" },
        { name: "Hybrid Analysis", desc: "Threat Intelligence", url: "https://www.hybrid-analysis.com/" },
        { name: "MalwareBazaar", desc: "Malware Samples", url: "https://bazaar.abuse.ch/" }
      ]
    },
    {
      title: "Dorking & Crawler Tools",
      icon: Database,
      tools: [
        { name: "Photon", desc: "OSINT Crawler", url: "https://github.com/s0md3v/Photon" },
        { name: "GF Patterns", desc: "Dork Generator", url: "https://github.com/1ndianl33t/Gf-Patterns" },
        { name: "DirSearch", desc: "Directory Fuzzing", url: "https://github.com/maurosoria/dirsearch" },
        { name: "theHarvester", desc: "Email/Subdomain Collector", url: "https://github.com/laramies/theHarvester" }
      ]
    },
    {
      title: "Threat Intel & Frameworks",
      icon: Globe,
      tools: [
        { name: "MITRE ATT&CK Matrix", desc: "Knowledge Base", url: "https://attack.mitre.org/" },
        { name: "OSINT Framework", desc: "Interactive Map", url: "https://osintframework.com/" },
        { name: "MITRE Visualizer", desc: "Navigator Tools", url: "https://mitre-attack.github.io/attack-navigator/" },
        { name: "Shodan", desc: "Device Search Engine", url: "https://www.shodan.io/" },
        { name: "Hunter.io", desc: "Email Discovery", url: "https://hunter.io/" }
      ]
    }
  ];

  const owaspTop10 = [
    "Broken Access Control",
    "Cryptographic Failures",
    "Injection",
    "Insecure Design",
    "Security Misconfiguration",
    "Vulnerable and Outdated Components",
    "Identification and Authentication Failures",
    "Software and Data Integrity Failures",
    "Security Logging and Monitoring Failures",
    "Server-Side Request Forgery (SSRF)"
  ];

  const [recentCVEs, setRecentCVEs] = useState<any[]>([]);
  const [loadingCVEs, setLoadingCVEs] = useState(true);

  useEffect(() => {
    const fetchCVEs = async () => {
      try {
        const response = await fetch(`${API_BASE_URL}/api/cve-feed`);
        if (response.ok) {
          const data = await response.json();
          if (Array.isArray(data) && data.length > 0) {
            setRecentCVEs(data);
          }
        }
      } catch (error) {
        console.error('Error fetching CVE feed:', error);
      } finally {
        setLoadingCVEs(false);
      }
    };

    fetchCVEs();
  }, []);

  const getSeverityColor = (severity: string) => {
    const s = severity.toLowerCase();
    if (s.includes('critical')) return 'bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-300';
    if (s.includes('high') || s.includes('important')) return 'bg-orange-100 text-orange-800 dark:bg-orange-900/50 dark:text-orange-300';
    if (s.includes('medium') || s.includes('moderate')) return 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/50 dark:text-yellow-300';
    if (s.includes('low')) return 'bg-green-100 text-green-800 dark:bg-green-900/50 dark:text-green-300';
    return 'bg-gray-100 text-gray-800 dark:bg-gray-800 dark:text-gray-300';
  };

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-8 animate-fade-in">
      {/* Header & Clock */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-end border-b border-ui-border pb-6 gap-4">
        <div>
          <h1 className="text-3xl font-bold text-ui-text-main tracking-tight">Banshee XDR <span className="text-brand-primary">Dashboard</span></h1>
          <p className="text-ui-text-muted mt-1 flex items-center">
            <Shield className="w-4 h-4 mr-2 text-brand-secondary" />
            Advanced Threat Detection & Response System
          </p>
        </div>
        <div className="flex flex-col items-end">
          <div className="flex items-center text-ui-text-main font-mono text-xl bg-ui-card px-4 py-2 rounded-lg border border-ui-border shadow-sm">
            <Clock className="w-5 h-5 mr-3 text-brand-primary animate-pulse" />
            {time.toLocaleTimeString()}
          </div>
          <div className="text-xs text-ui-text-muted mt-1 font-mono">System Clock</div>
        </div>
      </div>

      {/* Top Row: Tip & Geo */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Hacker Tip */}
        <div className="lg:col-span-2 bg-gradient-to-r from-blue-900/20 to-purple-900/20 border border-blue-500/30 rounded-lg p-6 flex items-start space-x-4 relative overflow-hidden">
          <div className="absolute top-0 right-0 p-4 opacity-10">
            <Lightbulb className="w-24 h-24" />
          </div>
          <div className="bg-brand-primary/20 p-3 rounded-full flex-shrink-0">
            <Lightbulb className="w-6 h-6 text-brand-primary" />
          </div>
          <div>
            <h3 className="text-lg font-bold text-ui-text-main mb-1">Hacker Tip of the Moment</h3>
            <p className="text-ui-text-muted italic">
              "Always use OSINT before scanning targets. Passive reconnaissance minimizes your footprint and prevents early detection."
            </p>
          </div>
        </div>

        {/* IP Geolocation */}
        <div className="bg-ui-card rounded-lg border border-ui-border p-6 shadow-sm relative overflow-hidden">
          <div className="absolute top-0 right-0 p-3 opacity-5">
            <Globe className="w-32 h-32" />
          </div>
          <h3 className="text-lg font-bold text-ui-text-main mb-4 flex items-center">
            <MapPin className="w-5 h-5 mr-2 text-green-500" />
            Your IP Geolocation
          </h3>
          {ipInfo ? (
            <div className="space-y-2 text-sm">
              <div className="flex justify-between border-b border-ui-border/50 pb-1">
                <span className="text-ui-text-muted">IP Address</span>
                <span className="font-mono text-brand-secondary">{ipInfo.query}</span>
              </div>
              <div className="flex justify-between border-b border-ui-border/50 pb-1">
                <span className="text-ui-text-muted">Country</span>
                <span className="text-ui-text-main">{ipInfo.country}</span>
              </div>
              <div className="flex justify-between border-b border-ui-border/50 pb-1">
                <span className="text-ui-text-muted">Region</span>
                <span className="text-ui-text-main">{ipInfo.regionName}</span>
              </div>
              <div className="flex justify-between border-b border-ui-border/50 pb-1">
                <span className="text-ui-text-muted">City</span>
                <span className="text-ui-text-main">{ipInfo.city}</span>
              </div>
              <div className="flex justify-between pt-1">
                <span className="text-ui-text-muted">ISP</span>
                <span className="text-ui-text-main truncate max-w-[150px]" title={ipInfo.isp}>{ipInfo.isp}</span>
              </div>
            </div>
          ) : (
             <div className="animate-pulse space-y-3">
               <div className="h-4 bg-ui-bg rounded w-3/4"></div>
               <div className="h-4 bg-ui-bg rounded w-1/2"></div>
               <div className="h-4 bg-ui-bg rounded w-2/3"></div>
             </div>
          )}
        </div>
      </div>

      {/* Middle Row: OWASP & CVEs */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* OWASP Top 10 */}
        <div className="bg-ui-card rounded-lg border border-ui-border p-6 shadow-sm">
          <h3 className="text-lg font-bold text-ui-text-main mb-4 flex items-center">
            <AlertTriangle className="w-5 h-5 mr-2 text-red-500" />
            OWASP Top 10 Vulnerabilities
          </h3>
          <ul className="space-y-2">
            {owaspTop10.map((vuln, idx) => (
              <li key={idx} className="flex items-start text-sm group cursor-default">
                <span className="font-mono text-ui-text-muted mr-3 opacity-50 group-hover:text-brand-primary transition-colors">
                  {String(idx + 1).padStart(2, '0')}
                </span>
                <span className="text-ui-text-main group-hover:text-brand-primary transition-colors">
                  {vuln}
                </span>
              </li>
            ))}
          </ul>
        </div>

        {/* Latest CVEs (Hover Effect) */}
        <div className="lg:col-span-2 relative group">
          <div 
            className="bg-ui-card rounded-lg border border-ui-border p-6 shadow-sm h-full flex flex-col justify-center items-center transition-all duration-300 group-hover:shadow-md cursor-pointer relative overflow-hidden"
            onMouseEnter={() => setShowCVEs(true)}
            onMouseLeave={() => setShowCVEs(false)}
          >
            <div className={`absolute inset-0 bg-ui-bg z-10 flex flex-col items-center justify-center transition-opacity duration-300 ${showCVEs ? 'opacity-0 pointer-events-none' : 'opacity-100'}`}>
              <div className="bg-red-500/10 p-4 rounded-full mb-4">
                <Activity className="w-12 h-12 text-red-500 animate-pulse" />
              </div>
              <h3 className="text-xl font-bold text-ui-text-main">Latest CVEs</h3>
              <p className="text-ui-text-muted mt-2 flex items-center">
                <Eye className="w-4 h-4 mr-2" />
                Hover to view CVE feed
              </p>
            </div>

            <div className={`w-full transition-opacity duration-300 ${showCVEs ? 'opacity-100' : 'opacity-0'}`}>
              <div className="flex justify-between items-center mb-4">
                <h3 className="text-lg font-bold text-ui-text-main flex items-center">
                  <Shield className="w-5 h-5 mr-2 text-red-500" />
                  Recent Critical CVEs
                </h3>
                <span className="text-xs bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300 px-2 py-1 rounded">
                  Live Feed
                </span>
              </div>
              <div className="space-y-3">
                {loadingCVEs ? (
                  <div className="text-center py-4 text-ui-text-muted text-sm">
                    <Activity className="w-6 h-6 animate-spin mx-auto mb-2 text-brand-primary" />
                    Loading live feed...
                  </div>
                ) : recentCVEs.length > 0 ? (
                  recentCVEs.slice(0, 4).map((cve, idx) => (
                    <div key={idx} className="bg-ui-bg p-3 rounded border border-ui-border hover:border-red-500/50 transition-all duration-200 group/item relative overflow-hidden hover:overflow-visible hover:shadow-lg hover:z-10">
                      <div className="flex justify-between items-start">
                        <span className="font-mono text-sm font-bold text-red-600 dark:text-red-400">{cve.id}</span>
                        <span className={`text-xs font-bold px-2 py-0.5 rounded ${getSeverityColor(cve.severity)}`}>{cve.severity}</span>
                      </div>
                      <p className="text-sm text-ui-text-main mt-1 line-clamp-1 group-hover/item:line-clamp-none transition-all">
                        {cve.desc}
                      </p>
                    </div>
                  ))
                ) : (
                  <div className="text-center py-4 text-ui-text-muted text-sm">
                    No CVEs available.
                  </div>
                )}
                <div className="text-center mt-4">
                  <a href="https://cve.mitre.org/" target="_blank" rel="noopener noreferrer" className="text-sm text-brand-primary hover:underline flex items-center justify-center">
                    View Full Database <ExternalLink className="w-3 h-3 ml-1" />
                  </a>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Essential Hacker Tools */}
      <div>
        <h2 className="text-xl font-bold text-ui-text-main mb-6 flex items-center border-b border-ui-border pb-2">
          <Server className="w-5 h-5 mr-2 text-brand-secondary" />
          Essential Hacker Tools (External Links)
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
          {toolCategories.map((category, idx) => (
            <div key={idx} className="bg-ui-card rounded-lg border border-ui-border p-5 shadow-sm hover:shadow-md transition-shadow">
              <h3 className="font-bold text-ui-text-main mb-4 flex items-center text-sm uppercase tracking-wide">
                <category.icon className="w-4 h-4 mr-2 text-brand-primary" />
                {category.title}
              </h3>
              <ul className="space-y-3">
                {category.tools.map((tool, toolIdx) => (
                  <li key={toolIdx}>
                    <a 
                      href={tool.url} 
                      target="_blank" 
                      rel="noopener noreferrer"
                      className="group block"
                    >
                      <div className="flex justify-between items-center mb-0.5">
                        <span className="text-sm font-medium text-ui-text-main group-hover:text-brand-primary transition-colors">
                          {tool.name}
                        </span>
                        <ExternalLink className="w-3 h-3 text-ui-text-muted group-hover:text-brand-primary opacity-0 group-hover:opacity-100 transition-opacity" />
                      </div>
                      <p className="text-xs text-ui-text-muted group-hover:text-ui-text-main/80 transition-colors">
                        {tool.desc}
                      </p>
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </div>

      {/* Footer Disclaimer */}
      <div className="bg-yellow-50 dark:bg-yellow-900/10 border border-yellow-200 dark:border-yellow-900/30 rounded-lg p-4 flex items-start mt-8">
        <AlertTriangle className="w-5 h-5 text-yellow-600 dark:text-yellow-500 mr-3 flex-shrink-0 mt-0.5" />
        <p className="text-sm text-yellow-800 dark:text-yellow-400">
          <strong>Disclaimer:</strong> This dashboard uses free public APIs. Some advanced tools require authentication. 
          Please use ethically and for learning & defense only. Unauthorized scanning of targets without permission is illegal.
        </p>
      </div>
    </div>
  );
};

export default Dashboard;