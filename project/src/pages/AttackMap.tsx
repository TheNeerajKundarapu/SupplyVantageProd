import React from 'react';
import { Globe, AlertCircle, Info } from 'lucide-react';

const AttackMap = () => {
  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
           <h1 className="text-2xl font-bold text-ui-text-main">Global Threat Map</h1>
           <p className="text-ui-text-muted mt-1">Real-time attack monitoring and visualization</p>
        </div>
        <div className="flex items-center space-x-2">
           <span className="flex items-center px-3 py-1 bg-red-50 text-red-700 rounded-full text-sm font-medium border border-red-200 dark:bg-red-900/20 dark:text-red-400 dark:border-red-800">
              <span className="w-2 h-2 bg-red-500 rounded-full mr-2 animate-pulse"></span>
              Live Threats Detected
           </span>
        </div>
      </div>

      <div className="bg-ui-card rounded-lg shadow-sm border border-ui-border p-6">
        {/* Map Container */}
        <div className="relative h-[600px] bg-gray-900 rounded-lg overflow-hidden border border-ui-border">
          <iframe
            src="https://livethreatmap.radware.com/"
            className="absolute inset-0 w-full h-full border-0"
            title="Live Attack Map"
            allowFullScreen
          ></iframe>
        </div>

        {/* Info Card */}
        <div className="mt-6 bg-blue-50 border border-blue-200 rounded-lg p-4 dark:bg-blue-900/10 dark:border-blue-800/50">
          <div className="flex items-start">
             <Info className="w-5 h-5 text-blue-500 mt-0.5 mr-3 flex-shrink-0 dark:text-blue-400" />
             <div>
                <h3 className="text-sm font-semibold text-blue-800 mb-2 dark:text-blue-300">Operational Security Protocol</h3>
                <ul className="list-disc pl-5 space-y-1 text-sm text-blue-700 dark:text-blue-400">
                  <li>Monitor real-time threats to identify emerging attack vectors.</li>
                  <li>Implement layered security models (firewalls, IDS, endpoint protection).</li>
                  <li>Maintain regular patch schedules and update threat intelligence feeds.</li>
                  <li>Conduct routine vulnerability assessments and penetration testing.</li>
                  <li>Enforce security awareness training (phishing, social engineering).</li>
                  <li>Use this tool strictly for defensive cybersecurity research and awareness.</li>
                </ul>
                <p className="mt-3 text-xs text-blue-600 italic dark:text-blue-500">
                  Disclaimer: Visualizations provided by third-party service (Radware). SupplyVantage does not collect this data directly.
                </p>
             </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default AttackMap;
