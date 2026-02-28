import React, { useState } from 'react';
import { ExternalLink } from 'lucide-react';

export default function PrivacyTool() {
  const [iframeLoaded, setIframeLoaded] = useState(false);

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
           <h1 className="text-2xl font-bold text-ui-text-main">Privacy Tools</h1>
           <p className="text-ui-text-muted mt-1">Data privacy analysis and compliance</p>
        </div>
        <a 
          href="http://localhost:4321/" 
          target="_blank" 
          rel="noopener noreferrer"
          className="snyk-button-secondary flex items-center"
        >
          <ExternalLink className="w-4 h-4 mr-2" />
          Open in New Tab
        </a>
      </div>

      <div className="bg-ui-card rounded-lg shadow-sm border border-ui-border overflow-hidden h-[80vh] relative">
         {/* Loading State */}
         {!iframeLoaded && (
          <div className="absolute inset-0 flex flex-col items-center justify-center bg-ui-bg z-10">
            <div className="w-8 h-8 border-4 border-brand-primary border-t-transparent rounded-full animate-spin mb-4"></div>
            <p className="text-ui-text-muted font-medium">Loading Privacy Suite...</p>
          </div>
        )}
        
        <iframe
          src="http://localhost:4321/"
          title="Privacy Tools"
          className="w-full h-full border-0"
          onLoad={() => setIframeLoaded(true)}
        />
      </div>
    </div>
  );
}
