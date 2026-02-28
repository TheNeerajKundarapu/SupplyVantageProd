import React, { useState } from 'react';
import { Globe, ExternalLink } from 'lucide-react';

export default function OsintTools() {
  const [iframeLoaded, setIframeLoaded] = useState(false);

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
           <h1 className="text-2xl font-bold text-ui-text-main">OSINT Tools</h1>
           <p className="text-ui-text-muted mt-1">Web Check & Intelligence</p>
        </div>
      </div>

      <div className="bg-ui-card rounded-lg shadow-sm border border-ui-border overflow-hidden h-[80vh] relative">
        {/* Loading State */}
        {!iframeLoaded && (
          <div className="absolute inset-0 flex flex-col items-center justify-center bg-ui-bg z-10">
            <div className="w-8 h-8 border-4 border-brand-primary border-t-transparent rounded-full animate-spin mb-4"></div>
            <p className="text-ui-text-muted font-medium">Loading Tool...</p>
          </div>
        )}

        <iframe
          src="https://web-check.as93.net/"
          title="Embedded OSINT Tool"
          className="w-full h-full border-0"
          sandbox="allow-same-origin allow-scripts allow-popups allow-forms allow-presentation"
          onLoad={() => setIframeLoaded(true)}
        />
      </div>
    </div>
  );
}
