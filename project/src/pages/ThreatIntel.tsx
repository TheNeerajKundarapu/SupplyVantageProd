import React, { useEffect, useState } from 'react';
import { Newspaper, ExternalLink, Calendar, Rss } from 'lucide-react';

interface FeedItem {
  title: string;
  link: string;
  pubDate: string;
  contentSnippet: string;
  source: string;
}

const RSS_FEEDS = [
  { url: 'https://api.rss2json.com/v1/api.json?rss_url=https://thehackernews.com/rss', source: 'The Hacker News' },
  { url: 'https://api.rss2json.com/v1/api.json?rss_url=https://www.darkreading.com/rss.xml', source: 'Dark Reading' },
  { url: 'https://api.rss2json.com/v1/api.json?rss_url=https://krebsonsecurity.com/feed', source: 'Krebs on Security' },
];

const ThreatIntel = () => {
  const [newsItems, setNewsItems] = useState<FeedItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    const fetchAllFeeds = async () => {
      setIsLoading(true);
      let allItems: FeedItem[] = [];

      for (const feed of RSS_FEEDS) {
        try {
          const response = await fetch(feed.url);
          const data = await response.json();
          const feedItems = (data.items || []).map((item: any) => ({
            title: item.title,
            link: item.link,
            pubDate: item.pubDate,
            contentSnippet: item.description?.slice(0, 200) || '',
            source: feed.source
          }));
          allItems = [...allItems, ...feedItems];
        } catch (err) {
          console.error(`Error fetching ${feed.source}`, err);
        }
      }

      // Sort by date descending
      allItems.sort((a, b) => new Date(b.pubDate).getTime() - new Date(a.pubDate).getTime());
      setNewsItems(allItems.slice(0, 10)); // Top 10 headlines
      setIsLoading(false);
    };

    fetchAllFeeds();
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
           <h1 className="text-2xl font-bold text-ui-text-main">Threat Intelligence</h1>
           <p className="text-ui-text-muted mt-1">Real-time cybersecurity news and alerts</p>
        </div>
        <div className="flex items-center text-sm text-ui-text-muted">
          <Rss className="w-4 h-4 mr-2" />
          Live Feeds Active
        </div>
      </div>

      {isLoading ? (
        <div className="flex justify-center items-center h-64">
           <div className="w-8 h-8 border-4 border-brand-primary border-t-transparent rounded-full animate-spin"></div>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {newsItems.map((item, idx) => (
            <div key={idx} className="bg-ui-card rounded-lg shadow-sm border border-ui-border p-6 hover:shadow-md transition-shadow flex flex-col h-full">
              <div className="flex justify-between items-start mb-4">
                 <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-300">
                   {item.source}
                 </span>
                 <span className="text-xs text-ui-text-muted flex items-center">
                   <Calendar className="w-3 h-3 mr-1" />
                   {new Date(item.pubDate).toLocaleDateString()}
                 </span>
              </div>
              
              <h3 className="text-lg font-bold text-ui-text-main mb-3 line-clamp-2">{item.title}</h3>
              <p className="text-sm text-gray-600 dark:text-gray-400 mb-4 flex-grow line-clamp-3">
                {item.contentSnippet.replace(/<[^>]*>?/gm, '')}
                {/* Strip HTML tags if any */}
              </p>
              
              <a 
                href={item.link} 
                target="_blank" 
                rel="noopener noreferrer" 
                className="mt-auto inline-flex items-center text-sm font-medium text-brand-primary hover:text-brand-secondary"
              >
                Read Full Article <ExternalLink className="w-3 h-3 ml-1" />
              </a>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export default ThreatIntel;
