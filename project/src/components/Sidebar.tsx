import React from 'react';
import { NavLink } from 'react-router-dom';
import { 
  LayoutDashboard, 
  Globe, 
  Search, 
  Shield, 
  HeadphonesIcon,
  AlertTriangle,
  ChevronLeft,
  Bolt,
  Bug,
  ChevronRight,
  FileText
} from 'lucide-react';

interface SidebarProps {
  isCollapsed: boolean;
  onToggle: () => void;
}

const Sidebar = ({ isCollapsed, onToggle }: SidebarProps) => {
  const navItems = [
    { path: '/', icon: LayoutDashboard, label: 'Dashboard' },
    { path: '/attack-map', icon: Globe, label: 'Attack Map' },
    { path: '/privacy-tools', icon: Bolt, label: 'Privacy Tools' },
    { path: '/osint', icon: Search, label: 'OSINT Tools' },
    { path: '/sbom', icon: FileText, label: 'SBOM Manager' },
    { path: '/web-enum', icon: Bug, label: 'Web Enumeration' },
    { path: '/threat-intel', icon: AlertTriangle, label: 'Threat Intel' },
    { path: '/secure-coding', icon: Bug, label: 'Cyber Security COC' },
    { path: '/support', icon: HeadphonesIcon, label: 'Support' },
  ];

  return (
    <div className={`bg-brand-dark text-white border-r border-ui-border/10 transition-all duration-300 relative flex flex-col ${isCollapsed ? 'w-20' : 'w-64'} z-30`}>
      {/* Header */}
      <div className="flex items-center p-6 h-16 border-b border-ui-border/10">
        <Shield className="w-8 h-8 text-brand-secondary flex-shrink-0" />
        {!isCollapsed && (
          <span className="ml-3 text-lg font-bold tracking-wide">
            SUPPLY<span className="text-brand-secondary">VANTAGE</span>
          </span>
        )}
      </div>

      {/* Toggle Button */}
      <button
        onClick={onToggle}
        className="absolute -right-3 top-20 bg-ui-card border border-ui-border text-ui-text-muted rounded-full p-1 hover:text-brand-primary transition-all duration-200 shadow-sm z-50"
      >
        {isCollapsed ? (
          <ChevronRight className="w-3 h-3" />
        ) : (
          <ChevronLeft className="w-3 h-3" />
        )}
      </button>

      {/* Navigation */}
      <nav className="flex-1 overflow-y-auto py-6 px-3 space-y-1">
        {navItems.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            className={({ isActive }) =>
              `flex items-center ${isCollapsed ? 'justify-center' : 'px-3'} py-2.5 rounded-md transition-all duration-200 group ${
                isActive
                  ? 'bg-brand-primary text-white font-medium shadow-sm'
                  : 'text-gray-400 hover:text-white hover:bg-white/5'
              }`
            }
          >
            <item.icon className={`w-5 h-5 flex-shrink-0 ${isCollapsed ? '' : 'mr-3'}`} />
            {!isCollapsed && <span>{item.label}</span>}
          </NavLink>
        ))}
      </nav>
      
      {/* Footer */}
      {!isCollapsed && (
        <div className="p-4 border-t border-ui-border/10 text-xs text-gray-500 text-center">
          <p>v2.0.4 Enterprise</p>
        </div>
      )}
    </div>
  );
};

export default Sidebar;
