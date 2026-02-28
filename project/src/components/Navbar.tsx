import React, { useState } from 'react';
import { Bell, Settings, User, LogOut, Search, HelpCircle, Moon, Sun, X, Check } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { useNotification } from '../context/NotificationContext';

interface NavbarProps {
  isLoggedIn: boolean;
  onLogout: () => void;
  isDarkMode: boolean;
  toggleTheme: () => void;
}

const Navbar = ({ isLoggedIn, onLogout, isDarkMode, toggleTheme }: NavbarProps) => {
  const navigate = useNavigate();
  const { notifications, unreadCount, markAsRead, clearNotifications } = useNotification();
  const [searchTerm, setSearchTerm] = useState('');
  const [showNotifications, setShowNotifications] = useState(false);

  const handleSearch = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      const term = searchTerm.toLowerCase().trim();
      
      // Navigation mapping logic
      if (term.includes('osint') || term.includes('tools')) {
        navigate('/osint');
      } else if (['web enum', 'subfinder', 'katana', 'fuzz', 'curl', 'enumeration'].some(k => term.includes(k))) {
        navigate('/web-enum');
      } else if (term.includes('privacy')) {
        navigate('/privacy-tools');
      } else if (term.includes('map') || term.includes('attack')) {
        navigate('/attack-map');
      } else if (term.includes('sbom') || term.includes('vuln')) {
        navigate('/sbom');
      } else if (term.includes('threat') || term.includes('intel')) {
        navigate('/threat-intel');
      } else if (term.includes('secure') || term.includes('coding')) {
        navigate('/secure-coding');
      } else if (term.includes('support') || term.includes('help')) {
        navigate('/support');
      } else if (term.includes('dashboard') || term === 'home') {
        navigate('/');
      }
    }
  };

  const toggleNotifications = () => {
    setShowNotifications(!showNotifications);
  };

  return (
    <nav className="bg-ui-card border-b border-ui-border px-8 py-3 sticky top-0 z-20 flex items-center justify-between shadow-sm h-16 transition-colors duration-200">
      {/* Left: Search */}
      <div className="flex items-center w-full max-w-xl">
        <div className="relative w-full">
          <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 w-4 h-4" />
          <input
            type="search"
            placeholder="Search tools (e.g., 'web enum', 'osint')..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            onKeyDown={handleSearch}
            className="w-full pl-10 pr-4 py-2 bg-ui-bg border border-ui-border rounded-md text-sm text-ui-text-main focus:outline-none focus:bg-ui-card focus:border-brand-primary focus:ring-1 focus:ring-brand-primary transition-all duration-200 placeholder-gray-400"
          />
        </div>
      </div>
      
      {/* Right: Actions */}
      {isLoggedIn ? (
        <div className="flex items-center space-x-6">
          {/* Theme Toggle */}
          <button 
            onClick={toggleTheme}
            className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200 transition-colors"
            title={isDarkMode ? "Switch to Light Mode" : "Switch to Dark Mode"}
          >
            {isDarkMode ? <Sun className="w-5 h-5" /> : <Moon className="w-5 h-5" />}
          </button>

          {/* Help */}
          <button className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200 transition-colors">
            <HelpCircle className="w-5 h-5" />
          </button>

          {/* Notifications */}
          <div className="relative">
            <button 
              onClick={toggleNotifications}
              className="relative text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200 transition-colors"
            >
              <Bell className="w-5 h-5" />
              {unreadCount > 0 && (
                <span className="absolute -top-1 -right-1 bg-status-danger text-white text-[10px] font-bold rounded-full w-4 h-4 flex items-center justify-center">
                  {unreadCount}
                </span>
              )}
            </button>

            {/* Notification Dropdown */}
            {showNotifications && (
              <div className="absolute right-0 mt-2 w-80 bg-ui-card border border-ui-border rounded-lg shadow-xl z-50 overflow-hidden">
                <div className="p-3 border-b border-ui-border flex justify-between items-center bg-ui-bg">
                  <h3 className="font-semibold text-sm text-ui-text-main">Notifications</h3>
                  {notifications.length > 0 && (
                    <button 
                      onClick={clearNotifications}
                      className="text-xs text-brand-primary hover:text-brand-secondary"
                    >
                      Clear all
                    </button>
                  )}
                </div>
                <div className="max-h-80 overflow-y-auto">
                  {notifications.length === 0 ? (
                    <div className="p-4 text-center text-sm text-gray-500">
                      No notifications
                    </div>
                  ) : (
                    notifications.map(notification => (
                      <div 
                        key={notification.id} 
                        className={`p-3 border-b border-ui-border hover:bg-ui-bg transition-colors ${notification.read ? 'opacity-60' : 'bg-brand-primary/5'}`}
                        onClick={() => markAsRead(notification.id)}
                      >
                        <div className="flex justify-between items-start">
                          <p className="text-sm text-ui-text-main">{notification.message}</p>
                          {!notification.read && <span className="w-2 h-2 bg-brand-primary rounded-full mt-1 flex-shrink-0"></span>}
                        </div>
                        <span className="text-xs text-gray-500 mt-1 block">
                          {new Date(notification.timestamp).toLocaleTimeString()}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>
          
          <div className="h-6 w-px bg-gray-200 dark:bg-gray-700 mx-2"></div>

          {/* Profile Dropdown */}
          <div className="flex items-center space-x-3 group cursor-pointer">
            <div className="w-8 h-8 bg-brand-primary/10 rounded-full flex items-center justify-center text-brand-primary font-bold text-sm">
              AD
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-medium text-ui-text-main leading-none">Admin User</span>
              <span className="text-xs text-gray-500 dark:text-gray-400 mt-0.5">Organization Owner</span>
            </div>
            
            {/* Logout */}
            <button
              onClick={onLogout}
              className="ml-4 text-gray-400 hover:text-status-danger transition-colors"
              title="Logout"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      ) : (
        <button className="snyk-button">
          Login
        </button>
      )}
    </nav>
  );
};

export default Navbar;
