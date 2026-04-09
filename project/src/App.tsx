import React, { useState, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import Sidebar from './components/Sidebar';
import Navbar from './components/Navbar';
import Login from './components/Login';
import Dashboard from './pages/Dashboard';
import PrivacyTools from './pages/PrivacyTool';
import AttackMap from './pages/AttackMap';
import OsintTools from './pages/OsintTools';
import ThreatIntel from './pages/ThreatIntel';
import COC from './pages/SecureCoding';
import WebEnum from './pages/Enumeration';
import Support from './pages/Support';
import SBOM from './pages/SBOM';
import SecureDepTriage from './pages/SecureDepTriage';
import { NotificationProvider } from './context/NotificationContext';

function App() {
  // ✅ Theme Management
  const [isDarkMode, setIsDarkMode] = useState(() => {
    if (typeof window !== 'undefined') {
      return localStorage.getItem('theme') === 'dark' || 
        (!localStorage.getItem('theme') && window.matchMedia('(prefers-color-scheme: dark)').matches);
    }
    return false;
  });

  useEffect(() => {
    if (isDarkMode) {
      document.documentElement.classList.add('dark');
      localStorage.setItem('theme', 'dark');
    } else {
      document.documentElement.classList.remove('dark');
      localStorage.setItem('theme', 'light');
    }
  }, [isDarkMode]);

  const toggleTheme = () => setIsDarkMode(!isDarkMode);

  // ✅ Store logged-in user
  const [user, setUser] = useState<{ email: string; role: string } | null>(() => {
    try {
      const savedUser = localStorage.getItem('supplyvantage_user');
      return savedUser ? JSON.parse(savedUser) : null;
    } catch (error) {
      console.error('Failed to restore session:', error);
      return null;
    }
  });
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  // ✅ Called when login succeeds
  const handleLoginSuccess = (userData: { email: string; role: string }) => {
    localStorage.setItem('supplyvantage_user', JSON.stringify(userData));
    setUser(userData);
  };

  const handleLogout = () => {
    localStorage.removeItem('supplyvantage_user');
    setUser(null);
  };

  // ✅ Show login screen if not logged in
  if (!user) {
    return <Login onLoginSuccess={handleLoginSuccess} />;
  }

  return (
    <Router>
      <NotificationProvider>
        <div className="flex h-screen bg-ui-bg text-ui-text-main overflow-hidden font-sans transition-colors duration-200">
          <div className="relative z-20 flex h-full w-full">
            <Sidebar
              isCollapsed={sidebarCollapsed}
              onToggle={() => setSidebarCollapsed(!sidebarCollapsed)}
            />
            <div className="flex-1 flex flex-col overflow-hidden relative">
              <div className="z-10 relative flex flex-col h-full">
                <Navbar
                  isLoggedIn={!!user}
                  onLogout={handleLogout}
                  isDarkMode={isDarkMode}
                  toggleTheme={toggleTheme}
                />
                <main className="flex-1 overflow-y-auto p-8">
                  <div className="max-w-7xl mx-auto w-full">
                    <Routes>
                      <Route path="/" element={<Dashboard />} />
                      <Route path="/privacy-tools" element={<PrivacyTools />} />
                      <Route path="/attack-map" element={<AttackMap />} />
                      <Route path="/osint" element={<OsintTools />} />
                      <Route path="/sbom" element={<SBOM />} />
                      <Route path="/securedep" element={<SecureDepTriage />} />
                      <Route path="/web-enum" element={<WebEnum />} />
                      <Route path="/threat-intel" element={<ThreatIntel />} />
                      <Route path="/secure-coding" element={<COC />} />
                      <Route path="/support" element={<Support />} />
                      <Route path="*" element={<Navigate to="/" replace />} />
                    </Routes>
                  </div>
                </main>
              </div>
            </div>
          </div>
        </div>
      </NotificationProvider>
    </Router>
  );
}

export default App;
