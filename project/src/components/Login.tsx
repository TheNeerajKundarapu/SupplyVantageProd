import React, { useState } from 'react';
import { Shield, Mail, Lock } from 'lucide-react';

const users = [
  { email: 'admin@supplyvantage.in', password: 'admin123', role: 'admin' },
  { email: 'user@supplyvantage.com', password: 'user123', role: 'user' }
];

interface LoginProps {
  onLoginSuccess: (user: { email: string; role: string }) => void;
}

const Login = ({ onLoginSuccess }: LoginProps) => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();

    const matchedUser = users.find(
      (u) => u.email === email && u.password === password
    );

    if (matchedUser) {
      onLoginSuccess({ email: matchedUser.email, role: matchedUser.role });
    } else {
      setError('Invalid email or password');
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-ui-bg px-4 transition-colors duration-200">
      <div className="max-w-md w-full bg-ui-card rounded-lg shadow-card p-8 border border-ui-border">
        <div className="flex justify-center mb-6">
          <div className="p-3 bg-brand-primary/10 rounded-full">
            <Shield className="w-8 h-8 text-brand-primary" />
          </div>
        </div>
        <h2 className="text-2xl font-bold text-center text-ui-text-main mb-2">
          Log in to SupplyVantage
        </h2>
        <p className="text-center text-ui-text-muted text-sm mb-8">
          Securely manage your software supply chain
        </p>

        <form onSubmit={handleSubmit} className="space-y-6">
          {error && (
            <div className="bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-600 dark:text-red-400 p-3 rounded text-center text-sm">
              {error}
            </div>
          )}

          <div>
            <label className="block text-ui-text-main font-medium mb-2 text-sm">Email Address</label>
            <div className="relative">
              <Mail className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 dark:text-gray-500 w-5 h-5" />
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full pl-10 pr-4 py-2 bg-ui-bg border border-ui-border rounded-md text-ui-text-main focus:outline-none focus:ring-2 focus:ring-brand-primary/20 focus:border-brand-primary transition-colors placeholder-gray-400 dark:placeholder-gray-600"
                placeholder="you@example.com"
                required
              />
            </div>
          </div>

          <div>
            <label className="block text-ui-text-main font-medium mb-2 text-sm">Password</label>
            <div className="relative">
              <Lock className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 dark:text-gray-500 w-5 h-5" />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full pl-10 pr-4 py-2 bg-ui-bg border border-ui-border rounded-md text-ui-text-main focus:outline-none focus:ring-2 focus:ring-brand-primary/20 focus:border-brand-primary transition-colors placeholder-gray-400 dark:placeholder-gray-600"
                placeholder="••••••••"
                required
              />
            </div>
          </div>

          <button
            type="submit"
            className="w-full bg-brand-primary text-white font-semibold py-2 px-4 rounded-md hover:bg-brand-primary/90 transition-colors shadow-sm"
          >
            Log In
          </button>
        </form>
        
        <div className="mt-6 text-center text-sm text-ui-text-muted">
          <p>Don't have an account? <a href="#" className="text-brand-primary font-medium hover:underline">Sign up</a></p>
        </div>
      </div>
    </div>
  );
};

export default Login;
