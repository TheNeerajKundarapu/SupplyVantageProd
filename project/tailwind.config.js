/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        // Enterprise/Snyk-like Palette
        brand: {
          primary: 'var(--color-brand-primary)', // Deep Purple
          secondary: 'var(--color-brand-secondary)', // Teal
          dark: '#1e1e2f', // Dark Sidebar
          light: '#f4f4f6', // Light Background
        },
        ui: {
          bg: 'var(--color-ui-bg)',
          card: 'var(--color-ui-card)',
          border: 'var(--color-ui-border)',
          text: {
            main: 'var(--color-text-main)',
            muted: 'var(--color-text-muted)',
          }
        },
        status: {
          success: '#10b981', // Green
          warning: '#f59e0b', // Orange
          danger: '#ef4444', // Red
          info: '#3b82f6', // Blue
        }
      },
      fontFamily: {
        sans: ['"Inter"', 'system-ui', 'sans-serif'],
        mono: ['"Fira Code"', 'monospace'],
      },
      boxShadow: {
        'card': '0 1px 3px rgba(0,0,0,0.1), 0 1px 2px rgba(0,0,0,0.06)',
        'card-hover': '0 4px 6px -1px rgba(0,0,0,0.1), 0 2px 4px -1px rgba(0,0,0,0.06)',
      }
    },
  },
  plugins: [],
};
