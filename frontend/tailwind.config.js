/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        surface: '#0f172a',
        'surface-2': '#1e293b',
        'surface-3': '#334155',
        accent: '#6366f1',
      },
    },
  },
}
