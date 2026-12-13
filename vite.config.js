import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'node:path'

// ─── Demo-mode hard-exclusion ────────────────────────────────────────────────
// CRITICAL compliance behavior: demo credentials, demo MFA code, and the
// quick-demo-login UI must not ship in the production bundle. This is
// enforced at build time by aliasing the real demo modules to inert stubs
// unless the build is explicitly opted in via VITE_DEMO_MODE=1.
//
// Opt-in demo build (dev / sales demo URL):
//   VITE_DEMO_MODE=1 npm run build
//
// Default production build (customer-shipping bundle):
//   npm run build
//     → demo modules aliased to stubs; no demo creds anywhere in dist/
//
// Audit controls touched: AC-6, IA-2, IA-5, IA-6, SI-3.
const DEMO_MODE = process.env.VITE_DEMO_MODE === '1'

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: DEMO_MODE ? [] : [
      {
        find: /^\.\.\/demo\/users\.js$/,
        replacement: path.resolve(__dirname, 'src/demo/users.stub.js'),
      },
      {
        find: /^\.\.\/demo\/DemoButtons\.jsx$/,
        replacement: path.resolve(__dirname, 'src/demo/DemoButtons.stub.jsx'),
      },
    ],
  },
})
