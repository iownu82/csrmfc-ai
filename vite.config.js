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

// ─── Content Security Policy (H-8) ───────────────────────────────────────────
// CSP is the single strongest browser-side XSS defense available. A strict
// CSP makes an attacker-injected <script>...</script> payload a no-op even
// if the app has an XSS bug that would otherwise execute it.
//
// Two profiles:
//   - Dev (ctx.server set): loose enough for Vite HMR (ws:/wss: for
//     hot-module-reload, 'unsafe-eval' for source maps, localhost origins).
//     Still rejects inline JS without a nonce, still blocks object-src and
//     frame-ancestors.
//   - Prod (build): strict. Only self-hosted scripts. Only our API + the
//     FIPS Cognito endpoints as connect targets. No inline scripts. No
//     eval. No embedding by third parties. upgrade-insecure-requests on.
//
// This is BROWSER-ENFORCED — the backend API responses carry their own CSP
// via responses.py (defense in depth).
//
// Federal compliance:
//   SC-7       Boundary Protection — limits network origins the browser
//              can contact to the API and Cognito only
//   SI-10      Information Input Validation — browser rejects script
//              injection outside the allowlist
//   SI-10(5)   Restrict Inputs to Trusted Sources — connect-src allowlist
//   SA-15      Development Process, Standards, and Tools — static CSP in VCS
//   SI-16      Memory Protection — object-src 'none' blocks plugin memory
//              access vectors (Flash/Java)
//   AC-4       Information Flow Enforcement — form-action + base-uri
//              prevent client-side redirect hijacking

function buildCsp({ isDev }) {
  // Hosts the browser is allowed to reach.
  // Prod: tight — our API, our Cognito pool, no wildcards beyond app subdomain.
  // Dev:  looser — plus ws:/wss: for Vite HMR, localhost:* for dev server.
  const connectProd = [
    "'self'",
    "https://api.csrmfc.com",
    "https://*.csrmfc.com",
    "https://cognito-idp-fips.us-gov-west-1.amazonaws.com",
    "https://cognito-identity-fips.us-gov-west-1.amazonaws.com",
  ].join(' ')

  const connectDev = [
    "'self'",
    "ws:",
    "wss:",
    "http://localhost:*",
    "https://*.csrmfc.com",
    "https://cognito-idp-fips.us-gov-west-1.amazonaws.com",
    "https://cognito-identity-fips.us-gov-west-1.amazonaws.com",
  ].join(' ')

  // 'unsafe-inline' on style-src is a known compromise for React — React
  // injects inline styles via style= attributes and small <style> tags for
  // CSS-in-JS. Mitigation: style-src injection is far less dangerous than
  // script-src injection (can't exfiltrate, can only exfil via CSS-based
  // side channels which are impractical). Modern alternative is nonces,
  // but requires a server-side render; we're a static SPA.
  const scriptProd = ["'self'"].join(' ')
  const scriptDev = ["'self'", "'unsafe-eval'"].join(' ') // Vite sourcemaps

  // Directives shared across both profiles.
  const shared = [
    "default-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "worker-src 'self'",
    "manifest-src 'self'",
  ]

  const directives = isDev
    ? [
        ...shared,
        `script-src ${scriptDev}`,
        `connect-src ${connectDev}`,
      ]
    : [
        ...shared,
        `script-src ${scriptProd}`,
        `connect-src ${connectProd}`,
        'upgrade-insecure-requests',
        // Report CSP violations (dedicated API route to be wired in a
        // follow-up Lambda — kept inert until then).
        // 'report-uri /api/csp-report',
      ]

  return directives.join('; ') + ';'
}

function cspPlugin() {
  return {
    name: 'inject-csp',
    transformIndexHtml(html, ctx) {
      const isDev = ctx?.server != null
      const csp = buildCsp({ isDev })
      const meta = `<meta http-equiv="Content-Security-Policy" content="${csp}" />`
      // Insert after <meta charset> so CSP is applied before any other
      // meta directives.
      return html.replace(
        /<meta\s+charset=["']UTF-8["']\s*\/?>/i,
        (match) => `${match}\n    ${meta}`,
      )
    },
  }
}

export default defineConfig({
  plugins: [react(), cspPlugin()],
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
      {
        find: /^\.\.\/demo\/networkScannerFixtures\.js$/,
        replacement: path.resolve(__dirname, 'src/demo/networkScannerFixtures.stub.js'),
      },
      {
        find: /^\.\.\/demo\/dashboardFixtures\.js$/,
        replacement: path.resolve(__dirname, 'src/demo/dashboardFixtures.stub.js'),
      },
      // Internal planning pages (Deployment Guide, Product Roadmap): App.jsx
      // imports ./demo/internalPages.jsx; production gets null components.
      {
        find: /^\.\/demo\/internalPages\.jsx$/,
        replacement: path.resolve(__dirname, 'src/demo/internalPages.stub.jsx'),
      },
      // Generic rule: any ../demo/<name>Fixtures.js resolves to its .stub.js.
      // A fixture added without a stub fails the production build (fail closed).
      {
        find: /^\.\.\/demo\/(\w+Fixtures)\.js$/,
        replacement: path.resolve(__dirname, 'src/demo') + '/$1.stub.js',
      },
    ],
  },
})
