import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App.jsx'
import { migrateLocalStorageToSession } from './auth/sessionStorageAdapter.js'

// H-8: One-shot token-storage migration. A user who had a session in a
// pre-H-8 build has Cognito tokens sitting in localStorage; move them into
// sessionStorage before any auth code reads current-session state so they
// don't get logged out on upgrade. Safe + idempotent for everyone else.
migrateLocalStorageToSession()

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
)
