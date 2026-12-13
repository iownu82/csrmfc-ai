# CSRMFC AI — Demo Mode Reference

Demo mode exists for one purpose: handing a prospect a working UI they can
click through without provisioning them Cognito users or wiring real backend
infra. It is OFF by default and requires explicit opt-in at build time.

## Building for production (customer bundle)

```bash
cd ~/Documents/csrmfc-ai
npm run build
# or with explicit env:
VITE_DEMO_MODE=0 npm run build
```

Verification (should return no matches):
```bash
grep -r 'DemoAdmin2026' dist/
grep -r 'Demo MFA code' dist/
```

## Building for sales-demo / developer walk-through

```bash
VITE_DEMO_MODE=1 npm run build
```

Deploy artifacts to the demo CloudFront distribution — NOT the production one.
See `docs/hosting-policy.md` for the segregation rule.

## Seeding real Cognito demo users (recommended over hard-coded fixtures)

When a prospect needs real backend-connected accounts (not localStorage),
provision them in Cognito with short-lived passwords:

```bash
export POOL_ID=us-gov-west-1_0VaQnbcFH
export CLIENT_ID=anrf7jlfgfevp7c6esu705p7k

# Create a demo ISSM
aws cognito-idp admin-create-user \
  --user-pool-id $POOL_ID \
  --username demo-issm@example.gov \
  --user-attributes \
    Name=email,Value=demo-issm@example.gov \
    Name=email_verified,Value=true \
    Name=custom:role,Value=issm \
    Name=custom:tenant_id,Value=ballard-is3 \
  --temporary-password "$(openssl rand -base64 18)"

# Set a short-lived permanent password (rotate after demo)
aws cognito-idp admin-set-user-password \
  --user-pool-id $POOL_ID \
  --username demo-issm@example.gov \
  --password 'DemoP@ssword!NotForProd' \
  --permanent

# Enroll MFA (TOTP) for the demo user — scan the QR with Google Auth
aws cognito-idp admin-set-user-mfa-preference \
  --user-pool-id $POOL_ID \
  --username demo-issm@example.gov \
  --software-token-mfa-settings Enabled=true,PreferredMfa=true
```

After the demo:

```bash
# Disable the account (preserves audit trail)
aws cognito-idp admin-disable-user \
  --user-pool-id $POOL_ID \
  --username demo-issm@example.gov

# Or delete entirely
aws cognito-idp admin-delete-user \
  --user-pool-id $POOL_ID \
  --username demo-issm@example.gov
```

## Current build-mode gate locations

All demo code paths in the codebase are gated by `DEMO_MODE_ENABLED` imported
from `src/env.js`:

| File | Gate | Purpose |
|---|---|---|
| `src/components/Auth.jsx` | demo login path, MFA `000000`, Quick Demo UI | 3 user fixtures |
| `src/components/AdminConsole.jsx` | account-unlock PIN check | `000000` → gated |
| `src/services/rsaService.js` | RSA SecurID demo fallback | `000000` → gated |
| `src/components/SetupPage.jsx` | demo-code display text | render gate |
| `src/components/ISSOInviteAcceptance.jsx` | demo-code display text | render gate |

Added a new file: run `grep -r "DEMO_MODE_ENABLED" src/` to find all gate uses.
