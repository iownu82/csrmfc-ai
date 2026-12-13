# audit-logs — Deploy Recipe

First GovCloud deploy of a CSRMFC AI backend route. Every step is manual and
reviewed by Fredrick — per the SANS mode rule, no autonomous agent runs
Terraform apply or Lambda deploys against GovCloud.

Target environment: `us-gov-west-1`, Cognito pool `us-gov-west-1_0VaQnbcFH`,
RDS instance `csrmfc-db-prod`.

---

## 0. Prereqs (one-time)

```bash
# AWS CLI pointed at GovCloud
aws configure --profile csrmfc-gov       # region us-gov-west-1
export AWS_PROFILE=csrmfc-gov

# SAM CLI installed (brew install aws-sam-cli)
sam --version                            # need >= 1.100

# Confirm you can see the target pool and DB
aws cognito-idp describe-user-pool --user-pool-id us-gov-west-1_0VaQnbcFH
aws rds describe-db-instances --db-instance-identifier csrmfc-db-prod \
    --query 'DBInstances[0].Endpoint'
```

Record for later:
- **API account ID** (for Cognito ARN): `aws sts get-caller-identity --query Account --output text`
- **RDS endpoint**: from the describe above
- **VPC subnets**: the private subnets that can reach RDS
- **VPC security groups**: one that allows Lambda → RDS 5432 and Lambda → Secrets Manager

---

## 1. Apply the RDS schema migration

The migration is at `backend-lambdas/_shared/migrations/001_audit_logs.sql`.
It creates the `audit_log` table and the `audit_app` role, grants
INSERT+SELECT only (no UPDATE/DELETE — AU-9 enforcement).

### 1a. Connect to RDS from a bastion or local via session manager

```bash
# Option A: EC2 bastion in the same VPC
ssh -L 5432:csrmfc-db-prod.xxxx.us-gov-west-1.rds.amazonaws.com:5432 bastion.example.gov

# Option B: SSM session manager with port forwarding (no bastion needed)
aws ssm start-session \
    --target i-INSTANCEID \
    --document-name AWS-StartPortForwardingSessionToRemoteHost \
    --parameters host=csrmfc-db-prod.xxxx.us-gov-west-1.rds.amazonaws.com,portNumber=5432,localPortNumber=5432

# Option C: your existing path — use whatever you already have working.
```

### 1b. Apply the migration

```bash
# From the project root
psql "host=localhost port=5432 dbname=csrmfc user=master_user sslmode=require" \
     -f backend-lambdas/_shared/migrations/001_audit_logs.sql

# Verify
psql "host=localhost port=5432 dbname=csrmfc user=master_user sslmode=require" \
     -c "\d audit_log" \
     -c "\dp audit_log"
```

Expected: table with 15 columns, 4 indexes, `audit_app` role with
`arwd/master_user` permissions (a=INSERT, r=SELECT; d/u NOT granted).

### 1c. Set the audit_app password

```bash
psql "host=localhost port=5432 dbname=csrmfc user=master_user sslmode=require" \
     -c "ALTER ROLE audit_app WITH PASSWORD '<GENERATE A 32-CHAR PASSWORD>'"
```

Generate the password with: `openssl rand -base64 32 | tr -d '/+=' | head -c 32`

---

## 2. Store the DB credentials in Secrets Manager

```bash
aws secretsmanager create-secret \
    --name csrmfc/audit_app/db \
    --description "Postgres credentials for audit-logs Lambda" \
    --secret-string '{"username":"audit_app","password":"<THE PASSWORD FROM STEP 1c>"}' \
    --kms-key-id alias/aws/secretsmanager

# Record the ARN — needed for the SAM deploy
aws secretsmanager describe-secret --secret-id csrmfc/audit_app/db \
    --query 'ARN' --output text
```

---

## 3. Build and deploy the Lambda

```bash
cd backend-lambdas/audit-logs

# One-time: copy _shared modules into the build context
# (Lambda bundles everything in the CodeUri folder. _shared lives one level
# up so it isn't auto-included. Simplest fix: symlink or copy at build time.)
cp ../_shared/*.py .

# Build
sam build -t template.yaml

# First-time deploy — answers get saved to samconfig.toml
sam deploy --guided \
    --stack-name csrmfc-audit-logs-dev \
    --region us-gov-west-1 \
    --capabilities CAPABILITY_IAM \
    --parameter-overrides \
        Environment=dev \
        CognitoUserPoolArn=arn:aws-us-gov:cognito-idp:us-gov-west-1:<ACCOUNT_ID>:userpool/us-gov-west-1_0VaQnbcFH \
        CognitoUserPoolId=us-gov-west-1_0VaQnbcFH \
        CognitoClientId=anrf7jlfgfevp7c6esu705p7k \
        DbHost=csrmfc-db-prod.xxxx.us-gov-west-1.rds.amazonaws.com \
        DbName=csrmfc \
        DbSecretArn=<THE ARN FROM STEP 2> \
        VpcSubnetIds=subnet-aaa,subnet-bbb \
        VpcSecurityGroupIds=sg-ccc
```

SAM will prompt for each parameter if you leave it off; use `--guided`
the first time and `sam deploy` without flags thereafter.

Capture the `ApiEndpoint` output — looks like
`https://abc123.execute-api.us-gov-west-1.amazonaws.com/dev` — you'll
need it for the frontend `.env`.

---

## 4. Wire the frontend

In `~/Documents/csrmfc-ai/.env.local` (create if missing):

```env
VITE_COGNITO_POOL_ID=us-gov-west-1_0VaQnbcFH
VITE_COGNITO_CLIENT_ID=anrf7jlfgfevp7c6esu705p7k
VITE_API_URL=https://abc123.execute-api.us-gov-west-1.amazonaws.com/dev
VITE_AWS_REGION=us-gov-west-1
```

Restart Vite: `npm run dev`. The app should now show the "SIGN IN" form
instead of the demo buttons (because `BACKEND_CONFIGURED=true` with all
three vars present).

---

## 5. Smoke test

### 5a. Get a Cognito token

Easiest path — sign in through the real app once a user exists in the pool:

```bash
aws cognito-idp admin-create-user \
    --user-pool-id us-gov-west-1_0VaQnbcFH \
    --username admin@ballardis3.com \
    --user-attributes Name=email,Value=admin@ballardis3.com Name=email_verified,Value=true \
    --temporary-password 'Temp-Password-1!'

# Set a permanent password
aws cognito-idp admin-set-user-password \
    --user-pool-id us-gov-west-1_0VaQnbcFH \
    --username admin@ballardis3.com \
    --password '<PICK A REAL PASSWORD>' \
    --permanent
```

Then in the running frontend, hit the SIGN IN form with those credentials.
Open DevTools → Network tab → look for a request to `/audit` — the request
should carry a `Bearer <jwt>` header in `Authorization`.

### 5b. Direct curl against the API

```bash
# Exchange credentials for an ID token
TOKEN=$(aws cognito-idp initiate-auth \
    --client-id anrf7jlfgfevp7c6esu705p7k \
    --auth-flow USER_PASSWORD_AUTH \
    --auth-parameters USERNAME=admin@ballardis3.com,PASSWORD='<THE REAL PASSWORD>' \
    --query 'AuthenticationResult.IdToken' --output text)

# POST an audit event
curl -X POST "$API_URL/audit" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"action":"deploy.smoke-test","target_type":"deployment","details":{"deployed_by":"fred"}}'

# GET recent events
curl -H "Authorization: Bearer $TOKEN" "$API_URL/audit?limit=10"
```

Expected:
- POST returns `201 Created` with `{"id": 1, "created_at": "..."}`.
- GET returns `{"events": [...], "count": 1}`.
- Without the Authorization header: `401 Unauthorized`.

### 5c. Verify in RDS

```bash
psql ... -c "SELECT id, actor_id, action, created_at FROM audit_log ORDER BY id DESC LIMIT 5"
```

---

## 6. Rollback

If anything breaks:

```bash
# Delete the whole stack (removes Lambda + API Gateway + IAM role)
sam delete --stack-name csrmfc-audit-logs-dev --region us-gov-west-1

# Drop the table (leave the role; cheap to re-grant)
psql ... -c "DROP TABLE IF EXISTS audit_log"

# Remove the secret (7-day recovery window by default)
aws secretsmanager delete-secret --secret-id csrmfc/audit_app/db

# Remove the env vars from .env.local, restart Vite — app falls back to demo mode
```

The frontend `auditLogger.js` has a tri-path fallback: if `/audit` returns
an error, it writes to Supabase (if configured) or localStorage (always),
so a backend outage does not break the UI.

---

## 7. What comes next

Once this works end-to-end, the same pattern deploys `poam` and `sprs`:

- Copy `backend-lambdas/audit-logs/` to `backend-lambdas/poam/` and
  `backend-lambdas/sprs/`, swap the handler logic, add the SQL migrations
  (`002_poam.sql`, `003_sprs.sql`).
- Reuse the same `_shared/` modules — no changes needed there.
- Reuse the same Cognito authorizer, same Secrets Manager secret
  (same `audit_app` role gets extended with SELECT/INSERT/UPDATE on the
  new tables — never DELETE).

Step 9 of the Supabase migration (delete `src/supabase.js`) can only run
once all three endpoints (audit, poam, sprs) are live and verified.
