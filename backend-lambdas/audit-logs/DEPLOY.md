# audit-logs — Deploy Recipe

Second step after deploying the shared API Gateway stack. Every CSRMFC AI
backend route attaches to the same Gateway (see
`backend-lambdas/_shared/infra/api-gateway.yaml`), so there's one base URL
for the whole frontend.

Target environment: `us-gov-west-1`, Cognito pool `us-gov-west-1_0VaQnbcFH`,
RDS instance `csrmfc-db-prod`.

---


## 🔄 After initial deploy — code updates ship via GitHub Actions

This Lambda is named `bis3-defense-<dir>` so it's picked up automatically
by `.github/workflows/deploy-backend.yml`. After the initial `sam deploy`
has created the function, every merge to `main` that touches
`backend-lambdas/**` will:

1. Build a fresh zip bundling this handler + `_shared/` + pip-installed deps
2. Call `aws lambda update-function-code` via the `github-actions-backend-deploy`
   OIDC role
3. Publish a new version and update the `live` alias

So the typical change cycle after this first deploy is just:

```bash
# Edit handler.py
git commit -am "fix(audit-logs): whatever"
git push origin main
# GH Actions does the deploy — no sam deploy, no cp _shared/*.py, no manual steps
```

The one place `sam deploy` is still needed is when the template itself
changes (new route, new IAM permission, new Lambda env var) — those
require a CloudFormation update, which the code-update workflow can't do.

---


## 0. Prereqs (one-time)

```bash
# AWS CLI pointed at GovCloud
aws configure --profile csrmfc-gov       # region us-gov-west-1
export AWS_PROFILE=csrmfc-gov
sam --version                            # need >= 1.100

aws cognito-idp describe-user-pool --user-pool-id us-gov-west-1_0VaQnbcFH
aws rds describe-db-instances --db-instance-identifier csrmfc-db-prod \
    --query 'DBInstances[0].Endpoint'
```

Record:
- **API account ID**: `aws sts get-caller-identity --query Account --output text`
- **RDS endpoint**
- **VPC private subnets** reachable to RDS
- **Security groups** allowing Lambda → RDS 5432 + Lambda → Secrets Manager

---

## 1. Deploy the shared API Gateway (once per environment)

Skip this step if `csrmfc-api-dev` already exists.

```bash
cd backend-lambdas/_shared/infra
sam build -t api-gateway.yaml
sam deploy --guided \
    --stack-name csrmfc-api-dev \
    --region us-gov-west-1 \
    --capabilities CAPABILITY_IAM \
    --parameter-overrides \
        Environment=dev \
        CognitoUserPoolArn=arn:aws-us-gov:cognito-idp:us-gov-west-1:<ACCOUNT_ID>:userpool/us-gov-west-1_0VaQnbcFH \
        AllowedCorsOrigin='*'                  # tighten in prod to real frontend origin
```

Capture the stack outputs:

```bash
aws cloudformation describe-stacks --stack-name csrmfc-api-dev \
    --query 'Stacks[0].Outputs'
```

- `ApiEndpoint` → becomes `VITE_API_URL` in the frontend .env
- `ApiId`       → exported as `csrmfc-api-id-dev` for other stacks to import
- `/_health`    → smoke test: `curl $ApiEndpoint/_health` returns `{"status":"ok"}`

---

## 2. Apply the RDS schema migration

The migration is at `backend-lambdas/_shared/migrations/001_audit_logs.sql`.
Creates `audit_log` table + `audit_app` role, grants INSERT+SELECT only
(no UPDATE/DELETE — AU-9).

```bash
# Via SSM port forward, bastion, or whatever connection you have to RDS
psql "host=localhost port=5432 dbname=csrmfc user=master_user sslmode=require" \
     -f backend-lambdas/_shared/migrations/001_audit_logs.sql

# Verify
psql ... -c "\d audit_log"
psql ... -c "\dp audit_log"       # permissions
```

Set the `audit_app` password:

```bash
psql ... -c "ALTER ROLE audit_app WITH PASSWORD '$(openssl rand -base64 32 | tr -d '/+=' | head -c 32)'"
```

---

## 3. Store credentials in Secrets Manager

```bash
aws secretsmanager create-secret \
    --name csrmfc/audit_app/db \
    --description "Postgres credentials for audit-logs Lambda" \
    --secret-string '{"username":"audit_app","password":"<THE PASSWORD>"}' \
    --kms-key-id alias/aws/secretsmanager

aws secretsmanager describe-secret --secret-id csrmfc/audit_app/db \
    --query 'ARN' --output text   # capture the ARN
```

---

## 4. Build and deploy the Lambda

```bash
cd backend-lambdas/audit-logs
cp ../_shared/*.py .                   # bundle _shared modules into CodeUri
sam build -t template.yaml
sam deploy --guided \
    --stack-name csrmfc-audit-logs-dev \
    --region us-gov-west-1 \
    --capabilities CAPABILITY_IAM \
    --parameter-overrides \
        Environment=dev \
        CognitoUserPoolId=us-gov-west-1_0VaQnbcFH \
        CognitoClientId=anrf7jlfgfevp7c6esu705p7k \
        DbHost=<RDS ENDPOINT> \
        DbSecretArn=<SECRET ARN> \
        VpcSubnetIds=subnet-aaa,subnet-bbb \
        VpcSecurityGroupIds=sg-ccc
```

Cognito pool ID and client ID default to the dev pool — override only
for staging/prod.

### ⚠ One manual step after every route-stack deploy

Cross-stack API Gateway means SAM can't auto-redeploy the stage. New
routes land in the API spec but the deployed stage still serves the old
method set. Fix in one command:

```bash
API_ID=$(aws cloudformation describe-stacks --stack-name csrmfc-api-dev \
    --query 'Stacks[0].Outputs[?OutputKey==`ApiId`].OutputValue' --output text)
aws apigateway create-deployment --rest-api-id $API_ID --stage-name dev \
    --description "After audit-logs stack update $(date +%Y%m%dT%H%M%S)"
```

Run this every time you `sam deploy` any route stack — it's cheap, idempotent,
and skipping it leaves new routes serving 404.

---

## 5. Wire the frontend

In `~/Documents/csrmfc-ai/.env.local`:

```env
VITE_COGNITO_POOL_ID=us-gov-west-1_0VaQnbcFH
VITE_COGNITO_CLIENT_ID=anrf7jlfgfevp7c6esu705p7k
VITE_API_URL=https://<API_ID>.execute-api.us-gov-west-1.amazonaws.com/dev
VITE_AWS_REGION=us-gov-west-1
```

Restart Vite. The app should now show the SIGN IN form (not demo buttons)
because `BACKEND_CONFIGURED=true` with all three vars present.

---

## 6. Smoke test

```bash
# Create a test user in Cognito
aws cognito-idp admin-create-user \
    --user-pool-id us-gov-west-1_0VaQnbcFH \
    --username admin@ballardis3.com \
    --user-attributes Name=email,Value=admin@ballardis3.com Name=email_verified,Value=true \
    --temporary-password 'Temp-Password-1!'

aws cognito-idp admin-set-user-password \
    --user-pool-id us-gov-west-1_0VaQnbcFH \
    --username admin@ballardis3.com \
    --password '<REAL>' \
    --permanent

# Exchange for a token
TOKEN=$(aws cognito-idp initiate-auth \
    --client-id anrf7jlfgfevp7c6esu705p7k \
    --auth-flow USER_PASSWORD_AUTH \
    --auth-parameters USERNAME=admin@ballardis3.com,PASSWORD='<REAL>' \
    --query 'AuthenticationResult.IdToken' --output text)

# POST an audit event
curl -X POST "$VITE_API_URL/audit" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"action":"deploy.smoke-test","target_type":"deployment","details":{"deployed_by":"fred"}}'
# Expect 201 with {"id": 1, "created_at": "..."}

# GET
curl -H "Authorization: Bearer $TOKEN" "$VITE_API_URL/audit?limit=10"
# Expect {"events":[...], "count":1}

# Without auth
curl -X POST "$VITE_API_URL/audit" -d '{}'
# Expect 401
```

Then check RDS:

```bash
psql ... -c "SELECT id, actor_id, action, created_at FROM audit_log ORDER BY id DESC LIMIT 5"
```

---

## 7. Rollback

```bash
# Delete the Lambda stack (Gateway stays up for other routes)
sam delete --stack-name csrmfc-audit-logs-dev --region us-gov-west-1

# Drop the table
psql ... -c "DROP TABLE IF EXISTS audit_log CASCADE"

# Delete the secret (7-day recovery window by default)
aws secretsmanager delete-secret --secret-id csrmfc/audit_app/db

# Re-deploy the stage so the gone route doesn't linger as a dead integration
aws apigateway create-deployment --rest-api-id $API_ID --stage-name dev
```

Frontend `auditLogger.js` has a tri-path fallback: API → Supabase → localStorage.
A backend outage never breaks the UI.
