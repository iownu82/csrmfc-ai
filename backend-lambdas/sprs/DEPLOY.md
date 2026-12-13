# sprs — Deploy Recipe

Fourth stack, after the shared Gateway, audit-logs, and poam. Assumes
`audit-logs/DEPLOY.md` has been followed — same AWS CLI, SAM CLI, RDS
connection, VPC subnets, and security groups apply.

Once this deploys cleanly and the frontend is verified against it,
**step 9 of the Supabase migration** (delete `src/supabase.js` and
the `@supabase/supabase-js` dependency) becomes safe. All three
backend-backed services (audit, poam, sprs) will be live.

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


## 1. Apply the RDS migration

```bash
psql "host=localhost port=5432 dbname=csrmfc user=master_user sslmode=require" \
     -f backend-lambdas/_shared/migrations/003_sprs.sql

# Verify
psql ... -c "\d sprs_assessment"
psql ... -c "\dp sprs_assessment"
```

Expected:
- `sprs_assessment` table with 8 columns, PK `(org_id, system_id)`
- Trigger `trg_sprs_updated_at` present
- `sprs_app` role present with INSERT/SELECT/UPDATE but NOT DELETE

## 2. Set the sprs_app password + Secrets Manager entry

```bash
psql ... -c "ALTER ROLE sprs_app WITH PASSWORD '$(openssl rand -base64 32 | tr -d '/+=' | head -c 32)'"

aws secretsmanager create-secret \
    --name csrmfc/sprs_app/db \
    --description "Postgres credentials for sprs Lambda (sprs_app role)" \
    --secret-string '{"username":"sprs_app","password":"<THE NEW PASSWORD>"}' \
    --kms-key-id alias/aws/secretsmanager
```

## 3. Build and deploy the Lambda

```bash
cd backend-lambdas/sprs
cp ../_shared/*.py .
sam build -t template.yaml
sam deploy --guided \
    --stack-name csrmfc-sprs-dev \
    --region us-gov-west-1 \
    --capabilities CAPABILITY_IAM \
    --parameter-overrides \
        Environment=dev \
        CognitoUserPoolId=us-gov-west-1_0VaQnbcFH \
        CognitoClientId=anrf7jlfgfevp7c6esu705p7k \
        DbHost=<SAME RDS ENDPOINT> \
        DbSecretArn=<SPRS_APP SECRET ARN FROM STEP 2> \
        VpcSubnetIds=<SAME SUBNETS AS AUDIT-LOGS> \
        VpcSecurityGroupIds=<SAME SGS>
```

## 4. Redeploy the shared API stage

```bash
API_ID=$(aws cloudformation describe-stacks --stack-name csrmfc-api-dev \
    --query 'Stacks[0].Outputs[?OutputKey==`ApiId`].OutputValue' --output text)
aws apigateway create-deployment --rest-api-id $API_ID --stage-name dev \
    --description "After sprs stack update $(date +%Y%m%dT%H%M%S)"
```

## 5. Smoke test

```bash
TOKEN=$(aws cognito-idp initiate-auth \
    --client-id anrf7jlfgfevp7c6esu705p7k \
    --auth-flow USER_PASSWORD_AUTH \
    --auth-parameters USERNAME=admin@ballardis3.com,PASSWORD='<REAL>' \
    --query 'AuthenticationResult.IdToken' --output text)

# GET non-existent — expect 404
curl -H "Authorization: Bearer $TOKEN" "$VITE_API_URL/sprs/default"

# PUT — upsert
curl -X PUT "$VITE_API_URL/sprs/default" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "statuses": {"3.1.1":"met","3.1.2":"partial","3.1.3":"not_met"},
    "metadata": {"orgName":"BIS3 LLC","systemName":"F-35 FTN","assessDate":"2026-12-12"}
  }'
# Expect 200 with the row

# GET again — expect the saved assessment
curl -H "Authorization: Bearer $TOKEN" "$VITE_API_URL/sprs/default"

# PUT again with updated statuses — should upsert in place (not create a second row)
curl -X PUT "$VITE_API_URL/sprs/default" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"statuses":{"3.1.1":"met"},"metadata":{}}'

# Verify in RDS: still one row for this (org, system_id), updated_at bumped
psql ... -c "SELECT org_id, system_id, jsonb_object_keys(statuses) AS practice, updated_at FROM sprs_assessment"
```

## 6. Rollback

```bash
sam delete --stack-name csrmfc-sprs-dev --region us-gov-west-1
psql ... -c "DROP TABLE IF EXISTS sprs_assessment CASCADE"
psql ... -c "DROP FUNCTION IF EXISTS sprs_touch_updated_at() CASCADE"
aws secretsmanager delete-secret --secret-id csrmfc/sprs_app/db

aws apigateway create-deployment --rest-api-id $API_ID --stage-name dev
```

Frontend fallback is unchanged — `sprsService.js` returns to Supabase then
localStorage if the API call fails.

---

## 7. After this deploys green: step 9 of the Supabase migration

With `/audit`, `/poam`, and `/sprs` all live and verified against real
Cognito + RDS, the Supabase fallback path in the three service files
(`auditLogger.js`, `poamService.js`, `sprsService.js`) is dead code.
At that point step 9 is safe:

```bash
# In the frontend
cd ~/Documents/csrmfc-ai
# Remove the Supabase fallback branches from the three services
# Delete src/supabase.js
# Remove @supabase/supabase-js from package.json
npm uninstall @supabase/supabase-js
npm run build
# Commit — this is the 'chore(migration): delete supabase.js (step 9/10)' commit
```

Do not do step 9 until these three endpoints have each handled at least
one real round-trip against the live backend and the data is readable in
RDS.
