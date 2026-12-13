# poam — Deploy Recipe

Third stack after the shared Gateway and audit-logs. Assumes
`audit-logs/DEPLOY.md` has been followed — same AWS CLI, SAM CLI, RDS
connection, VPC subnets, and security groups apply.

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
     -f backend-lambdas/_shared/migrations/002_poam.sql

# Verify
psql ... -c "\d poam"
psql ... -c "\df next_poam_number"
psql ... -c "SELECT next_poam_number('00000000-0000-0000-0000-000000000000')"
# Expect: POAM-2026-0001
```

Expected:
- `poam` table with 24 columns
- `poam_sequence` helper table
- `next_poam_number(uuid)` function returns `POAM-2026-0001` on first call
- `poam_app` role present with INSERT/SELECT/UPDATE but NOT DELETE

## 2. Set the poam_app password + Secrets Manager entry

```bash
psql ... -c "ALTER ROLE poam_app WITH PASSWORD '$(openssl rand -base64 32 | tr -d '/+=' | head -c 32)'"

aws secretsmanager create-secret \
    --name csrmfc/poam_app/db \
    --description "Postgres credentials for poam Lambda (poam_app role)" \
    --secret-string '{"username":"poam_app","password":"<THE NEW PASSWORD>"}' \
    --kms-key-id alias/aws/secretsmanager
```

## 3. Build and deploy the Lambda

```bash
cd backend-lambdas/poam
cp ../_shared/*.py .
sam build -t template.yaml
sam deploy --guided \
    --stack-name csrmfc-poam-dev \
    --region us-gov-west-1 \
    --capabilities CAPABILITY_IAM \
    --parameter-overrides \
        Environment=dev \
        CognitoUserPoolId=us-gov-west-1_0VaQnbcFH \
        CognitoClientId=anrf7jlfgfevp7c6esu705p7k \
        DbHost=<SAME RDS ENDPOINT> \
        DbSecretArn=<POAM_APP SECRET ARN FROM STEP 2> \
        VpcSubnetIds=<SAME SUBNETS AS AUDIT-LOGS> \
        VpcSecurityGroupIds=<SAME SGS>
```

## 4. Redeploy the shared API stage so the new routes go live

Same manual step called out in `audit-logs/DEPLOY.md`:

```bash
API_ID=$(aws cloudformation describe-stacks --stack-name csrmfc-api-dev \
    --query 'Stacks[0].Outputs[?OutputKey==`ApiId`].OutputValue' --output text)
aws apigateway create-deployment --rest-api-id $API_ID --stage-name dev \
    --description "After poam stack update $(date +%Y%m%dT%H%M%S)"
```

## 5. Smoke test

```bash
TOKEN=$(aws cognito-idp initiate-auth \
    --client-id anrf7jlfgfevp7c6esu705p7k \
    --auth-flow USER_PASSWORD_AUTH \
    --auth-parameters USERNAME=admin@ballardis3.com,PASSWORD='<REAL>' \
    --query 'AuthenticationResult.IdToken' --output text)

# List (empty on first run — expect [])
curl -H "Authorization: Bearer $TOKEN" "$VITE_API_URL/poam"

# Create
curl -X POST "$VITE_API_URL/poam" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "weakness":"Smoke test finding",
    "source":"Manual",
    "cat":"CAT III",
    "poc":"fred@ballardis3.com",
    "scheduledDate":"2027-06-01",
    "description":"Verifying poam deploy."
  }'
# Expect 201 with {id, poamNumber: "POAM-2026-0001", ...}

# List again — one item
curl -H "Authorization: Bearer $TOKEN" "$VITE_API_URL/poam"

# Soft-delete (status=deferred — row stays, GET still returns it)
POAM_ID=<the id from create>
curl -X DELETE -H "Authorization: Bearer $TOKEN" "$VITE_API_URL/poam/$POAM_ID"
# Expect {"id":"$POAM_ID", "status":"deferred"}

# PATCH — flip status to completed
curl -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"status":"completed"}' \
     "$VITE_API_URL/poam/$POAM_ID"
# Expect 200 with the updated row (status=completed, completed_at set)
```

## 6. Rollback

```bash
sam delete --stack-name csrmfc-poam-dev --region us-gov-west-1
psql ... -c "DROP TABLE IF EXISTS poam CASCADE"
psql ... -c "DROP TABLE IF EXISTS poam_sequence CASCADE"
psql ... -c "DROP FUNCTION IF EXISTS next_poam_number(UUID) CASCADE"
psql ... -c "DROP FUNCTION IF EXISTS poam_touch_updated_at() CASCADE"
aws secretsmanager delete-secret --secret-id csrmfc/poam_app/db

# Re-deploy the stage
aws apigateway create-deployment --rest-api-id $API_ID --stage-name dev
```

Frontend fallback is unchanged — `poamService.js` returns to localStorage
if the API call fails.
