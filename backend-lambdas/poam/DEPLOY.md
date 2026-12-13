# poam — Deploy Recipe

Second GovCloud backend route. Assumes `audit-logs/DEPLOY.md` has already
been followed — the same prereqs (AWS CLI, SAM CLI, RDS reachable, VPC
subnets, security groups) apply.

---

## ⚠ Architecture decision to make BEFORE deploying

The audit-logs and poam SAM templates each create their own `AWS::Serverless::Api`
resource. If deployed as written, you end up with TWO API Gateways:
- `csrmfc-api-dev`       → `/audit`
- `csrmfc-poam-api-dev`  → `/poam`, `/poam/{id}`

Which means two different base URLs, and the frontend only has ONE
`VITE_API_URL` env var.

**Option A — Deploy as-is (fastest, messier).**
Give the frontend two env vars (`VITE_API_URL_AUDIT`, `VITE_API_URL_POAM`),
teach `src/api/apiClient.js` to route by path prefix. Workable short-term.

**Option B — Share one API Gateway (cleaner, 15 min of refactor).**
Create `backend-lambdas/_shared/infra/api-gateway.yaml` as its own SAM/CFN
stack that owns just the `AWS::Serverless::Api` + Cognito authorizer, exports
the `RestApiId`. Rewrite both Lambda templates to `!ImportValue` that ID
instead of declaring their own `ApiGateway` resource. All routes land on
one base URL, frontend keeps one `VITE_API_URL`.

**Recommendation: B.** The refactor is small and this is the fork in the
road where you decide "every new route gets its own Gateway" vs "one API
for everything". Doing it once now avoids a painful migration when sprs,
threat-brief, and whatever else lands.

If you want Option B, hand this to the next session and the refactor is
one tool-call's work. If you'd rather deploy today, go with Option A and
I'll update apiClient.js to split routing in a follow-up commit.

---

## 1. Apply the RDS migration

```bash
psql "host=localhost port=5432 dbname=csrmfc user=master_user sslmode=require" \
     -f backend-lambdas/_shared/migrations/002_poam.sql

# Verify
psql ... -c "\d poam"
psql ... -c "\df next_poam_number"
psql ... -c "SELECT next_poam_number('00000000-0000-0000-0000-000000000000')"  # smoke test
```

Expected:
- `poam` table with 24 columns
- `poam_sequence` helper table
- `next_poam_number(uuid)` function returns `POAM-2026-0001` on first call
- `poam_app` role present with INSERT/SELECT/UPDATE but NOT DELETE

## 2. Set the poam_app password + Secrets Manager entry

```bash
psql ... -c "ALTER ROLE poam_app WITH PASSWORD '<FRESH 32-CHAR PASSWORD>'"

aws secretsmanager create-secret \
    --name csrmfc/poam_app/db \
    --description "Postgres credentials for poam Lambda (poam_app role)" \
    --secret-string '{"username":"poam_app","password":"<THE NEW PASSWORD>"}' \
    --kms-key-id alias/aws/secretsmanager
```

## 3. Build and deploy the Lambda

```bash
cd backend-lambdas/poam
cp ../_shared/*.py .                   # bundle _shared modules into CodeUri
sam build -t template.yaml
sam deploy --guided \
    --stack-name csrmfc-poam-dev \
    --region us-gov-west-1 \
    --capabilities CAPABILITY_IAM \
    --parameter-overrides \
        Environment=dev \
        CognitoUserPoolArn=<SAME ARN AS AUDIT-LOGS DEPLOY> \
        DbHost=<SAME RDS ENDPOINT> \
        DbSecretArn=<POAM_APP SECRET ARN FROM STEP 2> \
        VpcSubnetIds=<SAME SUBNETS> \
        VpcSecurityGroupIds=<SAME SGS>
```

## 4. Smoke test

```bash
TOKEN=$(aws cognito-idp initiate-auth \
    --client-id anrf7jlfgfevp7c6esu705p7k \
    --auth-flow USER_PASSWORD_AUTH \
    --auth-parameters USERNAME=admin@ballardis3.com,PASSWORD='<REAL>' \
    --query 'AuthenticationResult.IdToken' --output text)

# List (empty on first run)
curl -H "Authorization: Bearer $TOKEN" "$POAM_URL/poam"

# Create
curl -X POST "$POAM_URL/poam" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "weakness":"Test POAM from smoke test",
    "source":"Manual",
    "cat":"CAT III",
    "poc":"fred@ballardis3.com",
    "scheduledDate":"2027-06-01",
    "description":"Verifying the poam Lambda deploy."
  }'
# Expect 201 with {id, poamNumber: "POAM-2026-0001", ...}

# List again
curl -H "Authorization: Bearer $TOKEN" "$POAM_URL/poam"

# Soft-delete (moves to status='deferred', does not remove row)
curl -X DELETE -H "Authorization: Bearer $TOKEN" "$POAM_URL/poam/<the-returned-id>"
# Expect {"id":"<id>", "status":"deferred"}
```

## 5. Rollback

```bash
sam delete --stack-name csrmfc-poam-dev --region us-gov-west-1
psql ... -c "DROP TABLE IF EXISTS poam CASCADE"
psql ... -c "DROP TABLE IF EXISTS poam_sequence CASCADE"
psql ... -c "DROP FUNCTION IF EXISTS next_poam_number(UUID) CASCADE"
psql ... -c "DROP FUNCTION IF EXISTS poam_touch_updated_at() CASCADE"
aws secretsmanager delete-secret --secret-id csrmfc/poam_app/db
```

Frontend fallback is unchanged — `poamService.js` returns to localStorage
if the API call fails. UI keeps working during a backend outage.
