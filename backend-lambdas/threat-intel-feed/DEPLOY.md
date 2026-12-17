# threat-intel-feed: Deploy Recipe

Server-side threat-intel feed. The browser reads it through
`GET /feeds/threat-intel` on the shared API Gateway (`csrmfc-api-dev`,
`feoc1mj5m2`). It never contacts a feed host.

| Piece | Managed by | Name |
|---|---|---|
| DynamoDB table (guid dedupe, 30-day TTL, KMS CMK, PITR) | Terraform `infra/backend/threat-intel.tf` | `bis3-defense-threat-intel-<env>` |
| Fetcher Lambda + hourly EventBridge schedule | SAM `template.yaml` | `bis3-defense-threat-intel-fetch` |
| API Lambda + `GET/OPTIONS /feeds/threat-intel` | SAM `template.yaml` | `bis3-defense-threat-intel-api` |

Code and template changes ship with `sam deploy`. This directory is on the
SAM skip list in `.github/workflows/deploy-backend.yml`, like audit-logs,
poam and sprs.

---

## 1. Terraform: the table

```bash
cd infra/backend
terraform plan -target=aws_dynamodb_table.threat_intel -out threat-intel.tfplan
terraform apply threat-intel.tfplan
terraform output threat_intel_table_name     # -> bis3-defense-threat-intel-dev
```

## 2. SAM: functions, schedule and route

```bash
cd backend-lambdas/threat-intel-feed
cp ../_shared/*.py .                  # bundle _shared modules into CodeUri (do not commit)
sam build -t template.yaml
sam deploy \
  --stack-name csrmfc-threat-intel-dev \
  --region us-gov-west-1 \
  --capabilities CAPABILITY_IAM \
  --resolve-s3 \
  --parameter-overrides \
      Environment=dev \
      ApiId=feoc1mj5m2 \
      ApiRootResourceId=<RootResourceId output of csrmfc-api-dev> \
      CognitoUserPoolId=<pool id> \
      CognitoClientId=<client id> \
      CognitoAuthorizerId=<aws apigateway get-authorizers --rest-api-id feoc1mj5m2> \
      ThreatIntelTableName=bis3-defense-threat-intel-dev \
      VpcSubnetIds=<private subnet ids, comma-separated> \
      VpcSecurityGroupIds=<bis3-defense lambda SG id> \
      AllowedOrigins=https://app.csrmfc.com
git clean -n .                        # then remove the copied _shared/*.py
```

Use the private subnets that route `0.0.0.0/0` to the NAT gateway. The
fetcher needs HTTPS egress to `feeds.feedburner.com`. That host is listed as
a documented NAT egress exception in the `infra/backend/nat.tf` header (SC-7(4)).

## 3. Publish the new route

```bash
aws apigateway create-deployment --rest-api-id feoc1mj5m2 --stage-name dev --region us-gov-west-1
```

## 4. Verify

```bash
# First fetch now, instead of waiting for the hourly schedule
aws lambda invoke --function-name bis3-defense-threat-intel-fetch /dev/stdout
#   -> {"results": [{"feed": "thehackernews", "outcome": "ok", "http_status": 200, "new": 50, ...}]}
# A second invoke within 55 minutes returns "skipped_rate_limit" (by design).

# Read through the API with a real ID token
curl -s -H "Authorization: Bearer $ID_TOKEN" https://<api>/dev/feeds/threat-intel | jq '.feeds[0] | {status, n: (.items|length)}'
# Without a token, API Gateway returns 401 (Cognito authorizer).
```

The Cyber Intelligence page then lists the items. Until the first fetch
succeeds, it shows "The Hacker News: temporarily unavailable".

## Operations

- **Feed down / malformed:** recorded in the feed's `STATE` row
  (`last_status=error`, `last_error`, `consecutive_failures`). The API
  reports `unavailable` and the UI degrades; nothing lands in the DLQ.
- **Internal failure** (DynamoDB/IAM/KMS): the fetch run raises, is retried
  once, then goes to `bis3-defense-lambda-dlq-dev`, which has a CloudWatch alarm.
- **Logs:** one JSON line per feed per run, `{"event":"threat_intel_fetch", ...}`.
- **Adding a source:** append to `feeds.py` with its `allowed_hosts`, add
  the host to the NAT egress list in `infra/backend/nat.tf`, and redeploy
  with `sam deploy`. No UI change is needed: the page renders whatever feeds
  the API returns.

## Tests

```bash
cd backend-lambdas && pytest tests/test_threat_intel_feed.py           # synthetic fixtures
THREAT_INTEL_LIVE=1 pytest tests/test_threat_intel_feed.py -k live     # live feed (network)
```
