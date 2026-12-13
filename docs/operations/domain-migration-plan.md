# Domain Migration Plan — `bis3ai.com` → `csrmfc.com`

**Status:** Partially complete. Comments + descriptions + non-live references
swept in commit (this one). Live infrastructure cutover pending deploy-day
coordination.

## What was changed in the sweep commit

- 11 TF files, 1 test file, 1 sales doc: **27 lines of comments, Description
  tag values, and documentation strings** updated from the `bis3ai.com` family
  to the `csrmfc.com` family.
- No `terraform plan` impact: these are strings in comments and tag values
  that do not touch live resource attributes.

## What still points at `bis3ai.com` (deploy-day work)

6 live-resource attribute values across 4 TF files:

| File | Line | Current value | Target |
|---|---|---|---|
| `infra/frontend/acm.tf` | 17 | `domain_name = "staging.app.bis3ai.com"` | `staging.csrmfc.com` |
| `infra/frontend/acm.tf` | 29 | `Domain = "staging.app.bis3ai.com"` (tag) | `staging.csrmfc.com` |
| `infra/frontend/apigateway.tf` | 169 | `domain_name = "staging.app.bis3ai.com"` | `staging.csrmfc.com` |
| `infra/backend/acm.tf` | 7 | `domain_name = "api.staging.app.bis3ai.com"` | `api.staging.csrmfc.com` |
| `infra/backend/acm.tf` | 17 | `Domain = "api.staging.app.bis3ai.com"` (tag) | `api.staging.csrmfc.com` |
| `infra/backend/apigateway.tf` | 222 | `domain_name = "api.staging.app.bis3ai.com"` | `api.staging.csrmfc.com` |

Prod analogs don't exist yet; add alongside the staging values when prod
is stood up.

## Why these are deferred, not fixed in-place

A mechanical rename of `aws_acm_certificate.domain_name` and
`aws_api_gateway_domain_name.domain_name` makes `terraform plan` propose:

```
-/+ aws_acm_certificate.frontend     (forces replacement)
-/+ aws_acm_certificate.backend      (forces replacement)
-/+ aws_api_gateway_domain_name.frontend  (forces replacement)
-/+ aws_api_gateway_domain_name.backend   (forces replacement)
```

A replacement means:
1. New certs are requested from ACM against the new domain names.
2. DNS validation records need to exist for AWS to issue the new certs
   (can't skip this; ACM requires it).
3. The custom-domain mapping flips over to the new cert's ARN.
4. Clients hitting the OLD domain get `SSL_ERROR_HANDSHAKE_FAILURE` or a
   404 depending on how DNS is pointed.

Running this without a DNS cutover plan breaks staging for hours.

## Deploy-day cutover procedure

Sequence (one environment at a time — staging first):

### Step 1 — Register / verify csrmfc.com DNS zone

- Confirm `csrmfc.com` is registered and controlled.
- Create a Cloudflare / Route 53 zone for it.
- Do nothing with the records yet.

### Step 2 — Request new ACM certs IN ADDITION to the current ones

Rather than replace, issue fresh certs for the new names:

```bash
aws acm request-certificate \
    --domain-name staging.csrmfc.com \
    --validation-method DNS \
    --profile govcloud --region us-gov-west-1

aws acm request-certificate \
    --domain-name api.staging.csrmfc.com \
    --validation-method DNS \
    --profile govcloud --region us-gov-west-1
```

Save the ARNs; you'll pass them to Terraform via override variables in the
next step rather than mutating the original `aws_acm_certificate` resource.

### Step 3 — Add DNS validation records in the csrmfc.com zone

ACM prints the required CNAME for each requested cert. Add both to
Cloudflare (or wherever you host the zone). Wait for ACM status to flip
to `ISSUED` (typically ≤ 10 min after records propagate).

### Step 4 — Modify Terraform to use variables for domain names

Edit `infra/frontend/acm.tf` + `infra/backend/acm.tf` + their respective
`apigateway.tf` files to source domain_name from a variable that defaults
to the new value:

```hcl
# infra/frontend/variables.tf (add)
variable "frontend_domain_name" {
  type    = string
  default = "staging.csrmfc.com"
}

# infra/frontend/acm.tf (change)
resource "aws_acm_certificate" "frontend" {
  domain_name       = var.frontend_domain_name
  # ...
}
```

Then `terraform plan` + review. You should see:
- new ACM cert creation (if not already present from Step 2)
- cert resource addresses and tags updated to match the new domain
- no API Gateway destroy/recreate because `aws_api_gateway_domain_name`
  can be updated in-place by replacing just the cert ARN.

### Step 5 — Flip CNAMEs

In Cloudflare / Route 53, point:
- `staging.csrmfc.com` → the frontend API Gateway's regional hostname
- `api.staging.csrmfc.com` → the backend API Gateway's regional hostname

(Hostnames available via `terraform output` after Step 4.)

### Step 6 — Smoke test the new domain

```bash
curl -I https://staging.csrmfc.com/
curl -I https://api.staging.csrmfc.com/healthz
```

Expected: 200/301/404 responses from your Lambdas (any response proves
TLS handshake + routing work).

### Step 7 — Decommission the old domain

Once csrmfc.com is serving traffic:
- Remove the `domain_name = "staging.app.bis3ai.com"` resource blocks.
- `terraform apply` destroys the orphan cert and custom-domain mapping.
- Remove the CNAME in Cloudflare for `staging.app.bis3ai.com`.
- Document the deprecation date.

### Step 8 — Repeat for prod

When `app.csrmfc.com` + `api.csrmfc.com` go live, replay Steps 1-7 with
the prod names. Staging is the dress rehearsal.

## Rollback

If any step breaks: Cloudflare CNAME flip is reversible in seconds. Point
`staging.csrmfc.com` at the original (`staging.app.bis3ai.com`) target
hostname OR point the browser flow back at the old domain. ACM certs stay
issued — they cost nothing to leave around.

The only truly irreversible step is `terraform destroy` on the old cert
in Step 7. Don't run that until csrmfc.com has been serving traffic for
a week with no incidents.

## Controls

CM-3 Configuration Change Control — every step reviewed in PR.
CM-6 Configuration Settings — new domain is codified in TF, not console.
SC-7 Boundary Protection — the TLS endpoint moves one domain, not both.
CA-7 Continuous Monitoring — smoke-test gate before decommission.
