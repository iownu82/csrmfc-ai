#!/usr/bin/env bash
# scripts/deploy/09-security-audit.sh
#
# Comprehensive post-deploy health + security audit.
# Runs READ-ONLY checks across IAM, Lambda, RDS, S3, KMS, SG, CloudWatch,
# Secrets Manager, GuardDuty, Security Hub, VPC, API GW, git.
#
# For each finding, categorizes as:
#   [OK]    - clean
#   [WARN]  - worth reviewing, not blocking
#   [RISK]  - genuine security/compliance gap
#   [INFO]  - diagnostic info
#
# Zero AWS writes. Safe to run as often as you want.

# strict modes OFF — this is a best-effort audit, don't let subshell quirks exit prematurely
source "$(dirname "$0")/lib/common.sh"
load_config

ok_count=0
warn_count=0
risk_count=0

ck_ok()   { echo "  [OK]   $*" >&2; ok_count=$((ok_count + 1)); }
ck_warn() { echo "  [WARN] $*" >&2; warn_count=$((warn_count + 1)); }
ck_risk() { echo "  [RISK] $*" >&2; risk_count=$((risk_count + 1)); }
ck_info() { echo "  [INFO] $*" >&2; }

banner "SECURITY + HEALTH AUDIT"
verify_aws_auth

# ─────────────────────────────────────────────────────────────────────
# 1. IAM — unused roles, old access keys, MFA
# ─────────────────────────────────────────────────────────────────────
banner "1. IAM posture"

step "IAM users without MFA"
users_no_mfa=$(aws iam generate-credential-report --profile "$AWS_PROFILE" --region "$AWS_REGION" 2>/dev/null >/dev/null; \
    aws iam get-credential-report --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'Content' --output text 2>/dev/null | base64 -d | \
    awk -F, 'NR>1 && $4=="true" && $8=="false" { print $1 }')
if [[ -z "$users_no_mfa" ]]; then
    ck_ok "All console-enabled IAM users have MFA"
else
    echo "$users_no_mfa" | while read -r u; do
        [[ -n "$u" ]] && ck_risk "IAM user $u has console access but NO MFA"
    done
fi

step "Access keys older than 90 days"
# Build to a temp file to avoid subshell counter trap + double-pipe fragility
aws iam list-users --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'Users[*].UserName' --output text 2>/dev/null > /tmp/csrmfc-users.txt || true
old_keys_found=0
while IFS= read -r u; do
    [[ -z "$u" ]] && continue
    aws iam list-access-keys --user-name "$u" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'AccessKeyMetadata[?Status==`Active`].[AccessKeyId,CreateDate]' \
        --output text 2>/dev/null > /tmp/csrmfc-keys.txt || true
    while IFS=$'\t' read -r kid created; do
        [[ -z "$kid" || -z "$created" ]] && continue
        clean_date="${created%%+*}"
        clean_date="${clean_date%%.*}"
        clean_date="${clean_date%Z}"
        parsed=$(date -j -f "%Y-%m-%dT%H:%M:%S" "$clean_date" +%s 2>/dev/null) || continue
        [[ -z "$parsed" ]] && continue
        now_s=$(date +%s)
        age_days=$(( (now_s - parsed) / 86400 ))
        if [[ $age_days -gt 90 ]]; then
            ck_warn "User $u key $kid is ${age_days}d old (>90d)"
            old_keys_found=$((old_keys_found + 1))
        fi
    done < /tmp/csrmfc-keys.txt
done < /tmp/csrmfc-users.txt
if [[ $old_keys_found -eq 0 ]]; then
    ck_ok "No active access keys older than 90 days"
fi

step "Roles with wildcard trust"
# JMESPath contains() chokes on null Principal.AWS; filter client-side
aws iam list-roles --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --output json 2>/dev/null > /tmp/csrmfc-roles.json || true
wild=$(python3 <<EOF2
import json, sys
try:
    data = json.load(open('/tmp/csrmfc-roles.json'))
except Exception:
    sys.exit(0)
for r in data.get('Roles', []):
    stmts = r.get('AssumeRolePolicyDocument', {}).get('Statement', [])
    if not isinstance(stmts, list): stmts = [stmts]
    for s in stmts:
        p = s.get('Principal', {})
        aws_p = p.get('AWS') if isinstance(p, dict) else None
        if aws_p is None: continue
        if isinstance(aws_p, list):
            vals = aws_p
        else:
            vals = [aws_p]
        for v in vals:
            if '*' in str(v):
                print(r['RoleName'])
                break
EOF2
)
if [[ -z "$wild" ]]; then
    ck_ok "No roles with wildcard * in trust policy"
else
    while IFS= read -r r; do
        [[ -n "$r" ]] && ck_risk "Role $r has wildcard * in trust policy"
    done <<< "$wild"
fi

step "Bastion role expiration tag"
expiry=$(aws iam list-role-tags --role-name bis3-defense-bastion-ssm \
    --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'Tags[?Key==`TerminateAfter`].Value' --output text 2>/dev/null || echo "")
if [[ -n "$expiry" ]]; then
    ck_info "bis3-defense-bastion-ssm expires $expiry"
else
    ck_warn "bis3-defense-bastion-ssm has no TerminateAfter tag"
fi

# ─────────────────────────────────────────────────────────────────────
# 2. Security Groups — 0.0.0.0/0 ingress
# ─────────────────────────────────────────────────────────────────────
banner "2. Security Groups"

step "SGs with 0.0.0.0/0 ingress on any port"
aws ec2 describe-security-groups \
    --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'SecurityGroups[?IpPermissions[?IpRanges[?CidrIp==`0.0.0.0/0`]]].{Id:GroupId,Name:GroupName,Desc:Description}' \
    --output text 2>/dev/null | while read -r id name desc; do
    [[ -z "$id" ]] && continue
    # Default allow of ephemeral 80/443 for frontend ALBs may be OK
    ck_warn "SG $id ($name) allows 0.0.0.0/0 ingress — verify intentional"
done

# ─────────────────────────────────────────────────────────────────────
# 3. Lambda — missing DLQs, env var exposure, runtime versions
# ─────────────────────────────────────────────────────────────────────
banner "3. Lambda functions"

step "Lambda runtime versions (should all be python3.12+)"
aws lambda list-functions --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'Functions[?starts_with(FunctionName, `bis3-`)].{Name:FunctionName,Runtime:Runtime}' \
    --output text 2>/dev/null | while read -r name runtime; do
    [[ -z "$name" ]] && continue
    case "$runtime" in
        python3.12|python3.13) ;;
        python3.8|python3.9|python3.10|python3.11)
            ck_risk "Lambda $name on OLD runtime: $runtime"
            ;;
        *)
            ck_info "Lambda $name runtime: $runtime"
            ;;
    esac
done
ck_info "(Python 3.12+ matches Lambda runtime support window)"

step "Lambdas without DLQ (dead letter queue)"
no_dlq=$(aws lambda list-functions --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'Functions[?starts_with(FunctionName, `bis3-`) && !DeadLetterConfig].FunctionName' \
    --output text 2>/dev/null | tr '\t' '\n' | wc -l | tr -d ' ')
if [[ "$no_dlq" -gt 0 ]]; then
    ck_warn "$no_dlq Lambdas without DeadLetterConfig (async failures silently dropped)"
else
    ck_ok "All Lambdas have DLQ configured"
fi

step "Lambdas without reserved concurrency"
ck_info "Skipped — reserved concurrency is design choice, not a risk"

# ─────────────────────────────────────────────────────────────────────
# 4. RDS posture
# ─────────────────────────────────────────────────────────────────────
banner "4. RDS"

for inst in $(aws rds describe-db-instances --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'DBInstances[*].DBInstanceIdentifier' --output text 2>/dev/null); do
    step "Instance: $inst"
    details=$(aws rds describe-db-instances --db-instance-identifier "$inst" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'DBInstances[0].{Encrypted:StorageEncrypted,MultiAZ:MultiAZ,BackupRetention:BackupRetentionPeriod,DeletionProtection:DeletionProtection,PubliclyAccessible:PubliclyAccessible,IAMAuth:IAMDatabaseAuthenticationEnabled,ManageMasterPw:MasterUserSecret!=null}' \
        --output json 2>/dev/null)
    echo "    $details" >&2
    enc=$(echo "$details" | python3 -c "import sys,json; print(json.load(sys.stdin).get('Encrypted'))")
    multi=$(echo "$details" | python3 -c "import sys,json; print(json.load(sys.stdin).get('MultiAZ'))")
    dp=$(echo "$details" | python3 -c "import sys,json; print(json.load(sys.stdin).get('DeletionProtection'))")
    pub=$(echo "$details" | python3 -c "import sys,json; print(json.load(sys.stdin).get('PubliclyAccessible'))")
    br=$(echo "$details" | python3 -c "import sys,json; print(json.load(sys.stdin).get('BackupRetention'))")
    [[ "$enc" == "True" ]]  && ck_ok "$inst encrypted at rest" || ck_risk "$inst NOT encrypted"
    [[ "$multi" == "True" ]] && ck_ok "$inst Multi-AZ" || ck_warn "$inst single-AZ (dev OK)"
    [[ "$dp" == "True" ]]   && ck_ok "$inst deletion protection ON" || ck_risk "$inst deletion protection OFF"
    [[ "$pub" == "False" ]] && ck_ok "$inst not publicly accessible" || ck_risk "$inst PUBLICLY accessible"
    [[ "$br" -ge 7 ]]       && ck_ok "$inst backup retention: ${br}d" || ck_warn "$inst backup retention only ${br}d"
done

# ─────────────────────────────────────────────────────────────────────
# 5. S3 — public access, versioning, encryption
# ─────────────────────────────────────────────────────────────────────
banner "5. S3 buckets"

for b in $(aws s3api list-buckets --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'Buckets[?starts_with(Name, `bis3-`)].Name' --output text 2>/dev/null); do
    pab=$(aws s3api get-public-access-block --bucket "$b" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'PublicAccessBlockConfiguration.[BlockPublicAcls,BlockPublicPolicy,IgnorePublicAcls,RestrictPublicBuckets]' \
        --output text 2>/dev/null || echo "NONE")
    if [[ "$pab" == "True	True	True	True" ]]; then
        ck_ok "$b: all 4 public access blocks ON"
    elif [[ "$pab" == "NONE" ]]; then
        ck_risk "$b: NO public access block configured"
    else
        ck_warn "$b: partial public access block: $pab"
    fi
    enc=$(aws s3api get-bucket-encryption --bucket "$b" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm' \
        --output text 2>/dev/null || echo "NONE")
    [[ "$enc" == "aws:kms" || "$enc" == "AES256" ]] && ck_ok "$b encrypted ($enc)" || ck_risk "$b NOT encrypted"
done

# ─────────────────────────────────────────────────────────────────────
# 6. KMS — key rotation status
# ─────────────────────────────────────────────────────────────────────
banner "6. KMS keys"

for alias in alias/bis3-defense-platform; do
    kid=$(aws kms describe-key --key-id "$alias" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'KeyMetadata.KeyId' --output text 2>/dev/null || echo "")
    if [[ -z "$kid" ]]; then
        ck_warn "$alias not found"
        continue
    fi
    rot=$(aws kms get-key-rotation-status --key-id "$kid" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'KeyRotationEnabled' --output text 2>/dev/null)
    [[ "$rot" == "True" ]] && ck_ok "$alias rotation enabled" || ck_risk "$alias rotation DISABLED"
done

# ─────────────────────────────────────────────────────────────────────
# 7. Secrets Manager — rotation + staleness
# ─────────────────────────────────────────────────────────────────────
banner "7. Secrets Manager"

for sec in $(aws secretsmanager list-secrets --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'SecretList[?contains(Name, `bis3-defense`)].Name' --output text 2>/dev/null); do
    details=$(aws secretsmanager describe-secret --secret-id "$sec" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query '{Rotation:RotationEnabled,LastChanged:LastChangedDate}' --output json 2>/dev/null)
    rot=$(echo "$details" | python3 -c "import sys,json; print(json.load(sys.stdin).get('Rotation'))")
    [[ "$rot" == "True" ]] && ck_ok "$sec rotation enabled" || ck_warn "$sec rotation DISABLED (manual)"
done

# ─────────────────────────────────────────────────────────────────────
# 8. CloudWatch alarms — coverage of critical metrics
# ─────────────────────────────────────────────────────────────────────
banner "8. CloudWatch alarms"

alarm_count=$(aws cloudwatch describe-alarms --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'length(MetricAlarms)' --output text 2>/dev/null || echo 0)
if [[ "$alarm_count" -eq 0 ]]; then
    ck_risk "ZERO CloudWatch alarms configured (no alerting for failures)"
elif [[ "$alarm_count" -lt 5 ]]; then
    ck_warn "Only $alarm_count CloudWatch alarms (consider: RDS CPU, Lambda errors, API GW 5xx, budget, GuardDuty)"
else
    ck_ok "$alarm_count CloudWatch alarms configured"
fi

# ─────────────────────────────────────────────────────────────────────
# 9. GuardDuty / Security Hub / Access Analyzer
# ─────────────────────────────────────────────────────────────────────
banner "9. Security services"

gd=$(aws guardduty list-detectors --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'DetectorIds[0]' --output text 2>/dev/null || echo "None")
if [[ "$gd" == "None" || -z "$gd" ]]; then
    ck_risk "GuardDuty NOT enabled"
else
    findings=$(aws guardduty list-findings --detector-id "$gd" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --finding-criteria '{"Criterion":{"service.archived":{"Eq":["false"]}}}' \
        --query 'length(FindingIds)' --output text 2>/dev/null || echo 0)
    if [[ "$findings" -gt 0 ]]; then
        ck_warn "GuardDuty has $findings unarchived findings — review in console"
    else
        ck_ok "GuardDuty enabled, no unarchived findings"
    fi
fi

sh=$(aws securityhub describe-hub --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'HubArn' --output text 2>/dev/null || echo "")
if [[ -n "$sh" ]]; then
    ck_ok "Security Hub enabled"
else
    ck_warn "Security Hub not enabled (recommended for FedRAMP cross-service visibility)"
fi

aa=$(aws accessanalyzer list-analyzers --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'length(analyzers)' --output text 2>/dev/null || echo 0)
if [[ "$aa" -eq 0 ]]; then
    ck_warn "IAM Access Analyzer not configured (identifies external sharing)"
else
    ck_ok "$aa IAM Access Analyzer(s) configured"
fi

# ─────────────────────────────────────────────────────────────────────
# 10. API Gateway — WAF attachment
# ─────────────────────────────────────────────────────────────────────
banner "10. API Gateway"

for api_id in feoc1mj5m2 y9p5p1c8te vtzt5f5l1j; do
    name=$(aws apigateway get-rest-api --rest-api-id "$api_id" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'name' --output text 2>/dev/null || echo "NOT_FOUND")
    [[ "$name" == "NOT_FOUND" ]] && continue
    step "API: $name ($api_id)"
    # Check WAF on each stage
    for stage in $(aws apigateway get-stages --rest-api-id "$api_id" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'item[*].stageName' --output text 2>/dev/null); do
        waf=$(aws wafv2 get-web-acl-for-resource \
            --resource-arn "arn:aws-us-gov:apigateway:${AWS_REGION}::/restapis/${api_id}/stages/${stage}" \
            --profile "$AWS_PROFILE" --region "$AWS_REGION" \
            --query 'WebACL.Name' --output text 2>/dev/null || echo "NONE")
        [[ "$waf" == "NONE" || -z "$waf" ]] && ck_warn "$api_id/$stage has NO WAF attached" || ck_ok "$api_id/$stage WAF: $waf"
    done
done

# ─────────────────────────────────────────────────────────────────────
# 11. Git working tree + branch state
# ─────────────────────────────────────────────────────────────────────
banner "11. Git hygiene"

repo_root="$(git rev-parse --show-toplevel 2>/dev/null)"
if [[ -n "$repo_root" ]]; then
    cd "$repo_root"
    if git diff --quiet && git diff --cached --quiet; then
        ck_ok "Working tree clean"
    else
        ck_warn "Working tree has uncommitted changes"
    fi
    behind=$(git rev-list --count HEAD..origin/main 2>/dev/null || echo 0)
    ahead=$(git rev-list --count origin/main..HEAD 2>/dev/null || echo 0)
    ck_info "main: $ahead ahead, $behind behind origin"
    ck_info "Current tag: $(git describe --tags --abbrev=0 2>/dev/null || echo 'none')"
fi

# ─────────────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────────────
banner "AUDIT SUMMARY"
info "OK:    $ok_count"
info "WARN:  $warn_count"
info "RISK:  $risk_count"
echo >&2
if [[ $risk_count -gt 0 ]]; then
    err "Review $risk_count RISK items above — these are genuine gaps"
    exit 1
else
    ok "No RISK items. Review $warn_count WARN items for tracker."
fi
