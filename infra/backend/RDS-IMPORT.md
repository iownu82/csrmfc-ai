# RDS Terraform Import Procedure (HIGH-4)

This runbook brings the existing manually-provisioned RDS Postgres instance
under Terraform management. Do each step in order. The procedure is designed
to be **plan-reviewable**: every state-mutating action is preceded by a
`terraform plan` that you read and sanity-check before applying.

## Prerequisites

- GovCloud AWS CLI profile `govcloud` configured with permissions to read
  RDS + create Secrets Manager + create S3 buckets + create IAM roles in the
  BIS3 Defense AWS account.
- Local `terraform` at the version pinned in `infra/backend/versions.tf`.
- You are authorized by Fredrick Ballard (per the standing instruction that
  all GovCloud `terraform apply` calls stay manual and supervised).

## Step 0 — Snapshot everything before you touch it

RDS snapshots are the ultimate undo. Take one before importing, and take
another before each apply that touches the instance.

```bash
aws rds create-db-snapshot \
    --db-instance-identifier csrmfc-dev \
    --db-snapshot-identifier csrmfc-dev-pre-h4-import-$(date +%Y%m%d) \
    --profile govcloud --region us-gov-west-1
```

Wait for `aws rds describe-db-snapshots --db-snapshot-identifier csrmfc-dev-pre-h4-import-...`
to show `"Status": "available"` before continuing.

## Step 1 — Capture the current state of the RDS instance

Record these values. The Terraform code expects them; if your instance
differs you will see them in the first `terraform plan` output and will need
to update either the TF code or the instance (prefer the latter — the TF
represents our target posture).

```bash
aws rds describe-db-instances \
    --db-instance-identifier csrmfc-dev \
    --profile govcloud --region us-gov-west-1 \
    > /tmp/csrmfc-dev-current-state.json

# Pull out the fields that matter to the TF resource
jq '{
    engine: .DBInstances[0].Engine,
    engine_version: .DBInstances[0].EngineVersion,
    instance_class: .DBInstances[0].DBInstanceClass,
    allocated_storage: .DBInstances[0].AllocatedStorage,
    storage_type: .DBInstances[0].StorageType,
    iops: .DBInstances[0].Iops,
    storage_encrypted: .DBInstances[0].StorageEncrypted,
    kms_key_id: .DBInstances[0].KmsKeyId,
    multi_az: .DBInstances[0].MultiAZ,
    backup_retention_period: .DBInstances[0].BackupRetentionPeriod,
    backup_window: .DBInstances[0].PreferredBackupWindow,
    maintenance_window: .DBInstances[0].PreferredMaintenanceWindow,
    deletion_protection: .DBInstances[0].DeletionProtection,
    parameter_group: .DBInstances[0].DBParameterGroups[0].DBParameterGroupName,
    subnet_group: .DBInstances[0].DBSubnetGroup.DBSubnetGroupName,
    vpc_security_groups: [.DBInstances[0].VpcSecurityGroups[].VpcSecurityGroupId],
    publicly_accessible: .DBInstances[0].PubliclyAccessible,
    db_name: .DBInstances[0].DBName,
    master_username: .DBInstances[0].MasterUsername,
    manage_master_user_password: .DBInstances[0].MasterUserSecret != null,
    enabled_logs: .DBInstances[0].EnabledCloudwatchLogsExports,
    monitoring_interval: .DBInstances[0].MonitoringInterval,
    performance_insights_enabled: .DBInstances[0].PerformanceInsightsEnabled,
    iam_db_auth: .DBInstances[0].IAMDatabaseAuthenticationEnabled,
    cacertificate_id: .DBInstances[0].CACertificateIdentifier
}' /tmp/csrmfc-dev-current-state.json
```

Compare each field to the TF resource in `rds.tf`. If something differs,
the plan in Step 5 will show a diff. Decide per field whether to change
the TF or change the live instance.

## Step 2 — Move credentials to the AWS-managed master secret

The TF uses `manage_master_user_password = true`. If your current instance
has a human-set master password, you must either:

**Option A (recommended):** Enable managed credentials in the console FIRST,
then import. This avoids a drift diff on the first plan.

```bash
# Modify the instance to let AWS manage the master password.
# This creates a new Secrets Manager secret encrypted with your chosen CMK
# and does NOT change the current password until the first rotation.
aws rds modify-db-instance \
    --db-instance-identifier csrmfc-dev \
    --manage-master-user-password \
    --master-user-secret-kms-key-id alias/bis3-defense-platform \
    --apply-immediately \
    --profile govcloud --region us-gov-west-1

# Wait for status to return to available
aws rds wait db-instance-available \
    --db-instance-identifier csrmfc-dev \
    --profile govcloud --region us-gov-west-1

# Verify a managed secret now exists
aws rds describe-db-instances \
    --db-instance-identifier csrmfc-dev \
    --query 'DBInstances[0].MasterUserSecret' \
    --profile govcloud --region us-gov-west-1
```

**Option B:** Import with `manage_master_user_password = false` and set
`password = var.rds_master_password`, flipping to managed in a follow-up
PR after the baseline is clean. Noted here for completeness; prefer A.

## Step 3 — Enable pgaudit on the live instance

The TF parameter group turns on `pgaudit` in `shared_preload_libraries`.
This requires a reboot of the RDS instance to take effect. You can either:

**Option A (recommended):** Enable pgaudit manually on the current PG before
import so the attach-and-reboot after import is a no-op.

1. Create a copy of the existing parameter group under a new name you own:
   ```bash
   CURRENT_PG=$(aws rds describe-db-instances \
       --db-instance-identifier csrmfc-dev \
       --query 'DBInstances[0].DBParameterGroups[0].DBParameterGroupName' \
       --output text --profile govcloud --region us-gov-west-1)

   # If CURRENT_PG is default.postgres16 (AWS-managed), we must create a
   # fresh one — defaults can't hold custom params.
   aws rds create-db-parameter-group \
       --db-parameter-group-name bis3-defense-rds-pg16-dev \
       --db-parameter-group-family postgres16 \
       --description "CSRMFC AI Postgres 16 dev" \
       --profile govcloud --region us-gov-west-1
   ```
2. Apply the pgaudit settings to it (one call per parameter):
   ```bash
   aws rds modify-db-parameter-group \
       --db-parameter-group-name bis3-defense-rds-pg16-dev \
       --parameters \
         "ParameterName=shared_preload_libraries,ParameterValue=pgaudit\\,pg_stat_statements,ApplyMethod=pending-reboot" \
         "ParameterName=rds.force_ssl,ParameterValue=1,ApplyMethod=immediate" \
         "ParameterName=pgaudit.log,ParameterValue=all,ApplyMethod=immediate" \
         "ParameterName=pgaudit.log_parameter,ParameterValue=1,ApplyMethod=immediate" \
         "ParameterName=log_connections,ParameterValue=1,ApplyMethod=immediate" \
         "ParameterName=log_disconnections,ParameterValue=1,ApplyMethod=immediate" \
         "ParameterName=log_statement,ParameterValue=ddl,ApplyMethod=immediate" \
         "ParameterName=log_min_duration_statement,ParameterValue=1000,ApplyMethod=immediate" \
       --profile govcloud --region us-gov-west-1
   ```
3. Attach the new parameter group to the instance:
   ```bash
   aws rds modify-db-instance \
       --db-instance-identifier csrmfc-dev \
       --db-parameter-group-name bis3-defense-rds-pg16-dev \
       --apply-immediately \
       --profile govcloud --region us-gov-west-1
   ```
4. Reboot the instance to activate `shared_preload_libraries`:
   ```bash
   aws rds reboot-db-instance \
       --db-instance-identifier csrmfc-dev \
       --profile govcloud --region us-gov-west-1

   aws rds wait db-instance-available \
       --db-instance-identifier csrmfc-dev \
       --profile govcloud --region us-gov-west-1
   ```
5. Create the pgaudit extension inside the database:
   ```sql
   -- From an authorized connection (psql or RDS Query Editor)
   CREATE EXTENSION IF NOT EXISTS pgaudit;
   CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
   ```

## Step 4 — Import resources into Terraform state

Order matters. Start with the dependencies, end with the instance. Each
`terraform import` is a no-op in AWS; it only tells TF "here's the ID of
the real-world resource backing this TF resource".

```bash
cd infra/backend
terraform workspace select dev   # or create one if not yet made

# Subnet group
terraform import aws_db_subnet_group.main bis3-defense-rds-dev

# Security group (look up its ID first)
SG_ID=$(aws ec2 describe-security-groups \
    --filters "Name=group-name,Values=bis3-defense-rds-sg-dev" \
    --query 'SecurityGroups[0].GroupId' --output text \
    --profile govcloud --region us-gov-west-1)
terraform import aws_security_group.rds $SG_ID

# Parameter group
terraform import aws_db_parameter_group.main bis3-defense-rds-pg16-dev

# Enhanced monitoring role
terraform import aws_iam_role.rds_monitoring bis3-defense-rds-monitoring-dev
terraform import aws_iam_role_policy_attachment.rds_monitoring \
    bis3-defense-rds-monitoring-dev/arn:aws-us-gov:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole

# CloudWatch log groups (AWS auto-creates these on first log flow; if yours
# already exist, import them. If not, let the apply create them.)
terraform import aws_cloudwatch_log_group.rds_postgresql \
    /aws/rds/instance/csrmfc-dev/postgresql || echo "will be created"
terraform import aws_cloudwatch_log_group.rds_upgrade \
    /aws/rds/instance/csrmfc-dev/upgrade || echo "will be created"

# The RDS instance itself
terraform import aws_db_instance.main csrmfc-dev

# Secrets Manager policy (only if you did Step 2A first)
SECRET_ARN=$(aws rds describe-db-instances \
    --db-instance-identifier csrmfc-dev \
    --query 'DBInstances[0].MasterUserSecret.SecretArn' \
    --output text --profile govcloud --region us-gov-west-1)
terraform import aws_secretsmanager_secret_policy.rds_master $SECRET_ARN
```

For the S3 archive bucket + Firehose + subscription filter — these are
**new resources** (don't exist yet), so do NOT import them. They will be
created by the apply in Step 6.

## Step 5 — First plan (THE IMPORTANT ONE)

```bash
terraform plan -out=rds-baseline.tfplan 2>&1 | tee /tmp/rds-plan.txt
```

**Read every line of the plan.** You are looking for:

- **Zero destroy actions** on `aws_db_instance.main`, `aws_db_subnet_group.main`,
  `aws_db_parameter_group.main`, `aws_security_group.rds`. A planned destroy
  here means Terraform doesn't recognize the live resource — stop and
  investigate; do NOT apply.
- **Expected creates** for new resources: S3 buckets (audit_archive,
  audit_archive_backup), Firehose stream, CloudWatch-to-Firehose IAM roles,
  subscription filter.
- **Expected updates** on the imported resources where the live config
  differs from the TF code. For each, decide: update the TF, or let the
  apply push the TF value to AWS? Prefer updating the TF unless the TF is
  the documented correct posture.

If the plan destroys your RDS instance, your Step 0 snapshot is your
recovery path.

## Step 6 — Apply

Only when the plan reads clean:

```bash
terraform apply rds-baseline.tfplan
```

This is the point where new resources (S3 archive bucket, Firehose,
subscription filter) get created. The RDS instance itself should receive
only metadata updates from this apply.

## Step 7 — Verify the audit pipeline is live

```bash
# Confirm subscription filter attached
aws logs describe-subscription-filters \
    --log-group-name /aws/rds/instance/csrmfc-dev/postgresql \
    --profile govcloud --region us-gov-west-1

# Trigger an audit event — any query works
# (from Lambda or psql connection):
# > SELECT 1;

# Wait ~5 minutes for Firehose to flush the first buffer

# Confirm an object landed in the archive bucket
aws s3 ls s3://bis3-defense-audit-archive-dev-<account-id>/rds-postgresql/ \
    --recursive --profile govcloud --region us-gov-west-1 | head -5
```

## Step 8 — Document the final state

- Commit the `terraform.tfstate` backend update (`terraform state list` to
  verify every expected resource is present).
- Update `infra/backend/DEPLOY.md` with a note that RDS is now
  Terraform-managed and the manual console path is CLOSED.
- Create a ticket for the equivalent import in `staging` and `prod`
  workspaces when they come online.

## Rollback

If any apply causes a problem you need to back out of IMMEDIATELY:

```bash
# Stop any further Terraform work in this workspace
terraform state rm aws_db_instance.main  # Remove TF's hold on the instance

# Restore from the pre-import snapshot (Step 0)
aws rds restore-db-instance-from-db-snapshot \
    --db-instance-identifier csrmfc-dev-restored \
    --db-snapshot-identifier csrmfc-dev-pre-h4-import-<date> \
    --profile govcloud --region us-gov-west-1

# Then re-point your Lambdas to the restored endpoint via the Secrets
# Manager rotation flow, and treat the original instance as scorched.
```

Deletion protection (`prevent_destroy = true` in the TF + instance-level
`deletion_protection = true` in staging/prod) means an accidental
`terraform destroy` cannot delete the instance.
