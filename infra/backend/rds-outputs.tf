# infra/backend/rds-outputs.tf
#
# Outputs the Lambda and ops layers consume: endpoint for connection,
# port, secret ARN for retrieving master credentials, SG for referencing
# from compute, archive bucket for forensic access.

output "rds_endpoint" {
  description = "RDS Postgres writer endpoint (host:port)"
  value       = aws_db_instance.main.endpoint
}

output "rds_address" {
  description = "RDS Postgres hostname (no port)"
  value       = aws_db_instance.main.address
}

output "rds_port" {
  description = "RDS Postgres port"
  value       = aws_db_instance.main.port
}

output "rds_db_name" {
  description = "Initial database name"
  value       = aws_db_instance.main.db_name
}

output "rds_identifier" {
  description = "RDS instance identifier"
  value       = aws_db_instance.main.identifier
}

output "rds_instance_arn" {
  description = "RDS instance ARN"
  value       = aws_db_instance.main.arn
}

output "rds_security_group_id" {
  description = "Security group ID for RDS (reference from Lambda SG rules)"
  value       = aws_security_group.rds.id
}

output "rds_subnet_group_name" {
  description = "DB subnet group name (reference when adding read replicas)"
  value       = aws_db_subnet_group.main.name
}

output "rds_parameter_group_name" {
  description = "DB parameter group name"
  value       = aws_db_parameter_group.main.name
}

output "rds_master_secret_arn" {
  description = <<-DESC
    ARN of the AWS-managed master credential secret in Secrets Manager.
    Lambda roles have GetSecretValue on this via the attached policy.
    NEVER hardcode — resolve at Lambda cold-start via boto3.
  DESC
  value       = aws_db_instance.main.master_user_secret[0].secret_arn
}

output "rds_master_secret_kms_key_id" {
  description = "KMS key encrypting the master credential secret"
  value       = aws_db_instance.main.master_user_secret[0].kms_key_id
}

output "rds_postgresql_log_group_name" {
  description = "CloudWatch log group receiving postgresql logs (1-year retention)"
  value       = aws_cloudwatch_log_group.rds_postgresql.name
}

output "rds_audit_archive_bucket" {
  description = "S3 bucket holding the 5-year RDS audit archive (Object Lock COMPLIANCE)"
  value       = aws_s3_bucket.audit_archive.id
}

output "rds_audit_archive_bucket_arn" {
  description = "ARN of the 5-year RDS audit archive bucket"
  value       = aws_s3_bucket.audit_archive.arn
}

output "rds_firehose_stream_name" {
  description = "Kinesis Firehose stream name shipping postgresql logs to S3"
  value       = aws_kinesis_firehose_delivery_stream.rds_audit.name
}
