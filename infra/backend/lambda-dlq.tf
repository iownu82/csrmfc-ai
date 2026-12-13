# infra/backend/lambda-dlq.tf
#
# Shared Dead Letter Queue for all Lambda functions. Async invocation failures
# and destination routing failures send the event here instead of being
# silently dropped.
#
# Compliance:
#   AU-11  Audit record retention (DLQ events are audit records of failures)
#   IR-5   Incident monitoring
#   SI-4   Monitoring
#
# After this is applied, update aws_lambda_function.auth, aws_lambda_function.admin,
# and the SAM templates for audit-logs/poam/sprs to reference this DLQ via
# dead_letter_config.target_arn.

# ============================================================================
# SQS DLQ
# ============================================================================

resource "aws_sqs_queue" "lambda_dlq" {
  name                       = "bis3-defense-lambda-dlq-${var.environment}"
  message_retention_seconds  = 1209600  # 14 days (SQS max)
  kms_master_key_id          = data.aws_kms_alias.platform.target_key_arn
  kms_data_key_reuse_period_seconds = 300

  tags = {
    Name       = "bis3-defense-lambda-dlq-${var.environment}"
    Purpose    = "Lambda async invocation failure capture"
    Compliance = "AU-11+IR-5+SI-4"
  }
}

# ============================================================================
# IAM policy — attach to Lambda execution roles that send to this DLQ
# ============================================================================

data "aws_iam_policy_document" "lambda_dlq_write" {
  statement {
    sid    = "AllowLambdaWriteToDlq"
    effect = "Allow"
    actions = [
      "sqs:SendMessage",
      "sqs:GetQueueUrl",
    ]
    resources = [aws_sqs_queue.lambda_dlq.arn]
  }
  statement {
    sid    = "AllowLambdaKmsForDlqEncryption"
    effect = "Allow"
    actions = [
      "kms:GenerateDataKey",
      "kms:Decrypt",
    ]
    resources = [data.aws_kms_alias.platform.target_key_arn]
  }
}

resource "aws_iam_policy" "lambda_dlq_write" {
  name        = "bis3-defense-lambda-dlq-write-${var.environment}"
  description = "Allow Lambda execution roles to send to shared DLQ"
  policy      = data.aws_iam_policy_document.lambda_dlq_write.json
}

# ============================================================================
# Attach to existing Lambda execution roles
# ============================================================================

resource "aws_iam_role_policy_attachment" "lambda_auth_dlq" {
  role       = data.aws_iam_role.lambda_auth.name
  policy_arn = aws_iam_policy.lambda_dlq_write.arn
}

resource "aws_iam_role_policy_attachment" "lambda_admin_dlq" {
  role       = data.aws_iam_role.lambda_admin.name
  policy_arn = aws_iam_policy.lambda_dlq_write.arn
}

# ============================================================================
# CloudWatch alarm on DLQ depth — if messages are landing here, something's wrong
# ============================================================================

resource "aws_cloudwatch_metric_alarm" "lambda_dlq_messages" {
  alarm_name          = "bis3-defense-lambda-dlq-has-messages-${var.environment}"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 300
  statistic           = "Maximum"
  threshold           = 0
  alarm_description   = "Lambda DLQ has messages - async invocation failures occurring"
  # Wire alarm_actions to the SNS topic from infra/polish/alarms.tf when
  # that module is merged (or use data lookup / remote state)
  dimensions = {
    QueueName = aws_sqs_queue.lambda_dlq.name
  }
}

# ============================================================================
# Outputs
# ============================================================================

output "lambda_dlq_arn" {
  description = "ARN of shared Lambda DLQ - reference in aws_lambda_function.dead_letter_config"
  value       = aws_sqs_queue.lambda_dlq.arn
}

output "lambda_dlq_url" {
  value = aws_sqs_queue.lambda_dlq.url
}

output "lambda_dlq_write_policy_arn" {
  description = "Attach this to Lambda execution roles that send to the shared DLQ"
  value       = aws_iam_policy.lambda_dlq_write.arn
}
