# infra/polish/alarms.tf
#
# Baseline CloudWatch alarms. All route to a single SNS topic subscribed to
# an email endpoint.
#
# Note on billing: GovCloud does NOT expose AWS/Billing CloudWatch metrics
# the way commercial AWS does. Use AWS Budgets instead for cost alerts;
# declare separately via aws_budgets_budget resource.
#
# Compliance:
#   CA-7  Continuous monitoring
#   IR-5  Incident monitoring
#   SI-4  Information system monitoring
#   AU-6  Audit review, analysis, reporting

# ============================================================================
# SNS TOPIC for all alarms
# ============================================================================

resource "aws_sns_topic" "alarms" {
  name              = "bis3-defense-alarms-${var.environment}"
  kms_master_key_id = data.aws_kms_alias.platform.target_key_arn

  tags = {
    Name       = "bis3-defense-alarms-${var.environment}"
    Compliance = "CA-7+IR-5+SI-4+AU-6"
  }
}

resource "aws_sns_topic_subscription" "alarms_email" {
  topic_arn = aws_sns_topic.alarms.arn
  protocol  = "email"
  endpoint  = var.alarms_email
}

# ============================================================================
# RDS: CPU, storage, connections
# ============================================================================

resource "aws_cloudwatch_metric_alarm" "rds_cpu_high" {
  alarm_name          = "bis3-defense-rds-cpu-high-${var.environment}"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "CPUUtilization"
  namespace           = "AWS/RDS"
  period              = 300
  statistic           = "Average"
  threshold           = 80
  alarm_description   = "RDS CPU above 80 percent for 10 min"
  alarm_actions       = [aws_sns_topic.alarms.arn]
  dimensions = {
    DBInstanceIdentifier = "csrmfc-${var.environment}"
  }
}

resource "aws_cloudwatch_metric_alarm" "rds_free_storage_low" {
  alarm_name          = "bis3-defense-rds-free-storage-low-${var.environment}"
  comparison_operator = "LessThanThreshold"
  evaluation_periods  = 2
  metric_name         = "FreeStorageSpace"
  namespace           = "AWS/RDS"
  period              = 300
  statistic           = "Average"
  threshold           = 2147483648
  alarm_description   = "RDS free storage below 2 GiB"
  alarm_actions       = [aws_sns_topic.alarms.arn]
  dimensions = {
    DBInstanceIdentifier = "csrmfc-${var.environment}"
  }
}

resource "aws_cloudwatch_metric_alarm" "rds_connections_high" {
  alarm_name          = "bis3-defense-rds-connections-high-${var.environment}"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "DatabaseConnections"
  namespace           = "AWS/RDS"
  period              = 300
  statistic           = "Maximum"
  threshold           = 50
  alarm_description   = "RDS connection count above 50 for 10 min"
  alarm_actions       = [aws_sns_topic.alarms.arn]
  dimensions = {
    DBInstanceIdentifier = "csrmfc-${var.environment}"
  }
}

# ============================================================================
# Lambda: aggregate error rate across all functions
# ============================================================================

resource "aws_cloudwatch_metric_alarm" "lambda_errors_high" {
  alarm_name          = "bis3-defense-lambda-errors-high-${var.environment}"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 5
  alarm_description   = "Lambda errors above 5 in 5 min (aggregate across all functions)"
  alarm_actions       = [aws_sns_topic.alarms.arn]
}

# ============================================================================
# API Gateway: 5xx error rate on the backend REST API
# ============================================================================

resource "aws_cloudwatch_metric_alarm" "apigw_backend_5xx" {
  alarm_name          = "bis3-defense-apigw-backend-5xx-${var.environment}"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "5XXError"
  namespace           = "AWS/ApiGateway"
  period              = 300
  statistic           = "Sum"
  threshold           = 5
  alarm_description   = "Backend API Gateway 5xx errors above 5 in 5 min"
  alarm_actions       = [aws_sns_topic.alarms.arn]
  dimensions = {
    ApiName = "bis3-defense-backend-api"
    Stage   = "staging"
  }
}

# ============================================================================
# Outputs
# ============================================================================

output "alarms_sns_topic_arn" {
  description = "SNS topic ARN for all CloudWatch alarms"
  value       = aws_sns_topic.alarms.arn
}
