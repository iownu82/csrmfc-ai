# infra/backend/vpc-endpoints.tf
#
# VPC endpoints let Lambdas reach AWS services without leaving the VPC.
# Without these, Lambdas in private subnets (with no NAT) cannot reach
# Cognito, Secrets Manager, KMS, CloudWatch Logs, or S3 - they would just
# fail to make API calls.
#
# Endpoint types:
#   Gateway endpoints (free, route-table-based): S3, DynamoDB
#   Interface endpoints (~$7.20/mo + data, ENI-based): Cognito, Secrets Mgr, KMS, Logs
#
# Cost: ~$22-30/month total (4 interface endpoints x $7.20 + minor data)
#
# Federal compliance:
#   SC-7    Boundary Protection - all AWS API calls stay on AWS backbone
#   SC-7(4) Boundary Protection: External Telecom Services - no public internet
#   SC-7(5) Boundary Protection: Deny-by-default - no IGW, no NAT
#   AC-4    Information Flow Enforcement - explicit per-service endpoints

# ============================================================================
# S3 - Gateway endpoint (FREE)
# ============================================================================

# Gateway endpoint adds a route to the VPC route table that sends S3 traffic
# directly to S3 over the AWS backbone. No ENI, no charges, no security group.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.us-gov-west-1.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]

  tags = {
    Name         = "bis3-defense-vpce-s3"
    Description  = "Gateway endpoint for S3 access from private subnets"
    EndpointType = "gateway"
    Service      = "s3"
  }
}

# ============================================================================

# ============================================================================
# DynamoDB - Gateway endpoint (FREE)
# ============================================================================

# Keeps DynamoDB traffic (passkey credentials, threat-intel cache) on the AWS
# backbone instead of the NAT Gateway. The route is a prefix-list entry,
# which is more specific than the 0.0.0.0/0 NAT route, so the existing
# clients (boto3 default regional endpoint) switch over with no code or
# config change. The Lambda SG already allows 443 egress. No IAM policy uses
# aws:SourceIp / aws:SourceVpce, so nothing keyed to the NAT path breaks.
#
# Endpoint policy: only this account's bis3-defense-* tables are reachable
# through the endpoint (data-exfiltration guard, AC-4). Identity policies
# still decide what each role may do on those tables.
resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.us-gov-west-1.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OwnAccountProjectTablesOnly"
      Effect    = "Allow"
      Principal = "*"
      Action    = "dynamodb:*"
      Resource = [
        "arn:aws-us-gov:dynamodb:us-gov-west-1:${data.aws_caller_identity.current.account_id}:table/bis3-defense-*",
      ]
    }]
  })

  tags = {
    Name         = "bis3-defense-vpce-dynamodb"
    Description  = "Gateway endpoint for DynamoDB access from private subnets"
    EndpointType = "gateway"
    Service      = "dynamodb"
  }
}

# ============================================================================
# SECRETS MANAGER - Interface endpoint
# ============================================================================

resource "aws_vpc_endpoint" "secretsmanager" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.us-gov-west-1.secretsmanager"
  vpc_endpoint_type = "Interface"

  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
  private_dns_enabled = true

  tags = {
    Name         = "bis3-defense-vpce-secretsmanager"
    Description  = "Interface endpoint for Secrets Manager"
    EndpointType = "interface"
    Service      = "secretsmanager"
  }
}

# ============================================================================
# KMS - Interface endpoint
# ============================================================================

resource "aws_vpc_endpoint" "kms" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.us-gov-west-1.kms"
  vpc_endpoint_type = "Interface"

  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
  private_dns_enabled = true

  tags = {
    Name         = "bis3-defense-vpce-kms"
    Description  = "Interface endpoint for KMS - decrypt secrets - generate data keys"
    EndpointType = "interface"
    Service      = "kms"
  }
}

# ============================================================================
# CLOUDWATCH LOGS - Interface endpoint
# ============================================================================

resource "aws_vpc_endpoint" "logs" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.us-gov-west-1.logs"
  vpc_endpoint_type = "Interface"

  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
  private_dns_enabled = true

  tags = {
    Name         = "bis3-defense-vpce-logs"
    Description  = "Interface endpoint for CloudWatch Logs - Lambda log delivery"
    EndpointType = "interface"
    Service      = "logs"
  }
}
