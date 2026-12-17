# ============================================================================
# DynamoDB - threat-intel feed items (server-side RSS cache)
# ============================================================================
#
# Written hourly by bis3-defense-threat-intel-fetch and read by
# bis3-defense-threat-intel-api (backend-lambdas/threat-intel-feed, SAM).
# The browser never contacts feed hosts; it reads this data through
# GET /feeds/threat-intel on the shared API Gateway (SC-7, SA-9).
#
# Schema (see backend-lambdas/threat-intel-feed/store.py):
#   pk  (hash)   "FEED#<feed_id>"
#   sk  (range)  "ITEM#<sha256(guid)[:40]>"  - one row per article; a
#                conditional put on this key is the guid dedupe
#                "STATE"                     - per-feed fetch status row
#   published_at  ISO 8601 UTC; range key of LSI published_index so the
#                 API reads newest-first without a scan
#   expires_at    epoch seconds; TTL = published + 30 days
#
# Contents are public news (title, link, plain-text summary, CVE ids): no
# CUI, no tenant data, no PII (author emails are dropped at ingest).
#
# Federal compliance:
#   AC-6    Least privilege - fetcher GetItem/PutItem, API GetItem/Query only
#   CP-9    Backup - point-in-time recovery
#   SC-28   Protection at rest - platform KMS CMK
#   SI-12   Information retention - TTL removes items after 30 days

resource "aws_dynamodb_table" "threat_intel" {
  name         = "bis3-defense-threat-intel-${var.environment}"
  billing_mode = "PAY_PER_REQUEST"

  hash_key  = "pk"
  range_key = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  attribute {
    name = "published_at"
    type = "S"
  }

  # Newest-first reads per feed. An LSI can only be created with the table.
  local_secondary_index {
    name            = "published_index"
    range_key       = "published_at"
    projection_type = "ALL"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = data.aws_kms_alias.platform.target_key_arn
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = {
    Name        = "bis3-defense-threat-intel-${var.environment}"
    Description = "Server-side cache of threat-intel RSS items (guid dedupe, 30-day TTL)"
    DataClass   = "public"
  }
}

output "threat_intel_table_name" {
  value       = aws_dynamodb_table.threat_intel.name
  description = "Pass to the threat-intel-feed SAM stack as ThreatIntelTableName"
}

output "threat_intel_table_arn" {
  value       = aws_dynamodb_table.threat_intel.arn
  description = "ARN of the threat-intel items table"
}
