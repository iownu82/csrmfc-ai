# infra/frontend/acm.tf
#
# ACM certificate for staging.csrmfc.com in us-gov-west-1.
# (NOT us-east-1 because we're not using commercial CloudFront - everything
# stays in GovCloud per the security-first architecture decision.)
#
# DNS validation: ACM creates _acme-challenge CNAME records that we must
# manually add to Cloudflare for csrmfc.com. After the records propagate,
# ACM auto-validates and issues the certificate.
#
# Federal compliance:
#   SC-12 Cryptographic Key Establishment - certificate provisioning
#   SC-13 Cryptographic Protection - TLS 1.2+ for all viewer connections
#   SC-23 Session Authenticity - prevents MITM via signed cert chain

resource "aws_acm_certificate" "staging" {
  domain_name       = "staging.app.bis3ai.com"
  validation_method = "DNS"

  # When we replace this cert (e.g., expand to *.csrmfc.com later), AWS
  # creates the new cert before destroying the old to avoid downtime.
  lifecycle {
    create_before_destroy = true
  }

  tags = {
    Name        = "bis3-defense-staging-cert"
    Description = "ACM cert for staging.csrmfc.com"
    Domain      = "staging.app.bis3ai.com"
  }
}

# Wait for DNS validation to complete.
# This resource will block terraform apply until the DNS validation records
# (which YOU add to Cloudflare manually) are validated by ACM.
# Typical wait: 5-15 minutes after DNS records propagate.
resource "aws_acm_certificate_validation" "staging" {
  certificate_arn = aws_acm_certificate.staging.arn

  # Use a longer-than-default timeout to accommodate manual DNS step
  timeouts {
    create = "30m"
  }
}

# ============================================================================
# NEW DOMAIN CERTS (csrmfc.com migration - Phase 7)
# ============================================================================
# Added during the staging.app.bis3ai.com -> staging.csrmfc.com cutover.
# Both the new and old certs coexist until the cutover is fully verified
# and the old domain is decommissioned.
#
# Compliance: SC-12, SC-13, SC-23 (same as the staging cert above).

resource "aws_acm_certificate" "frontend_new" {
  domain_name       = "staging.csrmfc.com"
  validation_method = "DNS"
  lifecycle { create_before_destroy = true }
  tags = {
    Name        = "bis3-defense-staging-csrmfc-frontend-cert"
    Description = "ACM cert for staging.csrmfc.com frontend"
    Domain      = "staging.csrmfc.com"
  }
}

resource "aws_acm_certificate" "backend_new" {
  domain_name       = "api.staging.csrmfc.com"
  validation_method = "DNS"
  lifecycle { create_before_destroy = true }
  tags = {
    Name        = "bis3-defense-staging-csrmfc-backend-cert"
    Description = "ACM cert for api.staging.csrmfc.com"
    Domain      = "api.staging.csrmfc.com"
  }
}

output "frontend_new_cert_arn" {
  description = "ARN of the staging.csrmfc.com cert (pending DNS validation)"
  value       = aws_acm_certificate.frontend_new.arn
}

output "backend_new_cert_arn" {
  description = "ARN of the api.staging.csrmfc.com cert (pending DNS validation)"
  value       = aws_acm_certificate.backend_new.arn
}

output "frontend_new_cert_validation" {
  description = "DNS validation records for frontend cert"
  value       = aws_acm_certificate.frontend_new.domain_validation_options
}

output "backend_new_cert_validation" {
  description = "DNS validation records for backend cert"
  value       = aws_acm_certificate.backend_new.domain_validation_options
}
