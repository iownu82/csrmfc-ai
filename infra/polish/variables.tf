# infra/polish/variables.tf

variable "environment" {
  description = "Deployment environment (dev/staging/prod)"
  type        = string
  default     = "dev"
}

variable "alarms_email" {
  description = "Email address to subscribe to the alarms SNS topic"
  type        = string
  default     = "fballard@ballardis3.com"
}

variable "monthly_billing_threshold" {
  description = "Monthly AWS spend threshold in USD; billing alarm fires above this"
  type        = number
  default     = 500
}
