variable "region" {
  type    = string
  default = "af-south-1"
}

variable "project_name" {
  type    = string
  default = "iam-lp"
}

variable "data_bucket_name" {
  description = "Existing S3 bucket the app-reader role may read from"
  type        = string
}

variable "app_data_prefix" {
  description = "Only objects under this prefix are readable"
  type        = string
  default     = "app-data/"
}

variable "ci_trusted_principal_arn" {
  description = "ARN of the CI/CD principal allowed to assume ci-deployer"
  type        = string
}

variable "developer_trusted_account_id" {
  description = "Account whose MFA-authenticated users may assume the developer role"
  type        = string
}

variable "enable_access_analyzer" {
  description = "Create an IAM Access Analyzer (needs permission; may be blocked by SCPs)"
  type        = bool
  default     = false
}
