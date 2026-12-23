variable "aws_region" {
  description = "AWS region (e.g., us-gov-west-1 for AWS GovCloud or us-east-1)."
  type        = string
  default     = "us-gov-west-1"
}

variable "project_name" {
  description = "Workload identifier."
  type        = string
  default     = "secops-mcp-agent"
}

variable "environment" {
  description = "Deployment enclave environment."
  type        = string
  default     = "prod"
}

variable "common_tags" {
  description = "Mandatory compliance and ownership tags."
  type        = map(string)
  default = {
    Project        = "secops-mcp-agent"
    ManagedBy      = "terraform"
    Classification = "CUI"
  }
}
