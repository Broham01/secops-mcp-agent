terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# Private ECR repository with immutable tags and automated vulnerability scanning
resource "aws_ecr_repository" "secops_mcp" {
  name                 = "${var.project_name}-${var.environment}"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
  }

  tags = var.common_tags
}

# 365-day SIEM-compliant CloudWatch Log Group for container stdout JSON audit logs
resource "aws_cloudwatch_log_group" "secops_mcp" {
  name              = "/enclave/${var.project_name}/${var.environment}"
  retention_in_days = 365
  tags              = var.common_tags
}

# Least-privilege IAM role for Kubernetes workload (IRSA pattern)
resource "aws_iam_role" "secops_mcp_workload" {
  name = "${var.project_name}-${var.environment}-workload-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "pods.eks.amazonaws.com" }
        Action    = ["sts:AssumeRole", "sts:TagSession"]
      }
    ]
  })

  tags = var.common_tags
}
