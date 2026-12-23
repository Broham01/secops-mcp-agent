output "ecr_repository_url" {
  description = "Private ECR repository URL for immutable secops-mcp-agent images."
  value       = aws_ecr_repository.secops_mcp.repository_url
}

output "cloudwatch_log_group_name" {
  description = "365-day retention CloudWatch Log Group for SIEM JSON audit logs."
  value       = aws_cloudwatch_log_group.secops_mcp.name
}

output "workload_iam_role_arn" {
  description = "Least-privilege IAM role ARN for EKS Pod Identity / IRSA."
  value       = aws_iam_role.secops_mcp_workload.arn
}
