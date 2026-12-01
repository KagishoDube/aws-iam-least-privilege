output "role_arns" {
  value = {
    app_reader  = aws_iam_role.app_reader.arn
    ci_deployer = aws_iam_role.ci_deployer.arn
    developer   = aws_iam_role.developer.arn
    auditor     = aws_iam_role.auditor.arn
  }
}

output "permission_boundary_arn" {
  value = aws_iam_policy.boundary.arn
}
