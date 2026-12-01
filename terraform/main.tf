terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = var.project_name, ManagedBy = "terraform" }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
}

# ---------------------------------------------------------------------------
# 1. app-reader: EC2 workload, read one S3 prefix only
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app_reader" {
  name               = "${var.project_name}-app-reader"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

data "aws_iam_policy_document" "app_reader" {
  statement {
    sid       = "ReadAppObjects"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.data_bucket_name}/${var.app_data_prefix}*"]
  }
  statement {
    sid       = "ListOnlyAppPrefix"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::${var.data_bucket_name}"]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["${var.app_data_prefix}*"]
    }
  }
}

resource "aws_iam_policy" "app_reader" {
  name   = "${var.project_name}-app-reader"
  policy = data.aws_iam_policy_document.app_reader.json
}

resource "aws_iam_role_policy_attachment" "app_reader" {
  role       = aws_iam_role.app_reader.name
  policy_arn = aws_iam_policy.app_reader.arn
}

# ---------------------------------------------------------------------------
# 2. Permission boundary: hard ceiling for delegated/CI roles
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "boundary" {
  statement {
    sid    = "AllowedServices"
    effect = "Allow"
    actions = [
      "lambda:*",
      "logs:*",
      "s3:*",
      "dynamodb:*",
      "cloudwatch:*",
      "iam:PassRole",
      "iam:GetRole",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DenyPrivilegeEscalation"
    effect = "Deny"
    actions = [
      "iam:CreateUser",
      "iam:CreateAccessKey",
      "iam:CreateRole",
      "iam:AttachRolePolicy",
      "iam:PutRolePolicy",
      "iam:DeleteRolePermissionsBoundary",
      "iam:PutRolePermissionsBoundary",
      "organizations:*",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "boundary" {
  name   = "${var.project_name}-permission-boundary"
  policy = data.aws_iam_policy_document.boundary.json
}

# ---------------------------------------------------------------------------
# 3. ci-deployer: deploy Lambda functions with a name prefix, bounded
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "ci_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [var.ci_trusted_principal_arn]
    }
  }
}

resource "aws_iam_role" "lambda_exec" {
  name = "${var.project_name}-lambda-exec"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_logs" {
  role       = aws_iam_role.lambda_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role" "ci_deployer" {
  name                 = "${var.project_name}-ci-deployer"
  assume_role_policy   = data.aws_iam_policy_document.ci_trust.json
  permissions_boundary = aws_iam_policy.boundary.arn
  max_session_duration = 3600
}

data "aws_iam_policy_document" "ci_deployer" {
  statement {
    sid = "ManageProjectFunctions"
    actions = [
      "lambda:CreateFunction",
      "lambda:UpdateFunctionCode",
      "lambda:UpdateFunctionConfiguration",
      "lambda:GetFunction",
      "lambda:PublishVersion",
    ]
    resources = ["arn:aws:lambda:${var.region}:${local.account_id}:function:${var.project_name}-*"]
  }

  statement {
    sid       = "PassOnlyLambdaExecRole"
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.lambda_exec.arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_policy" "ci_deployer" {
  name   = "${var.project_name}-ci-deployer"
  policy = data.aws_iam_policy_document.ci_deployer.json
}

resource "aws_iam_role_policy_attachment" "ci_deployer" {
  role       = aws_iam_role.ci_deployer.name
  policy_arn = aws_iam_policy.ci_deployer.arn
}

# ---------------------------------------------------------------------------
# 4. developer: MFA required, short sessions, read-only
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "developer_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.developer_trusted_account_id}:root"]
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

resource "aws_iam_role" "developer" {
  name                 = "${var.project_name}-developer"
  assume_role_policy   = data.aws_iam_policy_document.developer_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "developer" {
  statement {
    sid = "ReadLogsAndFunctions"
    actions = [
      "logs:GetLogEvents",
      "logs:FilterLogEvents",
      "logs:DescribeLogGroups",
      "logs:DescribeLogStreams",
      "lambda:GetFunction",
      "lambda:ListFunctions",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "developer" {
  name   = "${var.project_name}-developer-readonly"
  policy = data.aws_iam_policy_document.developer.json
}

resource "aws_iam_role_policy_attachment" "developer" {
  role       = aws_iam_role.developer.name
  policy_arn = aws_iam_policy.developer.arn
}

# ---------------------------------------------------------------------------
# 5. auditor: read-only security review
# ---------------------------------------------------------------------------
resource "aws_iam_role" "auditor" {
  name                 = "${var.project_name}-auditor"
  assume_role_policy   = data.aws_iam_policy_document.developer_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "auditor_security_audit" {
  role       = aws_iam_role.auditor.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy_attachment" "auditor_view_only" {
  role       = aws_iam_role.auditor.name
  policy_arn = "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"
}

# ---------------------------------------------------------------------------
# 6. Access Analyzer: detect external / unused access
# ---------------------------------------------------------------------------
resource "aws_accessanalyzer_analyzer" "account" {
  count         = var.enable_access_analyzer ? 1 : 0
  analyzer_name = "${var.project_name}-analyzer"
  type          = "ACCOUNT"
}
