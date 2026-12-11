# The Burst, AWS lab (BUILD_PLAN section 11.1).
#
# Apply this ONLY in a separate sandbox account you own. Everything is tagged project=reflex-lab.
# The leaked access key is NOT created here (Terraform state would hold its secret); the emulator's
# `setup` command creates it and writes it to lab/aws/secrets/, which is git-ignored.
#
#   terraform init && terraform apply -var budget_email=you@example.com
#
# Cost: no compute. One Secrets Manager secret (about $0.40 a month, prorated) and an empty-ish
# S3 bucket. Destroy when done: terraform destroy.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition
  hub       = coalesce(var.reflex_hub_account_id, local.account)
}

resource "random_id" "suffix" {
  byte_length = 4
}

# --- The things the leaked key can reach ---------------------------------------------------

resource "aws_s3_bucket" "lab" {
  bucket        = "reflex-lab-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "lab" {
  bucket                  = aws_s3_bucket.lab.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_object" "readme" {
  bucket  = aws_s3_bucket.lab.id
  key     = "readme.txt"
  content = "Reflex lab bucket. Nothing real here."
}

resource "random_password" "honey" {
  length  = 32
  special = false
}

resource "aws_secretsmanager_secret" "honey" {
  name                    = "reflex-lab/honey-db-${random_id.suffix.hex}"
  description             = "Honey secret for the Reflex lab. Reading it is the signal."
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "honey" {
  secret_id     = aws_secretsmanager_secret.honey.id
  secret_string = jsonencode({ username = "lab", password = random_password.honey.result })
}

# --- The leaked identity ---------------------------------------------------------------------

resource "aws_iam_user" "ci" {
  name = "legacy-ci-deployer"
  tags = { owner = "platform-team" }
}

resource "aws_iam_user_policy" "ci" {
  name = "ci-self-service"
  user = aws_iam_user.ci.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "LabBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetObject"]
        Resource = [aws_s3_bucket.lab.arn, "${aws_s3_bucket.lab.arn}/*"]
      },
      {
        Sid      = "HoneySecret"
        Effect   = "Allow"
        Action   = "secretsmanager:GetSecretValue"
        Resource = aws_secretsmanager_secret.honey.arn
      },
      {
        Sid      = "SelfKeys"
        Effect   = "Allow"
        Action   = ["iam:CreateAccessKey", "iam:ListAccessKeys"]
        Resource = aws_iam_user.ci.arn
      },
      {
        Sid      = "SelfPolicyRead"
        Effect   = "Allow"
        Action   = ["iam:ListAttachedUserPolicies", "iam:ListUserPolicies", "iam:GetUserPolicy"]
        Resource = aws_iam_user.ci.arn
      },
      {
        Sid      = "OpsRole"
        Effect   = "Allow"
        Action   = "sts:AssumeRole"
        Resource = aws_iam_role.ops.arn
      },
    ]
  })
}

resource "aws_iam_role" "ops" {
  name = "lab-ops-readonly"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:${local.partition}:iam::${local.account}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "ops" {
  name = "ops-readonly"
  role = aws_iam_role.ops.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:ListRoles", "ec2:DescribeInstances", "s3:ListAllMyBuckets"]
      Resource = "*"
    }]
  })
}

# --- Reflex's own read-only role (docs/permissions.md) -----------------------------------------

resource "aws_iam_role" "reflex" {
  name = "ReflexReadOnly"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:${local.partition}:iam::${local.hub}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "reflex" {
  name = "ReflexReadOnly"
  role = aws_iam_role.reflex.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "ReflexReadOnly"
      Effect = "Allow"
      Action = [
        "sts:GetAccessKeyInfo",
        "sts:GetCallerIdentity",
        "iam:GetAccessKeyLastUsed",
        "iam:ListAccessKeys",
        "iam:GetUser",
        "iam:ListUsers",
        "iam:ListAttachedUserPolicies",
        "iam:ListUserPolicies",
        "iam:GetUserPolicy",
        "iam:ListGroupsForUser",
        "iam:ListAttachedGroupPolicies",
        "iam:ListGroupPolicies",
        "iam:GetGroupPolicy",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:ListRoles",
        "iam:GetRole",
        "iam:SimulatePrincipalPolicy",
        "cloudtrail:LookupEvents",
        "cloudtrail:DescribeTrails",
        "ec2:DescribeRegions",
      ]
      Resource = "*"
    }]
  })
}

# --- Guard rail on cost --------------------------------------------------------------------------

resource "aws_budgets_budget" "lab" {
  name         = "reflex-lab"
  budget_type  = "COST"
  limit_amount = var.budget_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 50
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.budget_email]
  }
}
