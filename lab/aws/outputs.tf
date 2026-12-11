output "account_id" {
  value = local.account
}

output "lab_bucket" {
  value = aws_s3_bucket.lab.bucket
}

output "honey_secret_arn" {
  value = aws_secretsmanager_secret.honey.arn
}

output "ops_role_arn" {
  value = aws_iam_role.ops.arn
}

output "reflex_role_arn" {
  value = aws_iam_role.reflex.arn
}
