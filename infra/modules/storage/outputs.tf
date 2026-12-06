output "reports_bucket_name" {
  description = "Name of the S3 bucket containing SecureGate scan reports"
  value       = data.aws_s3_bucket.reports.bucket
}

output "reports_bucket_arn" {
  description = "ARN of the SecureGate scan reports bucket"
  value       = data.aws_s3_bucket.reports.arn
}

output "reports_bucket_param" {
  description = "SSM parameter containing the reports bucket name"
  value       = aws_ssm_parameter.reports_bucket.name
}
