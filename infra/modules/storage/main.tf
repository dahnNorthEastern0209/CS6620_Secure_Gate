data "aws_caller_identity" "current" {}

locals {
  bucket_name = "${var.project}-reports-${data.aws_caller_identity.current.account_id}"
}

# The bucket is created by scripts/bootstrap.sh: this Learner Lab blocks
# s3:GetBucketObjectLockConfiguration, which Terraform calls after creating a bucket.
data "aws_s3_bucket" "reports" {
  bucket = local.bucket_name
}


resource "aws_s3_bucket_server_side_encryption_configuration" "reports" {
  bucket = data.aws_s3_bucket.reports.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket = data.aws_s3_bucket.reports.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}


resource "aws_s3_bucket_versioning" "reports" {
  bucket = data.aws_s3_bucket.reports.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_ssm_parameter" "reports_bucket" {
  name        = "/${var.project}/reports-bucket"
  description = "S3 bucket containing SecureGate scan reports"
  type        = "String"
  value       = data.aws_s3_bucket.reports.bucket

  tags = {
    Project = var.project
  }
}
