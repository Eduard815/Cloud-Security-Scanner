variable "http_tokens" {
  type    = string
  default = "optional"
}

variable "db_password" {
  type      = string
  sensitive = true
}

locals {
  user_data = "#!/bin/sh\necho lab\n"
}

resource "aws_s3_bucket" "customer_data" {
  bucket = "cspm-lab-customer-data"
  tags = {
    owner                 = "data-team"
    "cspm:visibility"     = "private"
    "cspm:classification" = "sensitive"
    "cspm:criticality"    = "critical"
  }
}

resource "aws_s3_bucket_public_access_block" "customer_data" {
  bucket = aws_s3_bucket.customer_data.id

  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_versioning" "customer_data" {
  bucket = aws_s3_bucket.customer_data.id
  versioning_configuration {
    status = "Suspended"
  }
}

resource "aws_s3_bucket_ownership_controls" "customer_data" {
  bucket = aws_s3_bucket.customer_data.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket" "public_assets" {
  bucket = "cspm-lab-public-assets"
  tags = {
    owner             = "web-team"
    "cspm:visibility" = "public"
  }
}

resource "aws_s3_bucket_policy" "public_assets" {
  bucket = aws_s3_bucket.public_assets.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::cspm-lab-public-assets/*"
    }]
  })
}

resource "aws_s3_bucket" "logs" {
  bucket_prefix = "cspm-lab-logs-"
}

resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

module "database" {
  source      = "./modules/database"
  db_password = var.db_password
}
