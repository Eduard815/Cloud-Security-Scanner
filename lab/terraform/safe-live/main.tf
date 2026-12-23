# SAFE-LIVE: minimal resources approved for the owned sandbox account (L2).
# One private bucket with every protection on, fictitious data only.
# Apply manually, from your own machine, with your own sandbox credentials.
# The scanner never runs terraform apply.
terraform {
  required_version = "= 1.17.3"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.80.0"
    }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "eu-central-1"
}

variable "suffix" {
  type        = string
  description = "unique suffix for the bucket name"
}

resource "aws_s3_bucket" "lab" {
  bucket = "cspm-safe-live-${var.suffix}"
  tags = {
    owner             = "cspm-lab"
    "cspm:visibility" = "private"
  }
}

resource "aws_s3_bucket_public_access_block" "lab" {
  bucket                  = aws_s3_bucket.lab.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "lab" {
  bucket = aws_s3_bucket.lab.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_ownership_controls" "lab" {
  bucket = aws_s3_bucket.lab.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}
