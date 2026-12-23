variable "block" {
  type    = bool
  default = false
}

resource "aws_s3_bucket" "data" {
  bucket = "cspm-lab-data"
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = var.block
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}
