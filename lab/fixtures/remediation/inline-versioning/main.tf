resource "aws_s3_bucket" "archive" {
  bucket = "cspm-lab-archive"

  versioning {
    enabled = false
  }
}
