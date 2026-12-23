resource "aws_cloudtrail" "org" {
  name                       = "org-trail"
  s3_bucket_name             = "cspm-lab-trail"
  enable_logging             = true
  is_multi_region_trail      = false
  enable_log_file_validation = true
  tags                       = { owner = "security" }
}
