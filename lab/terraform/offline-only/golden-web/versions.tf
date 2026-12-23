# OFFLINE ONLY. This configuration is deliberately insecure and must never be
# applied. It documents the lab scenario behind lab/fixtures/terraform/golden-web.plan.json.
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
  region                      = "eu-central-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}
