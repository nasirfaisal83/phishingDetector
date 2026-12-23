terraform {
  # 1.9+ is needed for variable validations that reference other variables.
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # Local state on the operator's encrypted laptop (git-ignored). It is a short-lived demo with a
  # single operator, so a remote backend would add an S3 bucket to bootstrap and clean up for little gain.
}

provider "aws" {
  region  = var.region
  profile = var.aws_profile

  # Hard guard: Terraform refuses to plan or apply against any other account.
  allowed_account_ids = [var.expected_account_id]

  default_tags {
    tags = local.tags
  }
}
