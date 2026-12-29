terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # Remote state. The bucket name is passed in at init time:
  #   terraform init -backend-config="bucket=wk2-tfstate-<account id>"
  # use_lockfile = S3-native locking (no DynamoDB table needed).
  backend "s3" {
    key          = "infra/terraform.tfstate"
    region       = "eu-north-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project   = "whos-knocking-v2"
      ManagedBy = "terraform"
    }
  }
}
