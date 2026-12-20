terraform {
  required_version = ">= 1.9.8"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }
}

provider "aws" {
  region = var.region

  # 이 PC에는 다른 계정을 가리키는 프로필도 있다. 계정이 다르면 plan 단계에서 멈춘다.
  allowed_account_ids = var.allowed_account_ids

  default_tags {
    tags = {
      Project   = "DefenseLoop"
      Stack     = "mini-stack"
      ManagedBy = "terraform"
    }
  }
}
