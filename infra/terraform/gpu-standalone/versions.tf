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

  # provider는 GPU 재고가 없다는 오류도 다시 시도한다. 기본값 25번이면 50분 가까이 "Still creating"만 나온다.
  max_retries = 10

  default_tags {
    tags = {
      Project   = "DefenseLoop"
      Stack     = "gpu-standalone"
      ManagedBy = "terraform"
    }
  }
}
