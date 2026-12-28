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
      Stack     = "eks-stack"
      ManagedBy = "terraform"
    }
  }
}

# 두 스택을 먼저 띄운다. 같은 폴더에서 적용한 상태 파일의 output만 읽는다.
data "terraform_remote_state" "mini" {
  backend = "local"

  config = {
    path = "${path.module}/../mini-stack/terraform.tfstate"
  }
}

data "terraform_remote_state" "base" {
  backend = "local"

  config = {
    path = "${path.module}/../mgmt-base/terraform.tfstate"
  }
}
