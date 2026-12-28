variable "region" {
  description = "배포 리전"
  type        = string
  default     = "ap-northeast-2"
}

variable "allowed_account_ids" {
  description = "이 스택을 만들 수 있는 AWS 계정 ID. 공개 저장소라 커밋하지 않는 terraform.tfvars에 둔다."
  type        = list(string)

  validation {
    condition     = length(var.allowed_account_ids) > 0 && alltrue([for id in var.allowed_account_ids : can(regex("^[0-9]{12}$", id))])
    error_message = "12자리 AWS 계정 ID를 하나 이상 넣는다."
  }
}

variable "vpc_cidr" {
  description = "관리 VPC 대역. 미니 스택(10.20.0.0/16)과 겹치면 피어링할 수 없다."
  type        = string
  default     = "10.30.0.0/16"
}

variable "gpu_instance_types" {
  description = "실험 C에서 견줄 GPU 인스턴스. 모두 제공되는 가용 영역에만 서브넷을 만든다."
  type        = list(string)
  default     = ["g6.xlarge", "g5.xlarge"]
}

variable "db_engine_version" {
  description = "RDS PostgreSQL 버전. 로컬(pg17)과 주 버전을 맞춘다."
  type        = string
  default     = "17.12"
}

variable "db_instance_class" {
  description = "RDS 인스턴스 크기"
  type        = string
  default     = "db.t4g.small"
}

variable "db_final_snapshot" {
  description = "RDS를 지울 때 만드는 최종 스냅샷의 이름"
  type        = string
  default     = "defenseloop-mgmt-final"
}

variable "db_restore_from_snapshot" {
  description = "복구 시험에서만 쓴다. 스냅샷 이름을 넣으면 지금 DB를 최종 스냅샷을 남기며 지우고, 이 스냅샷으로 다시 만든다."
  type        = string
  default     = null
}
