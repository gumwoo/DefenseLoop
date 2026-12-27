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

variable "commit" {
  description = "서버에서 쓸 이 저장소의 커밋. GitHub에 올라가 있어야 한다. 바꿔 적용하면 서버를 지우고 새로 만든다."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{40}$", var.commit))
    error_message = "40자리 커밋 해시를 넣는다(git rev-parse origin/main)."
  }
}

variable "instance_type" {
  description = "GPU 인스턴스. 재고가 없으면 목록의 다음 것으로 바꾼다."
  type        = string
  default     = "g6.xlarge"

  validation {
    condition     = contains(["g6.xlarge", "g6.2xlarge", "g5.xlarge"], var.instance_type)
    error_message = "VRAM 24GB 한 장짜리(g6.xlarge, g6.2xlarge, g5.xlarge)만 쓴다. 비용과 시간을 이 셋으로 계산했다."
  }
}

variable "availability_zone" {
  description = "가용 영역. 비워 두면 AWS가 고른다. 재고가 없을 때만 정한다."
  type        = string
  default     = null
}

variable "max_hours" {
  description = "켜진 뒤 이 시간이 지나면 서버가 스스로 꺼진다. 다시 켜면 처음부터 센다."
  type        = number
  default     = 6

  validation {
    condition     = var.max_hours >= 1 && var.max_hours <= 12 && floor(var.max_hours) == var.max_hours
    error_message = "1에서 12 사이의 정수를 넣는다."
  }
}
