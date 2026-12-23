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
  description = "미니 스택 VPC 대역"
  type        = string
  default     = "10.20.0.0/16"
}

variable "instance_type" {
  description = "Juice Shop을 돌리고 요청 세트를 보내는 인스턴스. AMI 아키텍처는 이 값에서 정한다."
  type        = string
  default     = "t4g.small"
}

variable "managed_rule_groups" {
  description = "Web ACL에 처음 넣는 AWS 관리형 규칙 그룹(우선순위는 목록 순서). 버전을 고정하지 않으면 AWS가 기본 버전을 옮길 때 규칙이 바뀐다."
  type = list(object({
    name    = string
    version = string
  }))
  default = [
    { name = "AWSManagedRulesCommonRuleSet", version = "Version_1.23" },
    { name = "AWSManagedRulesSQLiRuleSet", version = "Version_2.5" },
    { name = "AWSManagedRulesKnownBadInputsRuleSet", version = "Version_1.26" },
    { name = "AWSManagedRulesUnixRuleSet", version = "Version_3.3" },
  ]
}

variable "managed_rules_count_only" {
  description = "true면 규칙마다 Count로 덮어쓴 상태로 만든다(막지 않고 로그에만 남김). WAF executor를 쓰려면 true여야 한다. false면 AWS의 기본 동작(대부분 Block)이다. 만들 때만 적용된다."
  type        = bool
  default     = true
}

variable "block_content_rules" {
  description = "true면 공격을 찾는 규칙만 Block으로 올린다. 요청 형태를 보는 규칙(request-form-rules.json)은 Count로 남는다. 평가용 요청 세트를 막는 실행(just aws-measure-v1 block)에만 쓴다. 띄운 뒤에 값을 바꿔 적용하면 Web ACL을 지우고 새로 만든다."
  type        = bool
  default     = false

  validation {
    condition     = var.managed_rules_count_only || !var.block_content_rules
    error_message = "managed_rules_count_only가 false면 덮어쓸 규칙이 없어 block_content_rules를 쓸 수 없다."
  }
}

variable "waf_log_retention_days" {
  description = "WAF 로그 보관 일수. 스택을 지우면 로그 그룹도 지워지므로 결과는 destroy 전에 내보낸다."
  type        = number
  default     = 7
}
