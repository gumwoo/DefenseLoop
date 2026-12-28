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

variable "admin_cidrs" {
  description = "kubectl을 돌릴 PC의 공인 IP(/32). EKS API 서버를 이 주소에만 연다."
  type        = list(string)

  validation {
    condition     = length(var.admin_cidrs) > 0 && alltrue([for cidr in var.admin_cidrs : can(regex("/32$", cidr)) && can(cidrhost(cidr, 0))])
    error_message = "공인 IP를 203.0.113.10/32처럼 /32로 하나 이상 넣는다."
  }
}

variable "kubernetes_version" {
  description = "EKS 버전. standard 지원 구간에서 고른다(기술선택 근거 2-1절). 바꾸면 addon_versions도 함께 바꾼다."
  type        = string
  default     = "1.37"
}

# 2026-12-28에 aws eks describe-addon-versions로 조회한 1.37의 기본 버전이다.
variable "addon_versions" {
  description = "관리형 애드온의 버전. 적지 않으면 만들 때마다 AWS가 고른 버전이 들어온다."
  type = object({
    vpc_cni            = string
    kube_proxy         = string
    coredns            = string
    pod_identity_agent = string
    ebs_csi            = string
  })
  default = {
    vpc_cni            = "v1.23.4-eksbuild.3"
    kube_proxy         = "v1.37.0-eksbuild.45"
    coredns            = "v1.14.7-eksbuild.42"
    pod_identity_agent = "v1.4.1-eksbuild.3"
    ebs_csi            = "v1.70.0-eksbuild.1"
  }
}

variable "cpu_instance_type" {
  description = "CPU 노드의 크기. kind에서 재고 골랐다(experiments/run-kind-usage). 메모리가 모자라면 m6i.large로 바꾼다. 노드 그룹을 새로 만든다."
  type        = string
  default     = "c5a.large"
}

variable "gpu_instance_type" {
  description = "GPU 노드의 크기. 실험 C에서 g5.xlarge로 바꾸면 노드 그룹을 새로 만든다."
  type        = string
  default     = "g6.xlarge"

  validation {
    condition     = contains(["g6.xlarge", "g5.xlarge"], var.gpu_instance_type)
    error_message = "g6.xlarge나 g5.xlarge만 쓴다(기술선택 근거 2-2절)."
  }
}

variable "gpu_node_count" {
  description = "GPU 노드 수. 평소 0이고 실험할 때만 1로 올린다."
  type        = number
  default     = 0

  validation {
    condition     = contains([0, 1], var.gpu_node_count)
    error_message = "0이나 1만 된다."
  }
}

# EBS 볼륨은 만든 가용 영역의 노드에만 붙는다. 노드가 바뀌어도 볼륨이 따라가게 한 영역에 둔다.
# 노드 장애까지만 다루고 AZ 장애는 범위 밖이다(기술선택 근거 2-10절).
variable "cpu_availability_zone" {
  description = "CPU 노드 두 대를 놓을 가용 영역. NAT Gateway, RDS와 같은 곳이다."
  type        = string
  default     = "ap-northeast-2a"
}

variable "gpu_availability_zone" {
  description = "GPU 노드를 놓을 가용 영역. 재고가 없으면 2c나 2d로 바꾼다. 바꾸면 모델 파일을 다시 받아야 한다."
  type        = string
  default     = "ap-northeast-2a"
}
