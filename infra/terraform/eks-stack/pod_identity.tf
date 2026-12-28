# 역할마다 서비스 계정 하나다. 여기 없는 앱(control-plane, agent, 네트워크 정책 실행기, vLLM)은 AWS 권한이 없다.
locals {
  # WAF 로그 그룹의 ARN은 끝에 :*가 있는 것과 없는 것 둘이다. FilterLogEvents가 어느 쪽을 보는지 AWS 문서끼리 달라 둘 다 적는다.
  read_waf_log = {
    Effect   = "Allow"
    Action   = "logs:FilterLogEvents"
    Resource = [local.mini.waf_log_group_arn, "${local.mini.waf_log_group_arn}:*"]
  }

  pod_roles = {
    vpc-cni = {
      namespace       = "kube-system"
      service_account = "aws-node"
    }
    ebs-csi = {
      namespace       = "kube-system"
      service_account = "ebs-csi-controller-sa"
    }
    log-collector = {
      namespace       = "defenseloop"
      service_account = "log-collector"
    }
    waf-executor = {
      namespace       = "defenseloop"
      service_account = "waf-executor"
    }
  }

  # AWS가 관리하는 정책을 쓰는 것
  pod_managed_policies = {
    vpc-cni = "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy"
    ebs-csi = "arn:aws:iam::aws:policy/AmazonEBSCSIDriverPolicyV2"
  }

  # 직접 좁힌 것
  pod_statements = {
    log-collector = [local.read_waf_log]
    waf-executor = [
      {
        Effect   = "Allow"
        Action   = ["wafv2:GetWebACL", "wafv2:UpdateWebACL"]
        Resource = local.mini.web_acl_arn
      },
      {
        # 관리형 규칙 그룹을 쓰는 Web ACL은 UpdateWebACL이 규칙 그룹 쪽 권한도 본다(mini-stack/waf_executor.tf).
        Effect   = "Allow"
        Action   = "wafv2:UpdateWebACL"
        Resource = "arn:aws:wafv2:${var.region}:${data.aws_caller_identity.current.account_id}:regional/managedruleset/*/*"
      },
      # 재검증이 자기가 보낸 요청의 로그를 찾는다.
      local.read_waf_log,
    ]
  }
}

data "aws_caller_identity" "current" {}

resource "aws_iam_role" "pod" {
  for_each = local.pod_roles

  name = "${local.name}-pod-${each.key}"

  # 역할이 다른 서비스 계정에 잘못 연결돼도 이 네임스페이스와 서비스 계정이 아니면 쓰지 못한다.
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "pods.eks.amazonaws.com" }
      Action    = ["sts:AssumeRole", "sts:TagSession"]
      Condition = {
        StringEquals = {
          "aws:RequestTag/eks-cluster-name"           = local.name
          "aws:RequestTag/kubernetes-namespace"       = each.value.namespace
          "aws:RequestTag/kubernetes-service-account" = each.value.service_account
        }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "pod" {
  for_each = local.pod_managed_policies

  role       = aws_iam_role.pod[each.key].name
  policy_arn = each.value
}

resource "aws_iam_role_policy" "pod" {
  for_each = local.pod_statements

  name = "defenseloop"
  role = aws_iam_role.pod[each.key].id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value
  })
}

# 애드온의 것은 애드온이 연결한다.
resource "aws_eks_pod_identity_association" "app" {
  for_each = local.pod_statements

  cluster_name    = aws_eks_cluster.main.name
  namespace       = local.pod_roles[each.key].namespace
  service_account = local.pod_roles[each.key].service_account
  role_arn        = aws_iam_role.pod[each.key].arn
}
