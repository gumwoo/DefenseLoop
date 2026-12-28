# 애드온의 설정 이름은 aws eks describe-addon-configuration의 스키마로 확인했다.

resource "aws_eks_addon" "pod_identity_agent" {
  cluster_name  = aws_eks_cluster.main.name
  addon_name    = "eks-pod-identity-agent"
  addon_version = var.addon_versions.pod_identity_agent
}

resource "aws_eks_addon" "kube_proxy" {
  cluster_name  = aws_eks_cluster.main.name
  addon_name    = "kube-proxy"
  addon_version = var.addon_versions.kube_proxy
}

resource "aws_eks_addon" "vpc_cni" {
  cluster_name  = aws_eks_cluster.main.name
  addon_name    = "vpc-cni"
  addon_version = var.addon_versions.vpc_cni

  # 네트워크 정책은 표준 모드로 쓴다(기술선택 근거 3-2절). 어느 연결을 막았는지 노드의 로그에 남긴다.
  configuration_values = jsonencode({
    enableNetworkPolicy = "true"
    nodeAgent           = { enablePolicyEventLogs = "true" }
  })

  pod_identity_association {
    role_arn        = aws_iam_role.pod["vpc-cni"].arn
    service_account = local.pod_roles["vpc-cni"].service_account
  }

  depends_on = [aws_iam_role_policy_attachment.pod]
}

resource "aws_eks_addon" "coredns" {
  cluster_name  = aws_eks_cluster.main.name
  addon_name    = "coredns"
  addon_version = var.addon_versions.coredns

  # Pod가 뜰 노드가 있어야 애드온이 준비된다.
  depends_on = [aws_eks_node_group.main]
}

# 모델 파일을 둘 PVC에 쓴다.
resource "aws_eks_addon" "ebs_csi" {
  cluster_name  = aws_eks_cluster.main.name
  addon_name    = "aws-ebs-csi-driver"
  addon_version = var.addon_versions.ebs_csi

  configuration_values = jsonencode({
    # hop limit이 1이라 노드 Pod가 IMDS에 닿으려면 노드의 네트워크를 써야 한다. hop limit을 2로 올리면 모든 Pod에 열린다.
    node = { hostNetwork = true }
    # 볼륨은 회차를 시작할 때만 만든다. 두 개를 띄울 이유가 없다.
    controller = { replicaCount = 1 }
  })

  pod_identity_association {
    role_arn        = aws_iam_role.pod["ebs-csi"].arn
    service_account = local.pod_roles["ebs-csi"].service_account
  }

  depends_on = [aws_eks_node_group.main, aws_iam_role_policy_attachment.pod]
}
