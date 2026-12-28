locals {
  name = "defenseloop"
  base = data.terraform_remote_state.base.outputs
  mini = data.terraform_remote_state.mini.outputs
}

resource "aws_iam_role" "cluster" {
  name = "${local.name}-eks-cluster"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "eks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "cluster" {
  role       = aws_iam_role.cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

resource "aws_eks_cluster" "main" {
  name     = local.name
  version  = var.kubernetes_version
  role_arn = aws_iam_role.cluster.arn

  # 네트워크 애드온을 아래에서 버전을 정해 넣는다.
  bootstrap_self_managed_addons = false

  # 클러스터를 만든 사람이 관리자가 된다. 노드 역할의 권한은 노드 그룹을 만들 때 EKS가 넣는다.
  access_config {
    authentication_mode                         = "API"
    bootstrap_cluster_creator_admin_permissions = true
  }

  vpc_config {
    subnet_ids = [for subnet in values(local.base.private_subnets) : subnet.id]

    # 노드는 VPC 안에서 붙고, 사람은 정해 둔 주소에서만 붙는다.
    endpoint_private_access = true
    endpoint_public_access  = true
    public_access_cidrs     = var.admin_cidrs
  }

  # 네트워크 정책이 API 서버의 주소(이 대역의 첫 주소)를 적어야 해서 고정한다.
  kubernetes_network_config {
    service_ipv4_cidr = "172.20.0.0/16"
  }

  depends_on = [aws_iam_role_policy_attachment.cluster]
}
