resource "aws_iam_role" "node" {
  name = "${local.name}-eks-node"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# 노드로 등록하고 이미지를 받는 데 필요한 것만 준다. VPC CNI와 EBS 드라이버의 권한은 Pod Identity로 따로 준다.
resource "aws_iam_role_policy_attachment" "node" {
  for_each = toset(["AmazonEKSWorkerNodePolicy", "AmazonEC2ContainerRegistryPullOnly"])

  role       = aws_iam_role.node.name
  policy_arn = "arn:aws:iam::aws:policy/${each.value}"
}

locals {
  node_groups = {
    cpu = {
      ami_type      = "AL2023_x86_64_STANDARD"
      instance_type = var.cpu_instance_type
      count         = 2
      min           = 2
      max           = 2
      zone          = var.cpu_availability_zone
      disk_gb       = 30
      taint         = false
    }
    # 드라이버와 컨테이너 툴킷이 든 AMI다. vLLM 이미지가 커서 디스크를 늘린다.
    gpu = {
      ami_type      = "AL2023_x86_64_NVIDIA"
      instance_type = var.gpu_instance_type
      count         = var.gpu_node_count
      min           = 0
      max           = 1
      zone          = var.gpu_availability_zone
      disk_gb       = 100
      taint         = true
    }
  }
}

resource "aws_launch_template" "node" {
  for_each = local.node_groups

  name = "${local.name}-${each.key}"

  # 보안 그룹을 직접 적으면 EKS가 클러스터의 것을 붙여 주지 않는다. 둘 다 적는다.
  vpc_security_group_ids = [
    aws_eks_cluster.main.vpc_config[0].cluster_security_group_id,
    local.base.node_security_group_id,
  ]

  # Pod가 노드의 자격 증명을 가져가지 못하게 한다. hostNetwork Pod에는 듣지 않는다(기술선택 근거 2-7절).
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  block_device_mappings {
    device_name = "/dev/xvda"

    ebs {
      volume_type = "gp3"
      volume_size = each.value.disk_gb
      encrypted   = true
    }
  }

  # provider의 default_tags는 노드 그룹이 띄우는 인스턴스와 디스크까지 가지 않는다.
  dynamic "tag_specifications" {
    for_each = ["instance", "volume"]

    content {
      resource_type = tag_specifications.value
      tags = {
        Name      = "${local.name}-${each.key}"
        Project   = "DefenseLoop"
        Stack     = "eks-stack"
        ManagedBy = "terraform"
      }
    }
  }
}

resource "aws_eks_node_group" "main" {
  for_each = local.node_groups

  cluster_name    = aws_eks_cluster.main.name
  node_group_name = each.key
  node_role_arn   = aws_iam_role.node.arn
  subnet_ids      = [local.base.private_subnets[each.value.zone].id]
  ami_type        = each.value.ami_type
  instance_types  = [each.value.instance_type]
  labels          = { "defenseloop/node" = each.key }

  launch_template {
    id      = aws_launch_template.node[each.key].id
    version = aws_launch_template.node[each.key].latest_version
  }

  scaling_config {
    min_size     = each.value.min
    desired_size = each.value.count
    max_size     = each.value.max
  }

  # GPU를 쓰는 Pod만 올라오게 한다.
  dynamic "taint" {
    for_each = each.value.taint ? [1] : []

    content {
      key    = "nvidia.com/gpu"
      value  = "true"
      effect = "NO_SCHEDULE"
    }
  }

  # 노드가 뜨자마자 네트워크와 자격 증명이 있어야 한다.
  depends_on = [
    aws_iam_role_policy_attachment.node,
    aws_eks_addon.vpc_cni,
    aws_eks_addon.kube_proxy,
    aws_eks_addon.pod_identity_agent,
  ]
}
