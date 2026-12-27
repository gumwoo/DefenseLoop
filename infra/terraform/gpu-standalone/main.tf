locals {
  name = "defenseloop-gpu"
}

# 서버 한 대를 몇 시간만 쓰므로 VPC를 새로 만들지 않는다. 들어오는 연결은 아래 보안 그룹이 모두 막는다.
data "aws_vpc" "default" {
  default = true
}

# NVIDIA 드라이버, Docker, NVIDIA Container Toolkit, SSM Agent가 든 AWS의 이미지
data "aws_ssm_parameter" "ami" {
  name = "/aws/service/deeplearning/ami/x86_64/base-oss-nvidia-driver-gpu-ubuntu-24.04/latest/ami-id"
}

resource "aws_security_group" "gpu" {
  name        = local.name
  description = "GPU training server, no inbound"
  vpc_id      = data.aws_vpc.default.id
}

resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.gpu.id
  description       = "Packages, model, container image, S3 and SSM over HTTPS"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# 접속은 SSH 없이 SSM Session Manager로만 한다.
resource "aws_iam_role" "gpu" {
  name = local.name

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.gpu.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# 결과를 올리기만 한다. 읽거나 지우지 못한다.
resource "aws_iam_role_policy" "results" {
  name = "put-results"
  role = aws_iam_role.gpu.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:PutObject"
      Resource = "${aws_s3_bucket.results.arn}/*"
    }]
  })
}

resource "aws_iam_instance_profile" "gpu" {
  name = local.name
  role = aws_iam_role.gpu.name
}

# force_destroy를 켜지 않았다. 결과가 남아 있으면 destroy가 버킷에서 멈춘다.
resource "aws_s3_bucket" "results" {
  bucket_prefix = "${local.name}-"
}

resource "aws_s3_bucket_public_access_block" "results" {
  bucket = aws_s3_bucket.results.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_instance" "gpu" {
  ami                    = data.aws_ssm_parameter.ami.insecure_value
  instance_type          = var.instance_type
  availability_zone      = var.availability_zone
  vpc_security_group_ids = [aws_security_group.gpu.id]
  iam_instance_profile   = aws_iam_instance_profile.gpu.name

  # 서버 안에서 끄면 정지한다. GPU 요금은 멈추고 디스크는 남아, 이어서 하거나 결과를 꺼낼 수 있다.
  instance_initiated_shutdown_behavior = "stop"

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    bucket    = aws_s3_bucket.results.bucket
    commit    = var.commit
    max_hours = var.max_hours
  })
  # user_data는 서버를 처음 켤 때만 돈다. 그대로 두고 값만 바꾸면 서버에는 아무 일도 일어나지 않는다.
  user_data_replace_on_change = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 150
    encrypted   = true
  }

  tags = { Name = local.name }

  # 회차 도중에 AWS가 새 AMI를 내도 서버를 새로 만들지 않는다.
  lifecycle {
    ignore_changes = [ami]
  }

  depends_on = [
    aws_iam_role_policy.results,
    aws_iam_role_policy_attachment.ssm,
    aws_vpc_security_group_egress_rule.https,
  ]
}
