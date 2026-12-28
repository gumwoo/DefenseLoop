locals {
  # 로컬 kind와 같은 Juice Shop 이미지(digest 고정)를 쓴다. 값은 deploy/base에서 읽어 두 곳이 어긋나지 않게 한다.
  juice_shop_image = regex("image:\\s*(bkimminich/juice-shop\\S+)", file("${path.module}/../../../deploy/base/juice-shop.yaml"))[0]

  app_arch = contains(data.aws_ec2_instance_type.app.supported_architectures, "arm64") ? "arm64" : "x86_64"
}

data "aws_ec2_instance_type" "app" {
  instance_type = var.instance_type
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-${local.app_arch}"
}

# 접속은 SSH 없이 SSM Session Manager로만 한다.
resource "aws_iam_role" "app" {
  name = "${local.name}-app"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "app_ssm" {
  role       = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "app" {
  name = "${local.name}-app"
  role = aws_iam_role.app.name
}

resource "aws_security_group" "app" {
  name        = "${local.name}-app"
  description = "Juice Shop target and request runner"
  vpc_id      = aws_vpc.main.id
}

resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
  security_group_id            = aws_security_group.app.id
  description                  = "Juice Shop from the ALB only"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 3000
  to_port                      = 3000
}

resource "aws_vpc_security_group_egress_rule" "app_https" {
  security_group_id = aws_security_group.app.id
  description       = "Packages, container image and SSM over HTTPS (no NAT)"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "app_to_alb" {
  security_group_id            = aws_security_group.app.id
  description                  = "Request set runner to the internal ALB"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 80
  to_port                      = 80
}

resource "aws_instance" "app" {
  ami                         = data.aws_ssm_parameter.al2023.insecure_value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.main[0].id
  vpc_security_group_ids      = [aws_security_group.app.id]
  iam_instance_profile        = aws_iam_instance_profile.app.name
  associate_public_ip_address = true

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    juice_shop_image = local.juice_shop_image
  })
  user_data_replace_on_change = true

  # hop limit 1: Docker 브리지 안의 Juice Shop(일부러 취약한 앱)에서는 IMDS 응답이 돌아오지 않는다.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    encrypted   = true
  }

  tags = { Name = "${local.name}-app" }

  # user_data가 부팅 때 패키지와 이미지를 받으므로 인터넷 경로가 붙은 뒤에 띄운다.
  depends_on = [aws_route.internet, aws_route_table_association.main]

  # AMI 파라미터는 수시로 바뀐다. 회차 중에 plan을 다시 돌려도 인스턴스를 교체하지 않는다(다음 회차는 새 AMI로 만든다).
  lifecycle {
    ignore_changes = [ami]
  }
}
