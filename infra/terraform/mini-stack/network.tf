locals {
  name = "defenseloop-mini"

  # 인스턴스 유형이 제공되는 가용 영역 가운데 두 곳. ALB는 서로 다른 가용 영역의 서브넷 두 개가 필요하다.
  azs = slice(sort(data.aws_ec2_instance_type_offerings.app.locations), 0, 2)
}

data "aws_ec2_instance_type_offerings" "app" {
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [var.instance_type]
  }
}

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = local.name }
}

# NAT Gateway 대신 인터넷 게이트웨이만 둔다. 인스턴스는 공인 IP로 밖에 나가기만 하고(패키지, 이미지, SSM),
# 들어오는 연결은 보안 그룹이 ALB에서 오는 것만 허용한다.
resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = { Name = local.name }
}

resource "aws_subnet" "main" {
  count = length(local.azs)

  vpc_id            = aws_vpc.main.id
  availability_zone = local.azs[count.index]
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index)

  tags = { Name = "${local.name}-${local.azs[count.index]}" }
}

resource "aws_route_table" "main" {
  vpc_id = aws_vpc.main.id

  tags = { Name = local.name }
}

# 라우트 테이블 안에 적지 않는다. 안에 적으면 관리 VPC로 가는 경로(mgmt-base/mini_stack.tf)를 이 스택이 지운다.
resource "aws_route" "internet" {
  route_table_id         = aws_route_table.main.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.main.id
}

resource "aws_route_table_association" "main" {
  count = length(aws_subnet.main)

  subnet_id      = aws_subnet.main[count.index].id
  route_table_id = aws_route_table.main.id
}
