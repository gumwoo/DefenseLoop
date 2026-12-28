locals {
  name = "defenseloop-mgmt"
  mini = data.terraform_remote_state.mini.outputs

  # GPU 재고는 가용 영역마다 다르다. 한 곳에 없을 때 옮길 수 있게 GPU를 주는 영역마다 서브넷을 둔다.
  # EKS와 RDS도 서로 다른 가용 영역의 서브넷이 두 개 이상 있어야 한다.
  azs = sort(setintersection([for offering in data.aws_ec2_instance_type_offerings.gpu : offering.locations]...))
}

data "aws_ec2_instance_type_offerings" "gpu" {
  for_each = toset(var.gpu_instance_types)

  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [each.value]
  }
}

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = local.name }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = { Name = local.name }
}

# NAT Gateway만 두는 서브넷이다. 콘솔은 kubectl port-forward로 열어 로드밸런서가 없다.
resource "aws_subnet" "public" {
  vpc_id            = aws_vpc.main.id
  availability_zone = local.azs[0]
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, 100)

  tags = { Name = "${local.name}-public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  tags = { Name = "${local.name}-public" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.main.id
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_eip" "nat" {
  domain = "vpc"

  tags = { Name = "${local.name}-nat" }

  depends_on = [aws_internet_gateway.main]
}

# 하나만 둔다. AZ 장애는 다루지 않는다(기술선택 근거 2-10절).
resource "aws_nat_gateway" "main" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public.id

  tags = { Name = local.name }

  depends_on = [aws_route.public_internet]
}

# EKS 노드와 Pod, 제어면의 네트워크 인터페이스, RDS가 들어간다.
resource "aws_subnet" "private" {
  count = length(local.azs)

  vpc_id            = aws_vpc.main.id
  availability_zone = local.azs[count.index]
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index)

  tags = { Name = "${local.name}-private-${local.azs[count.index]}" }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id

  tags = { Name = "${local.name}-private" }
}

resource "aws_route" "private_nat" {
  route_table_id         = aws_route_table.private.id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.main.id
}

resource "aws_route_table_association" "private" {
  count = length(aws_subnet.private)

  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# EKS 노드에 붙이는 표지다. 규칙은 없고, ALB와 RDS가 이 그룹에서 온 연결만 받는다.
# EKS가 만드는 보안 그룹은 클러스터를 다시 만들면 바뀌므로, 지우지 않는 이 스택에 따로 둔다.
resource "aws_security_group" "node" {
  name        = "${local.name}-node"
  description = "Marks EKS nodes. Referenced by the mini stack ALB and RDS"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${local.name}-node" }
}
