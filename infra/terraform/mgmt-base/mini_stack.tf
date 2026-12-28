# 미니 스택으로 가는 길. WAF 실행기가 재검증과 표지 요청을 내부 ALB로 보낼 때만 쓴다(기술선택 근거 2-9절).
# 미니 스택 쪽의 경로와 ALB 규칙도 여기에 둔다. 이 스택을 지우면 함께 없어지고, 미니 스택은 혼자서도 뜬다.
resource "aws_vpc_peering_connection" "mini" {
  vpc_id      = aws_vpc.main.id
  peer_vpc_id = local.mini.vpc_id
  auto_accept = true

  tags = { Name = "${local.name}-to-mini" }
}

resource "aws_route" "to_mini" {
  route_table_id            = aws_route_table.private.id
  destination_cidr_block    = local.mini.vpc_cidr
  vpc_peering_connection_id = aws_vpc_peering_connection.mini.id
}

resource "aws_route" "from_mini" {
  route_table_id            = local.mini.route_table_id
  destination_cidr_block    = var.vpc_cidr
  vpc_peering_connection_id = aws_vpc_peering_connection.mini.id
}

# 노드까지만 가린다. 어느 Pod가 보낼 수 있는지는 네트워크 정책이 막는다.
resource "aws_vpc_security_group_ingress_rule" "alb_from_node" {
  security_group_id            = local.mini.alb_security_group_id
  description                  = "WAF executor on EKS nodes in the management VPC"
  referenced_security_group_id = aws_security_group.node.id
  ip_protocol                  = "tcp"
  from_port                    = 80
  to_port                      = 80

  # 다른 VPC의 보안 그룹은 피어링이 켜진 뒤에만 가리킬 수 있다.
  depends_on = [aws_vpc_peering_connection.mini]
}
