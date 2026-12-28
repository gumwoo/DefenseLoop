output "vpc_id" {
  value = aws_vpc.main.id
}

output "private_subnets" {
  description = "가용 영역별 프라이빗 서브넷. eks-stack이 노드를 놓는다."
  value       = { for subnet in aws_subnet.private : subnet.availability_zone => { id = subnet.id, cidr = subnet.cidr_block } }
}

output "node_security_group_id" {
  description = "EKS 노드에 붙일 보안 그룹. 미니 스택 ALB와 RDS가 이 그룹에서 온 연결만 받는다."
  value       = aws_security_group.node.id
}

output "db_address" {
  description = "RDS 주소. just eks-roles가 읽어 클러스터에 넣는다."
  value       = aws_db_instance.main.address
}

output "db_secret_arn" {
  description = "소유 계정의 비밀번호가 든 Secrets Manager 시크릿"
  value       = aws_db_instance.main.master_user_secret[0].secret_arn
}
