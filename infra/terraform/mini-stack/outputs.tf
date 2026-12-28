output "alb_dns_name" {
  description = "요청 세트를 보낼 내부 ALB 주소(VPC 안에서만 열린다)"
  value       = aws_lb.main.dns_name
}

output "web_acl_name" {
  description = "WAF executor가 GetWebACL·UpdateWebACL에 쓸 이름"
  value       = aws_wafv2_web_acl.main.name
}

output "web_acl_id" {
  value = aws_wafv2_web_acl.main.id
}

output "web_acl_arn" {
  value = aws_wafv2_web_acl.main.arn
}

output "waf_executor_role_arn" {
  description = "WAF executor가 쓸 역할. AWS 프로필의 role_arn에 넣는다."
  value       = aws_iam_role.waf_executor.arn
}

output "waf_log_reader_role_arn" {
  description = "WAF 로그를 읽을 때 쓸 역할. AWS 프로필의 role_arn에 넣는다."
  value       = aws_iam_role.waf_log_reader.arn
}

output "waf_log_group" {
  description = "WAF 로그 그룹. control-plane이 여기서 로그를 읽는다. destroy 전에 결과를 내보낸다."
  value       = aws_cloudwatch_log_group.waf.name
}

output "app_instance_id" {
  description = "SSM Session Manager 접속 대상"
  value       = aws_instance.app.id
}

output "waf_log_group_arn" {
  description = "eks-stack이 로그 읽기 권한을 이 그룹 하나로 좁힐 때 쓴다."
  value       = aws_cloudwatch_log_group.waf.arn
}

output "vpc_id" {
  description = "mgmt-base가 피어링할 VPC"
  value       = aws_vpc.main.id
}

output "vpc_cidr" {
  value = aws_vpc.main.cidr_block
}

output "route_table_id" {
  description = "mgmt-base가 관리 VPC로 돌아가는 경로를 넣을 라우트 테이블"
  value       = aws_route_table.main.id
}

output "alb_security_group_id" {
  description = "mgmt-base가 EKS 노드에서 오는 연결을 여는 보안 그룹"
  value       = aws_security_group.alb.id
}
