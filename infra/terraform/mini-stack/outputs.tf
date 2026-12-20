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

output "waf_log_group" {
  description = "WAF 로그 그룹. destroy 전에 결과를 내보낸다."
  value       = aws_cloudwatch_log_group.waf.name
}

output "app_instance_id" {
  description = "SSM Session Manager 접속 대상"
  value       = aws_instance.app.id
}
