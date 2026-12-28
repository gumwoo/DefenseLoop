# WAF executor의 역할. 바꿀 수 있는 Web ACL은 이것 하나다(기술선택 근거 2-7절).
resource "aws_iam_role" "waf_executor" {
  name = "${local.name}-waf-executor"

  # 이 계정에서 sts:AssumeRole 권한을 가진 주체만 쓸 수 있다. EKS에서는 이 역할 대신 eks-stack의 Pod Identity 역할을 쓴다.
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "waf_executor" {
  name = "one-web-acl"
  role = aws_iam_role.waf_executor.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["wafv2:GetWebACL", "wafv2:UpdateWebACL"]
        Resource = aws_wafv2_web_acl.main.arn
      },
      {
        # 관리형 규칙 그룹을 쓰는 Web ACL은 UpdateWebACL이 규칙 그룹 쪽 권한도 본다. IAM 참조에는 선택 항목으로 나오지만,
        # 이 권한이 없어 AccessDeniedException이 난 공개 사례가 있다. 규칙 그룹 자체를 바꾸는 권한은 아니다.
        Effect   = "Allow"
        Action   = "wafv2:UpdateWebACL"
        Resource = "arn:aws:wafv2:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:regional/managedruleset/*/*"
      },
    ]
  })
}
