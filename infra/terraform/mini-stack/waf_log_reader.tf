# control-plane이 WAF 로그를 읽는 역할. 정책을 바꾸는 실행기의 역할과 나눈다.
resource "aws_iam_role" "waf_log_reader" {
  name = "${local.name}-waf-log-reader"

  # 누가 쓸 수 있는지는 실행기 역할과 같다.
  assume_role_policy = aws_iam_role.waf_executor.assume_role_policy
}

resource "aws_iam_role_policy" "waf_log_reader" {
  name = "one-log-group"
  role = aws_iam_role.waf_log_reader.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "logs:FilterLogEvents"
      # 로그 그룹의 ARN은 끝에 :*가 있는 것과 없는 것 둘이다. FilterLogEvents가 어느 쪽을 보는지 AWS 문서끼리 달라 둘 다 적는다.
      Resource = [aws_cloudwatch_log_group.waf.arn, "${aws_cloudwatch_log_group.waf.arn}:*"]
    }]
  })
}
