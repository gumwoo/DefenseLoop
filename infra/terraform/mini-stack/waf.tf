data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

# 고정한 버전에 든 규칙의 이름과 기본 동작. 없는 이름으로 덮어쓰면 AWS가 오류 없이 무시하므로 이름을 손으로 적지 않는다.
data "aws_wafv2_managed_rule_group" "main" {
  for_each = { for group in var.managed_rule_groups : group.name => group.version }

  name         = each.key
  vendor_name  = "AWS"
  scope        = "REGIONAL"
  version_name = each.value
}

resource "aws_wafv2_web_acl" "main" {
  name  = "${local.name}-acl"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  # 어느 정책이 켜져 있는지 묻는 표지 규칙. WAF executor는 정책을 바꿀 때 search_string도 새로 정하고,
  # 그 값을 헤더로 보내 418이 오면 새 정책이 켜진 것으로 본다. 다른 규칙보다 먼저 봐야 한다.
  rule {
    name     = "defenseloop-policy-probe"
    priority = 0

    action {
      block {
        custom_response {
          response_code = 418
        }
      }
    }

    statement {
      byte_match_statement {
        search_string         = "initial"
        positional_constraint = "EXACTLY"

        field_to_match {
          single_header {
            name = "x-defenseloop-policy-sha256"
          }
        }

        text_transformation {
          priority = 0
          type     = "NONE"
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "defenseloop-policy-probe"
      sampled_requests_enabled   = true
    }
  }

  dynamic "rule" {
    for_each = var.managed_rule_groups

    content {
      name     = rule.value.name
      priority = rule.key + 1

      override_action {
        none {}
      }

      statement {
        managed_rule_group_statement {
          name        = rule.value.name
          vendor_name = "AWS"
          version     = rule.value.version

          # 기본 동작이 Block인 규칙을 하나씩 Count로 덮어쓴다. WAF executor는 여기 적힌 규칙만 바꾼다.
          # 기본 동작이 Block이 아닌 규칙은 provider가 block을 빈 목록이 아니라 null로 준다.
          dynamic "rule_action_override" {
            for_each = var.managed_rules_count_only ? [
              for r in data.aws_wafv2_managed_rule_group.main[rule.value.name].rules : r.name if r.action[0].block != null
            ] : []

            content {
              name = rule_action_override.value

              action_to_use {
                count {}
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = rule.value.name
        sampled_requests_enabled   = true
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.name}-acl"
    sampled_requests_enabled   = true
  }

  # 만든 뒤의 규칙은 WAF executor가 UpdateWebACL(LockToken)로 바꾼다. 회차 중에 plan을 다시 돌려도
  # executor가 바꾼 규칙을 되돌리지 않도록 규칙은 처음 만들 때만 Terraform이 정한다.
  lifecycle {
    ignore_changes = [rule]
  }
}

resource "aws_wafv2_web_acl_association" "main" {
  resource_arn = aws_lb.main.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}

# WAF 로그는 판정의 원자료다. CloudWatch Logs 대상은 이름이 aws-waf-logs-로 시작해야 한다.
resource "aws_cloudwatch_log_group" "waf" {
  name              = "aws-waf-logs-${local.name}"
  retention_in_days = var.waf_log_retention_days
}

data "aws_iam_policy_document" "waf_logs" {
  statement {
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }

    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.waf.arn}:*"]

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:logs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:*"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_cloudwatch_log_resource_policy" "waf" {
  policy_name     = "${local.name}-waf-logs"
  policy_document = data.aws_iam_policy_document.waf_logs.json
}

# 요청 헤더(시험 ID 헤더 포함)를 가리지 않고 남긴다. 판정기는 이 헤더로 요청과 로그를 묶는다.
resource "aws_wafv2_web_acl_logging_configuration" "main" {
  resource_arn            = aws_wafv2_web_acl.main.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]

  depends_on = [aws_cloudwatch_log_resource_policy.waf]
}
