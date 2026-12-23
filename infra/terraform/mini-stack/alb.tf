resource "aws_security_group" "alb" {
  name        = "${local.name}-alb"
  description = "Internal ALB in front of Juice Shop"
  vpc_id      = aws_vpc.main.id
}

resource "aws_vpc_security_group_ingress_rule" "alb_from_app" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Request set runner inside the VPC"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 80
  to_port                      = 80
}

resource "aws_vpc_security_group_egress_rule" "alb_to_app" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Forward to Juice Shop"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 3000
  to_port                      = 3000
}

# 매일 destroy하는 실험용이라 삭제 보호는 켜지 않는다.
resource "aws_lb" "main" {
  name                       = "${local.name}-alb"
  internal                   = true
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.alb.id]
  subnets                    = aws_subnet.main[*].id
  drop_invalid_header_fields = true
}

resource "aws_lb_target_group" "app" {
  name     = "${local.name}-app"
  port     = 3000
  protocol = "HTTP"
  vpc_id   = aws_vpc.main.id

  health_check {
    path    = "/"
    matcher = "200"
  }
}

resource "aws_lb_target_group_attachment" "app" {
  target_group_arn = aws_lb_target_group.app.arn
  target_id        = aws_instance.app.id
  port             = 3000
}

# 내부 ALB라 HTTP만 연다. 요청 세트는 VPC 안의 인스턴스를 거쳐서만 들어온다(.trivyignore.yaml에 이유를 적었다).
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.main.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
