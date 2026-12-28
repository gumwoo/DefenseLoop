# 원본 정책, 승인 기록, 감사 로그, 작업 큐를 둔다. 클러스터를 지워도 남아야 해서 EKS와 상태를 나눴다.
resource "aws_db_subnet_group" "main" {
  name       = local.name
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_security_group" "db" {
  name        = "${local.name}-db"
  description = "RDS PostgreSQL"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${local.name}-db" }
}

resource "aws_vpc_security_group_ingress_rule" "db_from_node" {
  security_group_id            = aws_security_group.db.id
  description                  = "Applications on EKS nodes"
  referenced_security_group_id = aws_security_group.node.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_db_instance" "main" {
  identifier     = local.name
  engine         = "postgres"
  engine_version = var.db_engine_version
  instance_class = var.db_instance_class

  # gp3의 최소 크기다.
  allocated_storage = 20
  storage_type      = "gp3"
  storage_encrypted = true

  # 로컬과 같은 이름이다. 소유 계정은 마이그레이션에만 쓰고, 역할마다 다른 계정은 마이그레이션이 만든다.
  # 스냅샷에서 만들 때는 두 값이 스냅샷에서 온다.
  db_name  = var.db_restore_from_snapshot == null ? "defenseloop" : null
  username = var.db_restore_from_snapshot == null ? "defenseloop" : null

  # RDS가 비밀번호를 만들어 Secrets Manager에 둔다. 이 상태 파일에는 ARN만 남는다.
  manage_master_user_password = true

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = false
  multi_az               = false
  availability_zone      = local.azs[0]

  # 회차의 기록이 이 DB 하나에만 있다. 0이면 자동 백업이 꺼져 시점 복구를 하지 못한다.
  backup_retention_period    = 1
  auto_minor_version_upgrade = false
  apply_immediately          = true

  # 지울 때 스냅샷을 남긴다. 복구 시험으로 만든 DB는 확인하고 버리므로 남기지 않는다.
  snapshot_identifier       = var.db_restore_from_snapshot
  final_snapshot_identifier = var.db_final_snapshot
  skip_final_snapshot       = var.db_restore_from_snapshot != null
}
