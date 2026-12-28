# mgmt-base

EKS 회차(개발계획 9단계)에서 클러스터를 지워도 남아야 하는 것을 둔다. EKS는 [`eks-stack`](../eks-stack/README.md)에 있고 상태를 나눴다. 회차의 순서, 비용, 확인하지 못한 것도 그쪽 README에 모았다. 아직 AWS에 만든 적은 없다.

## 구성

- 관리 VPC `10.30.0.0/16`. 프라이빗 서브넷 셋(`g6.xlarge`와 `g5.xlarge`가 모두 제공되는 가용 영역마다 하나), NAT Gateway 하나가 든 공개 서브넷 하나. 노드와 RDS는 프라이빗 서브넷에만 둔다.
- 미니 스택과의 VPC 피어링. WAF 실행기가 재검증 요청과 표지 요청을 내부 ALB로 보낼 때만 쓴다. 미니 스택 쪽의 경로와 ALB 규칙도 이 스택이 만들고 지운다.
- 노드에 붙일 보안 그룹. 규칙은 없고 표지로만 쓴다. 미니 스택 ALB(80)와 RDS(5432)가 이 그룹에서 온 연결을 받는다. EKS를 다시 만들어도 바뀌지 않게 여기에 둔다.
- RDS PostgreSQL 17, `db.t4g.small`, 단일 AZ. 소유 계정의 비밀번호는 RDS가 만들어 Secrets Manager에 둔다. 인스턴스를 지우면 시크릿도 없어진다([문서](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html)).

## 만들기

미니 스택을 먼저 만든다. 이 스택은 `../mini-stack/terraform.tfstate`의 출력을 읽는다. 상태 파일이 이 PC에만 있으므로 세 스택을 같은 PC의 같은 폴더에서 만든다.

1. `terraform.tfvars.example`을 `terraform.tfvars`로 복사해 계정 ID를 넣는다. git에 올라가지 않는다.
2. 저장소 루트의 Git Bash에서 `just aws-plan mgmt-base`. 처음이면 추가 25다.
3. 사람이 plan을 검토하고 이 디렉터리에서 적용한다: `$env:AWS_PROFILE = "defenseloop"; terraform apply mgmt-base.tfplan`

## 스냅샷에서 복구하기

RDS를 지우면 최종 스냅샷 `defenseloop-mgmt-final`이 남는다. 같은 이름의 스냅샷이 이미 있으면 지우기가 실패하므로 옛 스냅샷을 먼저 지운다. 이름을 바꾸려면 `TF_VAR_db_final_snapshot`을 준 plan을 적용한 뒤에 DB를 지운다. Terraform은 상태에 적힌 이름으로 스냅샷을 만들어서, 지울 때 변수만 주면 바뀌지 않는다.

1. 앱을 내린다. 쓰는 중에 지우면 마지막 기록이 스냅샷에 들어가지 않을 수 있다.
2. `TF_VAR_db_restore_from_snapshot=defenseloop-mgmt-final just aws-plan mgmt-base`. `aws_db_instance.main`만 교체(추가 1, 삭제 1)돼야 한다.
3. 적용하면 지금 DB를 스냅샷을 남기며 지우고, 그 스냅샷으로 새 DB를 만든다.
4. 소유 계정의 비밀번호가 바뀐다. `just eks-roles`를 다시 돌린다. 역할 계정과 그 비밀번호는 스냅샷에 들어 있다. 기록은 콘솔과 `just eks-psql`로 본다.

그 뒤로는 plan을 만들 때마다 같은 변수를 준다. 빠뜨리면 지울 때 스냅샷을 남기는 설정으로 돌아가고, 같은 이름의 스냅샷이 이미 있어 지우기가 실패한다. plan에 DB 교체가 나오면 적용하지 않는다. 복구한 DB는 지울 때 스냅샷을 남기지 않는다.

스냅샷은 Terraform이 지우지 않는다. 확인이 끝나면 사람이 RDS 콘솔의 스냅샷 목록에서 지운다. 지울 때까지 요금이 나온다.
