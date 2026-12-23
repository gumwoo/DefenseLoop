# mini-stack

개발계획 3단계의 미니 스택 회차에서 쓰는 AWS 스택이다. Internal ALB 앞에 AWS WAF를 붙이고 뒤에 Juice Shop 인스턴스 하나를 둔다. EKS·NAT Gateway·RDS·GPU는 없다.

## 구성

- VPC 1개, 서로 다른 가용 영역의 서브넷 2개(ALB 요구 사항), 인터넷 게이트웨이. NAT Gateway는 두지 않는다.
- EC2 1대(기본 `t4g.small`, Amazon Linux 2023). Docker로 Juice Shop을 띄우고, 요청 세트를 보내는 클라이언트 역할도 같이 한다. 이미지는 `deploy/base/juice-shop.yaml`의 digest를 그대로 읽는다. 접속은 SSH 없이 SSM Session Manager로만 한다.
- Internal ALB(HTTP 80) → 인스턴스 3000번. 보안 그룹은 인스턴스 ↔ ALB 사이(ALB → 인스턴스 3000, 인스턴스 → ALB 80)만 열고, 그 밖에 인스턴스가 밖으로 나가는 연결은 443만 허용한다.
- WAF Web ACL(REGIONAL, 기본 허용)에 표지 규칙과 AWS 관리형 규칙 그룹 4개를 넣어 ALB에 연결한다. 표지 규칙은 WAF executor가 바꾼 정책이 켜졌는지 묻는 데 쓴다([WAF 어댑터](../../../docs/design/waf-adapter.md)). 로그는 CloudWatch Logs `aws-waf-logs-defenseloop-mini`에 7일 남는다.
- WAF executor가 쓸 IAM 역할 `defenseloop-mini-waf-executor`. 이 Web ACL 하나를 읽고 바꾸는 권한만 있다(관리형 규칙 그룹 리소스 권한이 더 있는 이유는 `waf_executor.tf`). ARN은 출력값 `waf_executor_role_arn`이다.
- control-plane이 WAF 로그를 읽을 IAM 역할 `defenseloop-mini-waf-log-reader`. 이 로그 그룹 하나의 `FilterLogEvents` 권한만 있다. ARN은 출력값 `waf_log_reader_role_arn`이다.

## 쓰는 법

1. `terraform.tfvars.example`을 `terraform.tfvars`로 복사해 계정 ID를 넣는다. 이 파일은 git에 올라가지 않는다.
2. `aws login --profile defenseloop`
3. 저장소 루트의 Git Bash에서 `just aws-plan mini-stack`(just 레시피는 `sh`가 필요해 PowerShell에서는 돌지 않는다). 이 디렉터리에 `mini-stack.tfplan`이 생긴다.
4. 사람이 plan을 검토하고 이 디렉터리에서 적용한다. Claude는 적용하지 않는다. provider에 프로필을 적지 않았으므로 프로필을 직접 지정한다. 지정하지 않으면 default 프로필(다른 계정)을 읽어 자격 증명 오류나 `allowed_account_ids` 검사에서 멈춘다.
   - PowerShell: `$env:AWS_PROFILE = "defenseloop"; terraform apply mini-stack.tfplan`
   - bash: `AWS_PROFILE=defenseloop terraform apply mini-stack.tfplan`
5. 회차가 끝나면 WAF 로그를 내보내고 같은 방식으로 프로필을 지정해 `terraform destroy`. 로그 그룹도 같이 지워진다.
6. 남은 리소스 확인 스크립트(`scripts/aws-leftover-check`, 개발계획 종료 절차)는 아직 없다. 그 전까지는 destroy가 지운 개수가 apply가 만든 개수와 같은지, `terraform state list`가 비었는지 확인한다.

## 정해 둔 것

- WAF 규칙은 처음 만들 때만 Terraform이 정한다(`lifecycle.ignore_changes = [rule]`). 회차 중에는 WAF executor가 `UpdateWebACL`로 규칙을 바꾸므로, 그 사이에 plan을 다시 돌려도 바꾼 규칙을 되돌리지 않는다. 매일 destroy하므로 다음 회차는 처음 규칙으로 시작한다.
- 관리형 규칙은 처음에 모두 Count다(`managed_rules_count_only`, 기본 `true`). 그룹 전체가 아니라 규칙마다 Count로 덮어쓴다. WAF executor는 여기 적힌 규칙만 Block으로 올릴 수 있다. `false`로 만들면 AWS의 기본 동작(대부분 Block)이고 WAF executor는 아무 규칙도 바꾸지 못한다.
- 덮어쓸 규칙 이름은 plan 때 AWS에서 읽는다. 이름을 잘못 적어도 AWS가 오류 없이 무시하기 때문이다.
- 관리형 규칙 그룹은 버전을 고정한다(`managed_rule_groups`). AWS가 그 버전을 내리면 plan이 실패할 것이다(추정). 그때 `aws wafv2 list-available-managed-rule-group-versions --vendor-name AWS --scope REGIONAL --name <그룹>`으로 새 버전을 찾아 바꾼다.
- state는 로컬 파일이다. 매일 만들고 지우는 1인 실험 스택이라 원격 backend를 두지 않았다.
