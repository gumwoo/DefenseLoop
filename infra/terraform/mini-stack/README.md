# mini-stack

개발계획 3단계의 미니 스택 회차에서 쓰는 AWS 스택이다. Internal ALB 앞에 AWS WAF를 붙이고 뒤에 Juice Shop 인스턴스 하나를 둔다. EKS·NAT Gateway·RDS·GPU는 없다. EKS 회차(9단계)에서도 이 스택을 그대로 쓴다. 그때는 [`mgmt-base`](../mgmt-base/README.md)가 VPC 피어링과 경로, ALB 규칙 하나를 더하고, 지울 때 함께 거둔다.

## 구성

- VPC 1개, 서로 다른 가용 영역의 서브넷 2개(ALB 요구 사항), 인터넷 게이트웨이. NAT Gateway는 두지 않는다.
- EC2 1대(기본 `t4g.small`, Amazon Linux 2023). Docker로 Juice Shop을 띄우고, 이 PC가 ALB에 붙을 때 거쳐 가는 자리이기도 하다. 이미지는 `deploy/base/juice-shop.yaml`의 digest를 그대로 읽는다. 접속은 SSH 없이 SSM Session Manager로만 한다.
- Internal ALB(HTTP 80) → 인스턴스 3000번. 보안 그룹은 인스턴스 ↔ ALB 사이(ALB → 인스턴스 3000, 인스턴스 → ALB 80)만 열고, 그 밖에 인스턴스가 밖으로 나가는 연결은 443만 허용한다. EKS 회차에서는 EKS 노드의 보안 그룹에서 오는 80도 ALB가 받는다.
- WAF Web ACL(REGIONAL, 기본 허용)에 표지 규칙과 AWS 관리형 규칙 그룹 4개를 넣어 ALB에 연결한다. 표지 규칙은 WAF executor가 바꾼 정책이 켜졌는지 묻는 데 쓴다([WAF 어댑터](../../../docs/design/waf-adapter.md)). 로그는 CloudWatch Logs `aws-waf-logs-defenseloop-mini`에 7일 남는다.
- WAF executor가 쓸 IAM 역할 `defenseloop-mini-waf-executor`. 이 Web ACL 하나를 읽고 바꾸는 권한만 있다(관리형 규칙 그룹 리소스 권한이 더 있는 이유는 `waf_executor.tf`). ARN은 출력값 `waf_executor_role_arn`이다.
- control-plane이 WAF 로그를 읽을 IAM 역할 `defenseloop-mini-waf-log-reader`. 이 로그 그룹 하나의 `FilterLogEvents` 권한만 있다. ARN은 출력값 `waf_log_reader_role_arn`이다.

## 쓰는 법

켜 두면 비용이 나가므로 아래를 먼저 갖춘다.

- hold-out 계열이 정해져 있다. 요청 세트를 AWS WAF로 보내기 전에 골라야 한다([데이터 크기](../../../eval/dataset-size.md) 4절).
- `winget install Amazon.SessionManagerPlugin`을 돌리고(관리자 권한을 묻는다) 터미널을 새로 열었다.
- `.env`에 콘솔 계정 해시가 있고([콘솔 로그인](../../../docs/design/console-login.md)), `just console-build`로 콘솔을 만들었고, Docker가 떠 있다.

1. `terraform.tfvars.example`을 `terraform.tfvars`로 복사해 계정 ID를 넣는다. 이 파일은 git에 올라가지 않는다.
2. `aws login --profile defenseloop`
3. 저장소 루트의 Git Bash에서 `just aws-plan mini-stack`(just 레시피는 `sh`가 필요해 PowerShell에서는 돌지 않는다). 이 디렉터리에 `mini-stack.tfplan`이 생긴다.
4. 사람이 plan을 검토하고 이 디렉터리에서 적용한다. Claude는 적용하지 않는다. provider에 프로필을 적지 않았으므로 프로필을 직접 지정한다. 지정하지 않으면 default 프로필(다른 계정)을 읽어 자격 증명 오류나 `allowed_account_ids` 검사에서 멈춘다.
   - PowerShell: `$env:AWS_PROFILE = "defenseloop"; terraform apply mini-stack.tfplan`
   - bash: `AWS_PROFILE=defenseloop terraform apply mini-stack.tfplan`
5. 아래 "회차 진행"대로 재고 확인한다.
6. 끝나면 바로 지운다(아래 "끝내기").

켜 둔 시간만큼 비용이 나간다. 계산값으로 시간당 약 0.06 USD다(실측 아님). 2026-12-23에 AWS Price List API로 조회한 서울 리전 단가로 ALB 0.0225, `t4g.small` 0.0208, 공인 IPv4 0.005, Web ACL과 규칙 5개(월 10 USD를 730시간으로 나눔) 0.0137을 더했다. ALB 사용량(LCU), EBS, 로그, 전송 비용은 뺐다. 2027-02-01 사용분부터는 Web ACL과 규칙 요금이 없어지고 보호하는 리소스(여기서는 ALB) 하나에 시간당 0.01 USD가 붙는다([AWS WAF 요금](https://aws.amazon.com/waf/pricing/)).

## 회차 진행

control-plane은 이 PC에서 띄우고, ALB에는 EC2를 거치는 SSM 포트 포워딩으로 붙는다. [`with-mini-stack.py`](../../../scripts/with-mini-stack.py)가 ALB의 주소마다 포워딩을 하나씩 열고, 스택의 두 역할을 쓰는 임시 AWS 프로필을 만들고, 끝나면 둘 다 치운다. `~/.aws/config`는 고치지 않는다.

EC2에서 띄우지 않는 이유는 둘이다. "볼 것" 1~4번은 정해 둔 사건을 순서대로 승인해야 해서 사건을 손으로 넣는데, 그 코드가 테스트 쪽에 있어 실행 jar에는 없다. jar를 옮길 저장소와 Java, PostgreSQL, 콘솔에 접속할 길도 더 필요하다. 이 회차에서 볼 것은 WAF의 동작이라 앱이 어디서 돌든 상관없다.

아래 명령은 저장소 루트의 Git Bash에서 돌린다.

1. `just aws-measure`: 모든 규칙이 관측인 상태로 요청 세트 v0(242건)를 보내고 로그를 기다린다(최대 20분). apply 직후면 앱이 뜰 때까지 5분까지 기다린다. 결과는 [`probe-aws-waf-request-set`](../../../experiments/probe-aws-waf-request-set/README.md)에 남는다. 다음 가운데 하나면 여기서 멈추고 원인을 찾는다.
   - `withoutLog`가 비어 있지 않다. 재검증은 모든 요청의 로그가 있어야 끝난다. 전부 없으면 로그에 시험 ID 헤더가 남지 않는 것일 수 있다. 경로를 조작한 위험 요청만 없고 `requests.jsonl`의 `status`가 400이면 아래 "ALB가 요청을 끊었을 때"대로 한다. 1회차에서 그랬다.
   - `sendSeconds`가 45에 가깝다. control-plane은 45초가 지나면 나머지 요청을 보내지 않고, 그러면 기준을 재지 못한다.
   - `logSeenAfterSeconds`의 최댓값이 900에 가깝다. control-plane은 로그를 15분까지만 기다린다(`defenseloop.response.max-log-wait`).
2. `just aws-measure-v1 observe`: 평가용 요청 세트 v1(533건)을 분할마다 따로 보내고 로그를 한꺼번에 기다린다(최대 20분). 앱을 띄우기 전, 모든 규칙이 관측일 때 해야 한다. 결과는 `results-v1/observe/`에 남고 1번의 기록과 섞이지 않는다.
   - 로그가 없는 요청이 있으면 실패로 끝난다. 그 요청의 `status`가 400이고 경로를 조작한 것이면 ALB가 끊은 것으로 적고 이어 간다. v1은 재검증에 쓰지 않아 세트를 줄이지 않아도 된다.
   - `rateLimited`가 있으면 비밀번호 재설정과 2단계 인증이 5분에 100건을 넘은 것이다. WAF 기록에는 영향이 없다.
3. `just normal-request-rules`: 1번의 기록에서 `policies/aws-managed-normal-request-rules.json`을 만든다. 이 파일이 있어야 앱이 뜬다.
4. 아래 다섯 가지를 이 순서로 본다. `just control-plane-run-aws`로 띄우면 `http://127.0.0.2:8080`에 콘솔이 뜬다. 승인하면 Web ACL이 실제로 바뀐다. 사건 다섯 개의 WAF 로그는 1번에서 받은 것이다. 걸린 규칙이 없거나, 모두 정상 요청에도 걸리거나 요청의 형태만 보는 것인 사건은 "수동 조치 필요"로 간다. 상태만 보지 말고 타임라인의 사유까지 본다. 같은 상태가 다른 이유로도 나온다.
5. 앱을 끄고 "차단 실행"을 한다. Web ACL을 새로 만들어 앱과 콘솔에서 바꾼 규칙이 없어지므로 마지막에 한다.

### 볼 것

1. **자동 롤백**
   - 비운 목록으로 앱을 띄우고(아래), 바꿀 규칙에 `just normal-request-rules`가 만든 목록의 규칙이 든 사건을 승인한다. 그런 사건이 없으면 못 본 것으로 적는다.
   - 맞으면 "되돌림"이 되고 "재검증 실패: 통과하던 정상 요청 N건이 막힘"이 남는다. Web ACL의 규칙은 모두 다시 Count다.
   - 타임라인을 남기고 앱을 끈다.
2. **적용 전에 다른 쪽이 정책을 바꿈, 적용과 재검증**
   - 보통대로 다시 띄운다. AWS 콘솔에서 규칙을 바꾸는 화면을 먼저 열어 둔다. 바꿀 규칙은 요청 세트에 한 번도 걸리지 않은 것(`requests.jsonl`의 `rules`에 없는 것)으로 고른다.
   - 사건 하나를 승인하고, "적용 중"인 동안 그 규칙을 Count에서 Block으로 바꾼다. 기준을 재는 로그가 다 오기 전에 바꿔야 한다. 늦으면 앱이 먼저 정책을 쓴다. 1회차에서는 그 사이가 25~30초라 콘솔 대신 앱의 상태를 보고 바꾸는 스크립트를 썼다([기록](../../../experiments/probe-aws-waf-approval-loop/README.md)).
   - 맞으면 로그가 다 온 뒤 "승인 대기"로 돌아온다. 다시 승인하면 "해결됨"이 되고, 콘솔에서 바꾼 규칙도 Block으로 남는다. "정책을 쓴 지 약 N초 뒤에 확인"이 켜지기까지 걸린 시간의 상한이다. 앱이 5초마다 확인하므로 실제로는 더 빨리 켜졌을 수 있다.
3. **적용 뒤에 다른 쪽이 정책을 바꿈**
   - 다음 사건을 승인한다. 앞 사건이 정책을 바꿨으므로 곧바로 "승인 대기"로 한 번 돌아온다. 다시 승인한다.
   - "적용 확인 중"이 되면 AWS 콘솔을 새로 고치고, 2번에서 바꾼 규칙을 Count로 되돌린다. 덮어쓰기를 지우지 말고 Count를 고른다. 지우면 AWS의 기본 동작으로 돌아가 막을 수 있다(추정).
   - 맞으면 "수동 조치 필요"가 되고 "켜지기를 기다리는 동안"이나 "재검증하는 동안 다른 쪽이 WAF 정책을 바꿈"이 남는다. 되돌리지도 덮어쓰지도 않는다.
   - 다음 사건의 요청을 앞에서 올린 규칙이 이미 막으면 승인할 수 없다. 남은 사건이 모두 그러면 못 본 것으로 적는다.
4. **잠금 충돌**: 아래 명령으로 옛 토큰을 들고 쓴다. 맞으면 `WAFOptimisticLockException`이다.
5. **로그를 늘 읽어 사건 만들기**(1회차에서는 하지 않았다)
   - 앱을 끄고, 앱이 마지막으로 요청을 보낸 지 5분이 지난 뒤 `DEFENSELOOP_DETECTION_ENABLED=true DEFENSELOOP_ANALYSIS_RULES_ENABLED=true just control-plane-run-aws`로 다시 띄운다. 그 전에 띄우면 앞에서 보낸 재검증 요청이 사건이 된다([WAF 사건](../../../docs/design/waf-incident.md)의 "한계").
   - 다른 터미널에서 공격 하나를 보낸다. `curl -s -o /dev/null -w "%{http_code}\n" -A "Mozilla/5.0" -H "Host: juice-shop.lab" "http://127.0.0.1:18091/rest/products/search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E"`
   - 요청 세트 v0의 `attack-0015`와 메서드와 주소가 같다. 그 요청은 1회차에서 200이 왔고 `CrossSiteScripting_QUERYARGUMENTS`에만 걸렸다. curl의 User-Agent가 AWS 규칙에 걸리는지는 재지 않아 `-A`로 바꿨다. 손으로 넣은 사건 다섯 개에는 이 규칙이 없어, 앞에서 무엇을 승인했든 아직 관측이다.
   - 맞으면 몇 분 안에 `GET /rest/products/search` 사건이 저절로 생겨 "승인 대기"가 된다. 403이면 그 규칙이 이미 차단인 것이고, 사건은 "수동 조치 필요"로 간다.
   - 그 사건을 승인하고, 앱이 보낸 요청(정책이 켜졌는지 묻는 `GET /`와 재검증)으로 새 사건이 생기지 않는지 본다. `GET /`가 AWS 규칙에 걸리지 않는지는 확인하지 않았다.

순서를 바꾸지 않는다. 사건 다섯 개의 바꿀 규칙은 앱이 뜰 때의 정책을 기준으로 한꺼번에 정해진다. 사건 하나를 적용한 뒤에는 콘솔을 건드리지 않아도 다음 사건이 "승인 대기"로 돌아오고 사유도 같아서, 2번은 그 앱에서 처음 승인하는 사건으로 봐야 한다. 자동 롤백을 나중에 보면 쓸 사건의 규칙이 이미 Block일 수 있다.

콘솔에서 바꾼 것은 대개 잠금 충돌이 아니라 정책 해시로 잡힌다. 실행기는 쓰기 직전에 정책을 다시 읽으므로, 충돌은 그 읽기와 쓰기 사이의 짧은 틈에 바뀌었을 때만 난다. 그래서 충돌은 따로 일으켜 본다.

비운 목록은 `just normal-request-rules`가 만든 목록을 저장소 밖에 복사해 `rules`를 `{}`로 바꾼 것이다. 목록이 규칙을 놓친 상황을 흉내 낸다.

```sh
SPRING_APPLICATION_JSON='{"defenseloop":{"response":{"normal-request-rules":{"asset-aws-waf":"file:C:/<비운 목록 파일>"}}}}' just control-plane-run-aws
```

잠금 충돌은 저장소 밖의 폴더에서 돌린다. 받은 파일에 계정 ID가 들어 있다. 콘솔에서 바꾸는 단계를 빼먹으면 마지막 명령이 지금 정책을 그대로 다시 쓴다.

```sh
export AWS_PROFILE=defenseloop AWS_REGION=ap-northeast-2 AWS_CLI_OUTPUT_ENCODING=UTF-8
# 1. 지금 정책과 토큰을 받아 둔다. 이름과 ID는 terraform output에 있다.
aws wafv2 get-web-acl --scope REGIONAL --name <web_acl_name> --id <web_acl_id> --output json > before.json
python -c "import json; d = json.load(open('before.json', encoding='utf-8')); a = d['WebACL']; json.dump({k: v for k, v in a.items() if v and k not in ('ARN', 'Capacity', 'LabelNamespace')} | {'Scope': 'REGIONAL', 'LockToken': d['LockToken']}, open('stale.json', 'w'))"
# 2. AWS 콘솔에서 규칙 하나를 바꾼다.
# 3. 옛 토큰으로 쓴다. 거절돼야 한다.
aws wafv2 update-web-acl --cli-input-json file://stale.json
```

### 차단 실행

막은 공격 사건은 공격을 찾는 규칙이 차단일 때만 나온다. 그 규칙 36개를 Block으로 둔 Web ACL로 바꾸고 v1을 한 번 더 보낸다. 요청 형태를 보는 9개([`request-form-rules.json`](request-form-rules.json))는 Count로 둔다. 나눈 기준은 [라벨 기준서](../../../eval/label-guide.md) 2-2절에 있다.

1. 저장소 루트의 Git Bash에서 `TF_VAR_block_content_rules=true just aws-plan mini-stack`.
2. plan을 검토한다. 추가 3, 변경 2, 삭제 3이어야 한다(1회차에서 이대로 나왔다). Web ACL, ALB와의 연결, 로그 설정이 새로 만들어지고 실행기 권한과 `terraform_data`가 바뀐다. EC2, ALB, 로그 그룹이 교체되거나 지워지면 적용하지 않는다.
3. "쓰는 법" 4번처럼 사람이 적용한다.
4. `just aws-measure-v1 block`. 결과는 `results-v1/block/`에 남는다. 권한 오류로 멈추면 실행기 권한이 새 Web ACL에 아직 반영되지 않은 것일 수 있으니 잠시 뒤 다시 돌린다.
   - `differsFromObserve`가 있으면 새 정책이나 로그가 다 켜지기 전에 보낸 것일 수 있다. 다시 돌려도 남으면 그 요청의 두 기록을 견준다.

이것을 적용한 뒤에 변수 없이 plan을 다시 만들어 적용하면 모든 규칙이 관측인 Web ACL로 돌아간다.

앱이나 콘솔에서 규칙을 바꾼 뒤에야 2번을 빠뜨린 것을 알았으면 변수 없이 plan을 다시 만들어도 바뀌는 것이 없다. 이 디렉터리에서 Web ACL만 새로 만드는 plan을 만들어 사람이 적용한다.

```sh
AWS_PROFILE=defenseloop terraform plan -replace=aws_wafv2_web_acl.main -out=mini-stack.tfplan
```

### 걸린 시간

1회차(2026-12-23)는 apply를 시작해 destroy가 끝난 것을 볼 때까지 약 49분이었다([원자료](../../../experiments/probe-aws-waf-approval-loop/results/round.txt)). 위에 적은 시간당 비용으로 계산하면 약 0.05 USD다(실측 아님).

- 띄우기: 약 3분. ALB를 만드는 데 2분 32초가 걸렸다.
- `just aws-measure`, `just aws-measure-v1 observe`, `just aws-measure-v1 block`: 각각 약 4분. 이 가운데 3분은 ALB가 끊어 로그가 없는 요청을 더 기다린 것이다.
- "볼 것" 1~4번: 약 1분과 2분. 승인을 스크립트로 이어서 했고, 앱을 두 번 띄우는 시간은 뺐다. 콘솔에서 손으로 하면 더 걸린다.
- 나머지는 멈춘 첫 측정과 도구 수정, 앱 띄우기, 차단용 plan 적용, 지우기, 다음 명령을 준비한 시간이다.

### ALB가 요청을 끊었을 때

ALB는 루트 위로 올라가는 경로(`/%2e%2e/…`)를 뒤로 넘기지 않고 400으로 끊는 일이 있다([2021년 실측 글](https://dev.classmethod.jp/articles/apache-cve-alb-nginx/)). 1회차에서도 400으로 끊겼고 WAF 로그가 남지 않았다. v0에서 3건(`attack-0037`, `attack-0040`, `attack-0041`), v1에서 7건이고 v1의 7건은 두 번 보내 두 번 모두 그랬다. 로그가 없으면 재검증이 끝나지 않아 모든 승인이 15분 뒤 "수동 조치 필요"로 간다.

그런 요청을 뺀 세트를 저장소 밖에 만들고, 출력에 나온 `export` 줄을 같은 터미널에서 돌린 뒤 "회차 진행"의 2번(`just aws-measure-v1 observe`)부터 이어 간다. 위험 요청이 아니거나 400이 아닌 것이 섞여 있으면 만들지 않는다. 어떤 요청을 뺐는지 기록에 적는다.

```sh
uv run --project services/agent python experiments/probe-aws-waf-request-set/reduced_set.py <저장소 밖의 폴더>
```

### 끝내기

1. 앱을 끌 때마다 그 전에 사건의 타임라인을 남긴다. DB는 앱을 끄면 지워진다.
2. 재검증 때의 로그까지 필요하면 내보낸다. 로그 그룹도 스택과 함께 지워진다. 계정 ID가 들어 있으므로 저장소 밖에 둔다.

   ```sh
   AWS_CLI_OUTPUT_ENCODING=UTF-8 aws logs filter-log-events --log-group-name aws-waf-logs-defenseloop-mini --region ap-northeast-2 --profile defenseloop --output json > <저장소 밖>/waf-logs.json
   ```

3. 적용할 때와 같은 방식으로 프로필을 지정해 이 디렉터리에서 `terraform destroy`.
4. `just aws-leftover-check`. 조회만 한다. 남은 것이 있거나 조회하지 못한 것이 있으면 실패로 끝난다. 서울 리전만 본다.
5. apply와 destroy를 한 시각을 적는다. 비용은 Cost Explorer에 나온 뒤 적는다.

## 정해 둔 것

- WAF 규칙은 처음 만들 때만 Terraform이 정한다(`lifecycle.ignore_changes = [rule]`). 회차 중에는 WAF executor가 `UpdateWebACL`로 규칙을 바꾸므로, 그 사이에 plan을 다시 돌려도 바꾼 규칙을 되돌리지 않는다. `block_content_rules`의 값을 바꾸면 Web ACL을 새로 만든다("차단 실행"). 매일 destroy하므로 다음 회차는 처음 규칙으로 시작한다.
- 관리형 규칙은 처음에 모두 Count다(`managed_rules_count_only`, 기본 `true`). 그룹 전체가 아니라 규칙마다 Count로 덮어쓴다. WAF executor는 여기 적힌 규칙만 Block으로 올릴 수 있다. `false`로 만들면 AWS의 기본 동작(대부분 Block)이고 WAF executor는 아무 규칙도 바꾸지 못한다.
- 덮어쓸 규칙 이름은 plan 때 AWS에서 읽는다. 이름을 잘못 적어도 AWS가 오류 없이 무시하기 때문이다.
- 관리형 규칙 그룹은 버전을 고정한다(`managed_rule_groups`). AWS가 그 버전을 내리면 plan이 실패할 것이다(추정). 그때 `aws wafv2 list-available-managed-rule-group-versions --vendor-name AWS --scope REGIONAL --name <그룹>`으로 새 버전을 찾아 바꾼다.
- state는 로컬 파일이다. 매일 만들고 지우는 1인 실험 스택이라 원격 backend를 두지 않았다.
