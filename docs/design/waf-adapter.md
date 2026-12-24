# WAF 어댑터

승인된 대응을 WAF에 적용하고, 반영됐는지 확인하고, 되돌리는 규칙이다. 구현은 로컬 Coraza와 AWS WAF 둘이다. AWS WAF 구현은 가짜 API로 시험했고, 2026-12-23 미니 스택에서 실제 Web ACL로 적용과 되돌리기를 확인했다([기록](../../experiments/probe-aws-waf-approval-loop/README.md)).

- 인터페이스는 `execution` 모듈의 [`WafAdapter`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/execution/WafAdapter.java), Coraza 구현은 [`CorazaAdapter`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/execution/CorazaAdapter.java)와 [`CorazaPolicy`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/execution/CorazaPolicy.java), AWS 구현은 [`AwsWafAdapter`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/execution/AwsWafAdapter.java)와 [`AwsWafPolicy`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/execution/AwsWafPolicy.java)다.
- 로컬 매니페스트는 [`coraza.yaml`](../../deploy/overlays/local/coraza.yaml), 재로드 스크립트는 [`coraza-run.sh`](../../deploy/overlays/local/coraza-run.sh), 실행기 권한은 [`waf-executor.yaml`](../../deploy/overlays/local/waf-executor.yaml)이다.
- 이 문서의 Coraza 동작과 수치는 로컬 Docker로 한 번 돌린 [실험](../../experiments/probe-coraza-policy-reload/README.md)의 원자료에서 왔다. 원자료가 없는 확인은 그 자리에 적었다. 매니페스트는 kind에 적용해 `just local-check`를 통과했고, 정책을 바꿨다가 되돌리는 것도 한 번 확인했다(같은 실험의 `kind-roundtrip.txt`).

## 대응이 바꾸는 것

WAF 규칙 하나하나의 동작을 관측(Count)과 차단(Block) 사이에서 바꾼다. WAF는 모든 규칙이 관측인 상태로 시작한다.

| 템플릿 ID           | 동작        | 쓰는 사건                                 |
| ------------------- | ----------- | ----------------------------------------- |
| `waf-rule-block-v1` | 관측 → 차단 | `WAF_MISS`(놓친 공격)                     |
| `waf-rule-count-v1` | 차단 → 관측 | `WAF_FALSE_POSITIVE`(오탐) 가운데 막힌 것 |

- 이 단위를 고른 이유
  - AWS WAF(규칙 그룹의 `RuleActionOverrides`)와 Coraza(`SecRuleUpdateActionById`)에 같은 뜻으로 있다.
  - 바꾸는 값이 규칙 ID뿐이라, 공격자가 쓴 문자열(경로, 인자)이 정책에 들어가지 않는다.
- 선택하지 않은 것
  - WAF 전체를 차단으로 전환: CRS 기본 설정으로 전체를 차단한 v0 실행에서 정상 요청 194건 중 61건이 막혔다([`results.jsonl`](../../experiments/smoke-coraza-crs-request-set-v0/results/results.jsonl)).
  - 경로 차단: 경로는 공격자가 쓴 값이고 정상 사용자도 함께 막힌다.
  - 경로별 규칙 예외: 같은 경로로 오는 공격까지 통과시킨다.

### 어느 규칙을 바꿀지

모델이 아니라 control-plane이 WAF 로그로 계산한다. 모델은 템플릿 ID까지만 고르고, 분석 결과 계약에는 파라미터가 없다. 고르는 규칙은 [바꿀 규칙 정하기](rule-planning.md)에 있다.

실험에서 위험 요청에만 걸린 규칙은 24개였다. 이 24개를 차단으로 올렸을 때의 결과다.

| 요청 세트 v0 | 모두 관측 | 24개 차단 | 되돌린 뒤 |
| ------------ | --------- | --------- | --------- |
| 위험 48건    | 0건 차단  | 35건 차단 | 0건 차단  |
| 정상 194건   | 0건 차단  | 0건 차단  | 0건 차단  |

- 규칙을 고른 요청과 확인한 요청이 같다. 처음 보는 요청에도 이만큼 막는다는 뜻이 아니다.
- 막지 못한 13건 가운데 10건은 정상 요청에도 걸린 규칙(911100, 930120, 932160, 942100)에만 걸렸고, 3건은 어느 규칙에도 걸리지 않았다. 이런 사건은 이 템플릿으로 풀 수 없다.

## 인터페이스

| 메서드                      | 하는 일                                                            | 결과                                     |
| --------------------------- | ------------------------------------------------------------------ | ---------------------------------------- |
| `read()`                    | 현재 정책 사양을 읽는다                                            | `PolicySnapshot`                         |
| `blockedRules(policy)`      | 읽어 둔 정책에서 차단인 규칙을 뽑는다. WAF를 부르지 않는다         | 규칙 집합. 정책만으로 알 수 없으면 없음  |
| `canChange(policy, ruleId)` | 읽어 둔 정책에서 동작을 바꿀 수 있는 규칙인지. WAF를 부르지 않는다 | `true` / `false`                         |
| `entryUrl()`                | 재검증 요청을 보낼 WAF 주소                                        | 포트를 적은 `http` 주소                  |
| `preview(base, change)`     | `apply`가 쓸 사양의 해시를 미리 계산한다. WAF를 부르지 않는다      | `Target`(해시) / `NotApplicable`         |
| `apply(base, change)`       | 읽어 둔 정책에 변경분만 더해 쓴다. 그 사이 바뀌었으면 쓰지 않는다  | `Applied` / `Conflict` / `NotApplicable` |
| `verify(applied)`           | 쓴 정책이 그대로 있고 WAF가 그 정책으로 검사하는지 한 번 본다      | `ACTIVE` / `PENDING` / `CHANGED`         |
| `rollback(applied, before)` | 지금 정책이 우리가 쓴 것과 같을 때만 변경 전으로 되돌린다          | `apply`와 같다                           |

- `PolicySnapshot`은 정책 사양 전체(정규화한 JSON)와 잠금 토큰이다. `policy_revision` 테이블의 `spec`, `spec_sha256`, `lock_token`에 대응한다.
- 정책이 같은지는 사양의 SHA-256으로 보고, 다른 변경이 끼어들었는지는 잠금 토큰으로 본다. 토큰은 내용이 같아도 바뀔 수 있어 비교에 쓰지 않는다.
- `Applied`가 아니면 아무것도 바꾸지 않은 것이다. 예외는 결과를 모른다는 뜻이다. 다시 부르기 전에 `read()`로 현재 사양을 확인한다. `preview`의 해시와 같으면 이미 쓴 것이다.
- 어댑터는 사건, 작업, DB를 모른다. 기다리거나 다시 시도하지도 않는다. 이 일은 `response` 모듈이 맡는다([ADR-001](../adr/ADR-001-response-module.md)).

## Coraza 구현

정책은 ConfigMap `lab/coraza-policy`의 키 `defenseloop.conf` 하나다. 차단으로 올린 규칙을 번호순으로 한 줄씩 적는다. 줄이 없는 규칙은 관측이다.

```
SecRuleUpdateActionById 942100 "deny,status:403"
```

- 관측으로 시작하게 하려고 CRS의 점수 차단 기준(`ANOMALY_INBOUND`, `ANOMALY_OUTBOUND`)을 요청 하나로 닿지 않을 값(1000000000)으로 올렸다. 점수는 걸린 인자마다 더해지므로 10000으로는 모자랐다. 공격 값이 든 인자 205개짜리 요청 하나가 10000에서는 949110에 막혔고 지금 값에서는 통과했다([실험](../../experiments/probe-coraza-large-request/README.md)). 걸린 규칙은 그대로 감사 로그에 남는다.
- "모두 관측"은 CRS 규칙 이야기다. 이미지의 기본 설정은 관측 상태에서도 요청을 막는다. 해석하지 못한 본문과 인자 1000개 이상은 400, 본문이 128KiB 이상인 요청은 413이다.
- 잠금 토큰은 ConfigMap의 `resourceVersion`이다. merge patch에 이 값을 넣어 보내면, 그 사이 ConfigMap이 바뀌었을 때 API 서버가 409로 거절한다. AWS의 `LockToken`과 같은 역할이다. kind의 API 서버가 낡은 버전으로 쓴 요청을 거절하는 것을 확인했다.
- 파일이 어댑터가 쓰는 모양과 한 글자라도 다르거나 다른 키가 있으면 `NotApplicable`을 돌려준다. 사람이 고친 내용을 덮어쓰지 않는다.
- 바꿀 수 있는 규칙은 요청을 탐지하는 CRS 규칙(911~944번대 파일)뿐이다. 단계를 건너뛰거나 변수를 세는 제어 규칙은 정상 요청에도 걸리므로, 차단으로 바꾸면 정상 요청이 막힌다. 테스트가 이미지 안의 CRS 파일을 읽어 `block` 동작이 아닌 규칙이 허용되지 않는지 본다. CRS를 올리면 이 테스트가 다시 확인한다.
- 매니페스트의 ConfigMap에는 `data`를 적지 않는다. 적으면 `just local-up`을 다시 돌릴 때 실행기가 바꾼 정책이 되돌아간다.
- 실행기 서비스 계정(`defenseloop/waf-executor`)은 이 ConfigMap 하나의 `get`과 `patch`만 할 수 있다. [역할별로 kind에 띄우면](process-roles.md#kind에-띄우기) 재검증에 쓸 WAF 로그를 읽는 권한이 더해진다.

### 재로드

coraza-caddy v2.7.0은 지시문과 include 경로의 글자가 그대로면 이미 만든 WAF를 다시 쓴다. 파일 내용은 보지 않는다. 그래서 규칙 파일만 바꾸고 재로드하면 성공으로 끝나는데 옛 규칙이 남는다.

| 한 일                                        | 종료 코드 | 적용된 규칙 |
| -------------------------------------------- | --------- | ----------- |
| 규칙 파일만 바꾸고 `caddy reload`            | 0         | 옛 규칙     |
| 이어서 `caddy reload --force`                | 0         | 옛 규칙     |
| include 경로를 바꾸고 `caddy reload`         | 0         | 새 규칙     |
| 잘못된 규칙으로 경로를 바꾸고 `caddy reload` | 1         | 앞의 규칙   |

`coraza-run.sh`는 2초마다 ConfigMap 파일을 보고, 바뀌었으면 내용 해시로 이름 지은 폴더에 복사해 그 경로를 include한 뒤 재로드한다. 내용이 바뀌면 경로가 바뀌므로 새 규칙이 적용된다. 재로드가 실패하면 앞의 정책으로 계속 검사하고, 같은 내용을 다시 시도하지 않는다. 정책이 틀려서가 아니라 잠깐의 오류로 실패해도 마찬가지다.

### 반영 확인(표지 요청)

ConfigMap을 쓴 뒤 kubelet이 Pod의 파일을 바꾸기까지 시간이 걸리고, 재로드가 거절될 수도 있다. 그래서 쓴 것과 반영된 것을 따로 확인한다.

- `coraza-run.sh`는 규칙 파일의 SHA-256과 같은 값이 `X-DefenseLoop-Policy-Sha256` 헤더로 오면 418을 돌려주는 규칙(10000)을 함께 넣는다. `verify`는 자기가 쓴 파일의 해시를 보내 418이면 `ACTIVE`, 다른 응답이면 `PENDING`으로 본다. WAF에 연결하지 못하면 예외가 난다.
- 이 규칙은 CRS보다 앞에 있어 차단으로 올린 규칙이 표지 요청을 먼저 막지 않는다.
- 헤더에 맞는 해시를 넣으면 누구나 418을 받는다. 알 수 있는 것은 그 해시의 정책이 켜져 있는지뿐이고, 정책을 바꾸거나 검사를 피할 수는 없다.
- 418을 받은 표지 요청도 감사 로그에 막힌 요청(규칙 10000)으로 남는다. 시험 ID가 없어 [재검증](reverification.md)의 결과에는 들어가지 않는다.

## AWS WAF 구현

정책은 Web ACL 하나다. AWS 관리형 규칙 그룹마다 `RuleActionOverrides`에 규칙이 하나씩 적혀 있고, 어댑터는 그 동작(`Count`, `Block`)만 바꾼다.

- 사양은 `GetWebACL`이 준 JSON에서 `UpdateWebACL`이 받지 않는 필드(`ARN`, `Capacity` 등)와 설정에 있는 이름·ID를 뺀 것이다. `UpdateWebACL`은 설정 전체를 바꾸고 보내지 않은 설정을 지운다(API 문서가 적은 예외는 `ApplicationConfig` 하나다. 빼면 남고, 보내면 지금 값과 같아야 한다). 그래서 어댑터가 모르는 규칙과 필드도 읽은 그대로 다시 보낸다. SDK의 WAFV2 클라이언트를 쓰지 않는 이유도 이것이다([ADR-004](../adr/ADR-004-aws-raw-json.md)).
- 규칙은 이름으로 가리킨다(`SQLi_BODY`). 바꿀 수 있는 것은 정책에 이미 적혀 있는 규칙뿐이다. 관리형 그룹에 없는 이름을 적어도 AWS는 오류 없이 무시한다. 그대로 두면 바뀐 것이 없는데 적용됐다고 기록된다. 처음 이름은 Terraform이 AWS에서 읽어 넣는다([`waf.tf`](../../infra/terraform/mini-stack/waf.tf)).
- 다음 가운데 하나라도 있으면 어느 규칙이 막는지 사양만으로 알 수 없으므로 `NotApplicable`을 돌려준다.
  - 그룹 전체를 Count로 덮어씀(`OverrideAction`). 규칙을 차단으로 바꿔도 막지 않는다.
  - 그룹의 버전을 고정하지 않음(버전이 없거나 `LATEST`). 사양은 그대로인데 AWS가 규칙을 바꾼다. 2026-12-23에 조회했을 때 `AWSManagedRulesCommonRuleSet`의 기본 버전은 정식 버전이 아니라 시험 규칙이 섞인 `Version_1.23_PLUS_RC_COUNT`였다.
  - `Count`도 `Block`도 아닌 동작(`Captcha`, 응답을 따로 정한 `Block` 등), 또는 두 그룹에 같은 규칙 이름. 이 시스템은 규칙을 이름으로만 가리켜 어느 그룹의 것인지 가릴 수 없다.
  - 표지 규칙이 없거나, 모양이 다르거나, 맨 앞이 아님.
- 정책에 적히지 않은 규칙이 막고 있으면 `blockedRules`에 나오지 않는다. 바꾸지도 않는다.

| AWS의 답                                                              | 어댑터의 결과                         |
| --------------------------------------------------------------------- | ------------------------------------- |
| 성공                                                                  | `Applied`(`NextLockToken`을 토큰으로) |
| `WAFOptimisticLockException`                                          | `Conflict`                            |
| 그 밖의 4xx(권한 부족, 관리형 그룹의 버전 만료, 한도 초과, 요청 과다) | `NotApplicable`. 사유에 오류 이름     |
| 5xx, 연결 실패, 시간 초과                                             | 예외. 어댑터는 다시 시도하지 않는다   |

### 반영 확인

AWS는 변경이 퍼지는 데 수 초에서 수 분이 걸리고, 그동안 일부 위치에만 새 정책이 적용될 수 있다고 한다. 다 퍼졌는지 알려 주는 API는 문서에서 찾지 못했다. 그래서 Coraza와 같은 헤더로 표지 요청을 보낸다.

- Web ACL의 맨 앞에 표지 규칙(`defenseloop-policy-probe`)을 둔다. 헤더 값이 규칙에 적힌 표지와 같으면 418을 돌려준다. 실행기는 정책을 쓸 때마다 표지를 새로 정한다. 바꾼 사양에 앞 표지를 둔 채 낸 SHA-256이라 앞 정책의 표지와 늘 다르다. 규칙만으로 해시를 내면, 사람이 콘솔에서 풀어 둔 규칙을 다시 올릴 때 앞과 같은 표지가 나와 퍼지기 전인데도 켜진 것으로 보인다. Terraform이 만든 처음 값은 `initial`이다(평가용 요청 세트를 막는 실행에서는 `block-content`).
- `verify`는 먼저 `GetWebACL`로 정책이 우리가 쓴 그대로인지 보고, ALB 이름이 가리키는 주소마다 표지 요청을 하나씩 보낸다. 모두 418이면 `ACTIVE`다. 이름으로 한 번만 물으면 가용 영역 하나의 답만 듣는다.

### 권한과 설정

- 실행기 역할(`waf-executor`)은 이 Web ACL 하나의 `GetWebACL`과 `UpdateWebACL`만 갖는다. 관리형 규칙 그룹 리소스(`managedruleset`)에도 `UpdateWebACL`을 허용해 두었다. IAM 참조에는 선택 항목으로 나오지만, 이 권한이 없어 관리형 그룹이 든 Web ACL을 고치다 거절된 공개 사례가 있다([예](https://github.com/aws-samples/amazon-cloudfront-waf-secretsmanager/issues/3)).
- 설정은 `defenseloop.execution.aws-waf.*`(`asset-id`, `region`, `profile`, `web-acl-name`, `web-acl-id`, `waf-url`, `probe-urls`)다. `profile`과 `probe-urls`는 이 PC에서만 쓴다. EKS에서는 넣지 않는다. 그러면 Pod Identity의 자격 증명을 쓰고, 표지 요청을 보낼 주소는 `waf-url`의 이름으로 찾는다.
- 미니 스택의 ALB는 VPC 안에서만 닿아 이 PC에서는 포트 포워딩으로 붙는다. 포워딩 하나는 ALB 주소 하나로만 가므로 주소마다 하나씩 열고 그 주소들을 `probe-urls`에 적는다. `just control-plane-run-aws`가 넣어 준다([미니 스택의 "회차 진행"](../../infra/terraform/mini-stack/README.md)).

### 실제 AWS에서 확인한 것

2026-12-23 미니 스택에서 상황마다 한 번씩 봤다([기록](../../experiments/probe-aws-waf-approval-loop/README.md)).

- 보낸 사양을 `GetWebACL`이 그대로 돌려줬다. 세 번 적용하는 동안 `CHANGED`가 나온 것은 다른 쪽이 실제로 바꾼 한 번뿐이다. 앱은 쓴 지 5초 뒤에 처음 읽는다. 그보다 일찍 읽어도 새 정책이 오는지는 보지 않았다. 옛 정책이 읽히면 `CHANGED`나 이미 되돌린 것으로 잘못 본다.
- 변경은 쓴 지 약 15초와 약 10초 뒤에 켜진 것으로 확인됐다(두 번).
- 되돌리기는 규칙과 표지를 모두 변경 전으로 돌려놓았다.
- 옛 `LockToken`으로 쓰면 AWS가 `WAFOptimisticLockException`으로 거절한다. 어댑터가 아니라 스크립트로 봤다.
- 실행기 역할의 권한으로 읽고 쓸 수 있었다. 관리형 규칙 그룹 리소스의 권한을 빼도 되는지는 보지 않았다.
- 없는 Web ACL을 읽으면 `WAFNonexistentItemException`이 온다(회차 전에 조회만 보내 봤다. 원자료 없음).

## 부르는 쪽이 지킬 것

지금 부르는 곳은 [적용 워커](response-worker.md)다. 결과마다 사건을 어디로 옮기는지는 그 문서에 있다.

- 바꿀 규칙을 정할 때의 사양 해시와 `read()`의 해시가 다르면 `apply`를 부르지 않고 바꿀 규칙을 다시 정한다.
- `apply`와 `rollback` 직전에 쓰기 전 해시와 쓸 해시를 커밋한다. 결과를 모르게 되면 이것으로 반영됐는지 가린다([작업 복구](job-recovery.md)).
- `apply` 전에 `read()` 결과를 `BEFORE_CHANGE`로, `Applied`의 사양을 `APPLIED`로 `policy_revision`에 남긴다. 롤백에 둘 다 쓴다.
- `Conflict`이면 덮어쓰지 않는다. `apply`는 다시 읽어 해시가 그대로면 한 번만 다시 하고, 또 실패하면 `MANUAL_REQUIRED`로 보낸다. 해시가 달라졌으면 위와 같이 다시 정한다. `rollback`은 다시 하지 않고 바로 `MANUAL_REQUIRED`로 보낸다(기획서 6절 S1).
- `NotApplicable`이면 `MANUAL_REQUIRED`로 보내고 다시 시도하지 않는다. 이것과 위의 `apply` 충돌은 처음 시도의 규칙이다. 앞서 쓴 결과를 모르는 채 이어받은 시도는 넘기지 않고 다음 시도가 다시 대조한다([작업 복구](job-recovery.md#의도-기록과-대조)). AWS가 요청 과다나 만료된 자격 증명으로 거절한 것도 여기 들어간다. 이때는 원인을 없애면 될 수 있으므로 사람이 사유의 오류 이름을 보고 정한다.
- `rollback`은 정책이 이미 변경 전과 같으면 쓰지 않고 `Applied`를 돌려준다. 되돌린 뒤 응답을 잃었거나 워커가 바뀌었으면 다시 불러도 된다.
- `CHANGED`이면 우리가 쓴 뒤 다른 쪽이 정책을 바꾼 것이다. 되돌리거나 덮어쓰지 않고 `MANUAL_REQUIRED`로 보낸다.
- `verify`의 연결 예외는 `PENDING`과 같이 다시 확인한다. WAF가 재로드하는 순간의 요청은 드물게 응답 없이 끊긴다.
- `PENDING`은 실패가 아니다. 최대 대기 시간까지 다시 확인하고(kind에서 한 번씩 재니 켜질 때까지 약 34초, 71초, 88초가 걸렸다. 최대 대기 시간은 이보다 넉넉해야 한다), 재검증은 `ACTIVE`가 된 뒤에 시작한다. 거절된 정책도 `PENDING`으로 보인다. 최대 대기 시간을 넘기면 되돌린다. 그대로 두면 거절된 정책이 ConfigMap에 남는다(아래 한계).

## 한계

- 거절된 정책이 ConfigMap에 남은 채 Pod가 재시작하면 Caddy가 뜨지 않는다. WAF와 그 뒤의 앱이 모두 멈춘다. 실험에서 없는 규칙 번호로 컨테이너를 띄우면 종료 코드 1로 끝났다. 번호 모양은 어댑터가 검사하지만, 그 번호가 실제 CRS에 있는지는 보지 않는다. WAF 로그에 나온 번호만 쓰면 새로 생기지는 않는다. 다만 CRS를 올릴 때 차단으로 올려 둔 규칙이 새 버전에 없으면 같은 일이 생기므로, 이미지를 올리기 전에 ConfigMap의 번호가 새 CRS에 있는지 본다.
- Pod 재시작은 밖에서 일으킬 수 있다. 공격 값이 많은 요청 하나로 죽던 문제는 세 가지를 바꿔 고쳤다. 감사 로그에서 부분 K를 빼고([WAF 로그 수집](waf-log-ingest.md)), 본문 한도를 12.5MiB에서 128KiB로 내리고, 메모리 한도를 256Mi에서 512Mi로 올렸다. 본문 한도를 채운 요청 세 모양을 세 번씩 보냈을 때 최고 메모리는 163~221MiB였다. 인자 999개짜리 요청을 동시에 20개씩 보내면 여전히 죽는다([실험](../../experiments/probe-coraza-large-request/README.md)). 로컬 실습 환경이라 여기까지만 했다.
- Coraza는 Pod가 하나일 때만 맞다. 여럿이면 표지 요청은 응답한 Pod 하나만 확인한다.
- AWS에서도 `ACTIVE`는 주소마다 요청 하나로 본 것이다. 한 주소 뒤에서 일부만 옛 정책이면 놓칠 수 있다.
- 사람이 AWS 콘솔에서 규칙을 바꾸면서 표지를 그대로 두면, 그 정책은 다 퍼지기 전에도 켜진 것으로 보인다. 실행기가 한 번 쓰면 표지가 새로 정해진다.
- AWS가 되돌리기를 거절하면(권한 만료, 요청 과다 등) 다시 시도하지 않는다. 앞서 쓴 결과를 모르는 채 이어받은 시도만 예외다. 바꾼 정책이 남은 채 `MANUAL_REQUIRED`가 되고 사유에 오류 이름이 남는다.
- AWS는 `UpdateWebACL`을 계정과 리전마다 초당 한 번만 받는다(콘솔 호출 포함). 충돌한 뒤 바로 한 번 더 쓰는 것은 이 한도에 걸려 `NotApplicable`이 될 수 있다. 처음 시도면 정책은 바뀌지 않고 사람에게 넘어간다.
- 직접 만든 규칙이나 규칙 그룹에 관리형 규칙과 같은 이름을 쓰면 어댑터가 가리지 못한다. 그런 이름을 쓰지 않는다.
- 고정한 관리형 그룹 버전도 만료된다. AWS 문서는 만료되면 AWS 관리형 그룹을 기본 버전으로 옮기고, 만료되지 않은 버전으로 고치지 않는 변경은 거절한다고 한다. 그때는 적용도 되돌리기도 사람에게 넘어간다. 버전을 올리는 일은 어댑터가 하지 않는다. 만료된 뒤 `GetWebACL`이 어떤 버전을 돌려주는지는 확인하지 않았다.
- 실행기 권한은 kind에서 계정을 바꿔 부르는 방식(`kubectl --as`)으로 확인했다. 어댑터 코드의 자동 테스트는 가짜 API 서버(HTTPS, 토큰 검사)로 한다. 실행기의 실제 토큰으로 kind의 API 서버에 붙어 정책을 읽고 쓰는 것은 `just control-plane-run-kind`로 한 번 확인했다([기록](../../experiments/probe-coraza-policy-reload/results/kind-approval.txt)). 되돌리기도 같은 방법으로 한 번 확인했다([기록](../../experiments/probe-coraza-policy-reload/results/kind-rollback.txt)).
- 정책 반영에 대해 `just local-check`가 보는 것은 지금 ConfigMap의 정책이 WAF에 켜져 있는지뿐이다. 정책이 처음 상태(빈 정책)이면 마운트가 잘못돼도 통과한다. ConfigMap 변경이 Pod까지 오는지 다시 보려면 [`kind-roundtrip.sh`](../../experiments/probe-coraza-policy-reload/kind-roundtrip.sh)를 돌린다.
- 재로드하는 순간의 요청이 드물게 응답 없이 끊긴다. 로컬 Docker에서 재로드를 반복하며 따로 확인했다. 원자료를 남기지 않아 빈도는 적지 않는다.

## 아직 하지 않은 것

- 승인된 계획에서만 `RuleActionChange`를 만들 수 있게 하는 타입(하네스 설계의 `validation::approved-plan`). 지금은 누구나 만들 수 있다. 다만 WAF에 쓰는 것은 승인된 대응안의 `policy_change` 행에서 읽은 것뿐이다.
- 승인 화면에 보여 줄 정책의 전후 비교. 지금은 규칙 번호와 바뀌는 동작만 보여 준다. `preview`는 해시만 돌려주므로 사양까지 돌려주게 넓혀야 한다.
