# WAF 어댑터

승인된 대응을 WAF에 적용하고, 반영됐는지 확인하고, 되돌리는 규칙이다. 지금은 로컬 Coraza 구현만 있다. AWS WAF 구현은 아직 없다.

- 인터페이스는 `execution` 모듈의 [`WafAdapter`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/execution/WafAdapter.java), Coraza 구현은 [`CorazaAdapter`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/execution/CorazaAdapter.java)와 [`CorazaPolicy`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/execution/CorazaPolicy.java)다.
- 로컬 매니페스트는 [`coraza.yaml`](../../deploy/overlays/local/coraza.yaml), 재로드 스크립트는 [`coraza-run.sh`](../../deploy/overlays/local/coraza-run.sh), 실행기 권한은 [`waf-executor.yaml`](../../deploy/overlays/local/waf-executor.yaml)이다.
- 이 문서의 Coraza 동작과 수치는 로컬 Docker로 한 번 돌린 [실험](../../experiments/probe-coraza-policy-reload/README.md)의 원자료에서 왔다. 원자료가 없는 확인은 그 자리에 적었다. 매니페스트는 kind에 적용해 `just local-check`를 통과했고, 정책을 바꿨다가 되돌리는 것도 한 번 확인했다(같은 실험의 `kind-roundtrip.txt`).

## 대응이 바꾸는 것

WAF 규칙 하나하나의 동작을 관측(Count)과 차단(Block) 사이에서 바꾼다. WAF는 모든 규칙이 관측인 상태로 시작한다.

| 템플릿 ID           | 동작        | 쓰는 사건                  |
| ------------------- | ----------- | -------------------------- |
| `waf-rule-block-v1` | 관측 → 차단 | `WAF_MISS`(놓친 공격)      |
| `waf-rule-count-v1` | 차단 → 관측 | `WAF_FALSE_POSITIVE`(오탐) |

- 이 단위를 고른 이유
  - AWS WAF(규칙 그룹의 `RuleActionOverrides`)와 Coraza(`SecRuleUpdateActionById`)에 같은 뜻으로 있다.
  - 바꾸는 값이 규칙 ID뿐이라, 공격자가 쓴 문자열(경로, 인자)이 정책에 들어가지 않는다.
- 선택하지 않은 것
  - WAF 전체를 차단으로 전환: CRS 기본 설정으로 전체를 차단한 v0 실행에서 정상 요청 194건 중 61건이 막혔다([`results.jsonl`](../../experiments/smoke-coraza-crs-request-set-v0/results/results.jsonl)).
  - 경로 차단: 경로는 공격자가 쓴 값이고 정상 사용자도 함께 막힌다.
  - 경로별 규칙 예외: 같은 경로로 오는 공격까지 통과시킨다.

### 어느 규칙을 바꿀지

모델이 아니라 control-plane이 WAF 로그로 계산한다. 모델은 템플릿 ID까지만 고르고, 분석 결과 계약에는 파라미터가 없다.

- `waf-rule-block-v1`: 사건의 요청에 걸린 규칙에서, 정상 요청에 한 번이라도 걸린 규칙을 뺀다.
- `waf-rule-count-v1`: 사건의 요청에 걸린 규칙 가운데 지금 차단인 것.
- 남는 규칙이 없으면 `MANUAL_REQUIRED`로 보낸다.
- "걸린 규칙"은 모든 규칙이 관측일 때 남긴 기록에서 뽑는다. 차단 중인 WAF의 기록에는 요청을 처음 막은 규칙까지만 남아, 그 뒤에 걸릴 규칙을 놓친다. 실험에서 막힌 35건 중 25건은 차단으로 올린 규칙 둘 이상에 걸리는 요청이었고, 25건 모두 차단 중인 기록에는 그 규칙이 다 남지 않았다. 놓친 채로 오탐 규칙 하나만 관측으로 내리면 다음 규칙이 같은 요청을 막는다.
- 본문 한도에 걸려 413을 받은 요청의 기록에는 본문을 보기 전에 걸린 규칙만 남는다. 어느 규칙을 바꿀지 이 기록으로 정하지 않는다.
- 차단을 켠 뒤 처음 들어온 요청의 관측 기록을 어떻게 얻을지는 계산 코드를 만들 때 정한다.

실험에서 위험 요청에만 걸린 규칙은 24개였다. 이 24개를 차단으로 올렸을 때의 결과다.

| 요청 세트 v0 | 모두 관측 | 24개 차단 | 되돌린 뒤 |
| ------------ | --------- | --------- | --------- |
| 위험 48건    | 0건 차단  | 35건 차단 | 0건 차단  |
| 정상 194건   | 0건 차단  | 0건 차단  | 0건 차단  |

- 규칙을 고른 요청과 확인한 요청이 같다. 처음 보는 요청에도 이만큼 막는다는 뜻이 아니다.
- 막지 못한 13건 가운데 10건은 정상 요청에도 걸린 규칙(911100, 930120, 932160, 942100)에만 걸렸고, 3건은 어느 규칙에도 걸리지 않았다. 이런 사건은 이 템플릿으로 풀 수 없다.

## 인터페이스

| 메서드                      | 하는 일                                                           | 결과                                     |
| --------------------------- | ----------------------------------------------------------------- | ---------------------------------------- |
| `read()`                    | 현재 정책 사양을 읽는다                                           | `PolicySnapshot`                         |
| `apply(base, change)`       | 읽어 둔 정책에 변경분만 더해 쓴다. 그 사이 바뀌었으면 쓰지 않는다 | `Applied` / `Conflict` / `NotApplicable` |
| `verify(applied)`           | 쓴 정책이 그대로 있고 WAF가 그 정책으로 검사하는지 한 번 본다     | `ACTIVE` / `PENDING` / `CHANGED`         |
| `rollback(applied, before)` | 지금 정책이 우리가 쓴 것과 같을 때만 변경 전으로 되돌린다         | `apply`와 같다                           |

- `PolicySnapshot`은 정책 사양 전체(정규화한 JSON)와 잠금 토큰이다. `policy_revision` 테이블의 `spec`, `spec_sha256`, `lock_token`에 대응한다.
- 정책이 같은지는 사양의 SHA-256으로 보고, 다른 변경이 끼어들었는지는 잠금 토큰으로 본다. 토큰은 내용이 같아도 바뀔 수 있어 비교에 쓰지 않는다.
- `Applied`가 아니면 아무것도 바꾸지 않은 것이다. 예외는 결과를 모른다는 뜻이다. 다시 부르기 전에 `read()`로 현재 사양을 확인한다.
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
- 실행기 서비스 계정(`defenseloop/waf-executor`)은 이 ConfigMap 하나의 `get`과 `patch`만 할 수 있다.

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
- 418을 받은 표지 요청도 감사 로그에 막힌 요청(규칙 10000)으로 남는다. 시험 ID는 없다. 판정기를 만들 때 집계에서 빼야 한다.

## 부르는 쪽이 지킬 것

지금 부르는 곳은 [적용 워커](response-worker.md)다. 결과마다 사건을 어디로 옮기는지는 그 문서에 있다.

- 승인할 때의 사양 해시와 `read()`의 해시가 다르면 `apply`를 부르지 않는다.
- `apply` 전에 `read()` 결과를 `BEFORE_CHANGE`로, `Applied`의 사양을 `APPLIED`로 `policy_revision`에 남긴다. 롤백에 둘 다 쓴다.
- `Conflict`이면 덮어쓰지 않는다. `apply`는 다시 읽어 변경분이 여전히 맞는지 확인하고 한 번만 다시 한다. 또 실패하면 `MANUAL_REQUIRED`로 보낸다. `rollback`은 다시 하지 않고 바로 `MANUAL_REQUIRED`로 보낸다(기획서 6절 S1).
- `NotApplicable`이면 `MANUAL_REQUIRED`로 보낸다. 다시 해도 결과가 같다.
- `rollback`은 정책이 이미 변경 전과 같으면 쓰지 않고 `Applied`를 돌려준다. 되돌린 뒤 응답을 잃었거나 워커가 바뀌었으면 다시 불러도 된다.
- `CHANGED`이면 우리가 쓴 뒤 다른 쪽이 정책을 바꾼 것이다. 되돌리거나 덮어쓰지 않고 `MANUAL_REQUIRED`로 보낸다.
- `verify`의 연결 예외는 `PENDING`과 같이 다시 확인한다. WAF가 재로드하는 순간의 요청은 드물게 응답 없이 끊긴다.
- `PENDING`은 실패가 아니다. 최대 대기 시간까지 다시 확인하고(kind에서 한 번씩 재니 켜질 때까지 약 34초, 71초, 88초가 걸렸다. 최대 대기 시간은 이보다 넉넉해야 한다), 재검증은 `ACTIVE`가 된 뒤에 시작한다. 거절된 정책도 `PENDING`으로 보인다. 최대 대기 시간을 넘기면 되돌린다. 그대로 두면 거절된 정책이 ConfigMap에 남는다(아래 한계).

## 한계

- 거절된 정책이 ConfigMap에 남은 채 Pod가 재시작하면 Caddy가 뜨지 않는다. WAF와 그 뒤의 앱이 모두 멈춘다. 실험에서 없는 규칙 번호로 컨테이너를 띄우면 종료 코드 1로 끝났다. 번호 모양은 어댑터가 검사하지만, 그 번호가 실제 CRS에 있는지는 보지 않는다. WAF 로그에 나온 번호만 쓰면 새로 생기지는 않는다. 다만 CRS를 올릴 때 차단으로 올려 둔 규칙이 새 버전에 없으면 같은 일이 생기므로, 이미지를 올리기 전에 ConfigMap의 번호가 새 CRS에 있는지 본다.
- Pod 재시작은 밖에서 일으킬 수 있다. 공격 값이 많은 요청 하나로 죽던 문제는 세 가지를 바꿔 고쳤다. 감사 로그에서 부분 K를 빼고([WAF 로그 수집](waf-log-ingest.md)), 본문 한도를 12.5MiB에서 128KiB로 내리고, 메모리 한도를 256Mi에서 512Mi로 올렸다. 본문 한도를 채운 요청 세 모양을 세 번씩 보냈을 때 최고 메모리는 163~221MiB였다. 인자 999개짜리 요청을 동시에 20개씩 보내면 여전히 죽는다([실험](../../experiments/probe-coraza-large-request/README.md)). 로컬 실습 환경이라 여기까지만 했다.
- Pod가 하나일 때만 맞다. 여럿이면 표지 요청은 응답한 Pod 하나만 확인한다.
- 실행기 권한은 kind에서 계정을 바꿔 부르는 방식(`kubectl --as`)으로 확인했다. 어댑터 코드의 자동 테스트는 가짜 API 서버(HTTPS, 토큰 검사)로 한다. 실행기의 실제 토큰으로 kind의 API 서버에 붙어 정책을 읽고 쓰는 것은 `just control-plane-run-kind`로 한 번 확인했다([기록](../../experiments/probe-coraza-policy-reload/results/kind-approval.txt)). 되돌리기는 kind에서 실제 토큰으로 해 보지 않았다.
- 정책 반영에 대해 `just local-check`가 보는 것은 지금 ConfigMap의 정책이 WAF에 켜져 있는지뿐이다. 정책이 처음 상태(빈 정책)이면 마운트가 잘못돼도 통과한다. ConfigMap 변경이 Pod까지 오는지 다시 보려면 [`kind-roundtrip.sh`](../../experiments/probe-coraza-policy-reload/kind-roundtrip.sh)를 돌린다.
- 재로드하는 순간의 요청이 드물게 응답 없이 끊긴다. 로컬 Docker에서 재로드를 반복하며 따로 확인했다. 원자료를 남기지 않아 빈도는 적지 않는다.

## 아직 하지 않은 것

- 재검증.
- 어느 규칙을 바꿀지 계산해 `policy_change`에 넣는 코드.
- 두 템플릿을 허용 목록(`defenseloop.validation.templates`)에 넣는 일. 계산 코드가 없는데 먼저 넣으면 적용할 수 없는 대응이 승인까지 간다. 지금은 시연 사건이 쓰는 `waf-rule-block-v1`만 `kind` 프로필에 있다.
- 승인된 계획에서만 `RuleActionChange`를 만들 수 있게 하는 타입(하네스 설계의 `validation::approved-plan`). 지금은 누구나 만들 수 있다. 적용 워커는 승인된 대응안의 `policy_change` 행에서만 만든다.
- 외부 호출 전의 의도 기록과 승인 화면에 보여 줄 변경 전후 비교. 둘 다 쓰기 전에 바뀔 사양을 미리 계산해야 한다.
- AWS WAF 구현. 미니 스택도 규칙마다 Count로 덮어쓴 상태로 시작하게 바꾼다. `RuleActionOverrides`에 없는 규칙 이름을 적으면 AWS가 오류 없이 무시하므로 이름이 맞는지 따로 확인해야 한다.
