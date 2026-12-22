# 적용 워커

승인된 대응을 WAF에 적용하고, 켜졌는지 확인하고, 켜지지 않으면 되돌리는 규칙이다. 지금은 반영 확인에서 멈춘다. 재검증은 WAF 로그 판정기를 만든 뒤 붙인다. 승인하기 전에 어느 규칙을 바꿀지 정하는 일(`PLAN`)도 이 워커가 하고, 그 규칙은 [바꿀 규칙 정하기](rule-planning.md)에 있다.

- 구현은 `response` 모듈의 [`ResponseWorker`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/ResponseWorker.java)와 [`PolicyRecords`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/PolicyRecords.java), 테이블은 [`V5__policy_change.sql`](../../services/control-plane/src/main/resources/db/migration/V5__policy_change.sql)이다.
- 모듈을 나눈 이유는 [ADR-001](../adr/ADR-001-response-module.md), WAF를 읽고 쓰는 규칙은 [WAF 어댑터](waf-adapter.md), 작업 청구와 완료는 [작업 큐](job-queue.md)에 있다.

## 흐름

| 작업                  | 등록하는 때                                             | 하는 일                                   |
| --------------------- | ------------------------------------------------------- | ----------------------------------------- |
| `PLAN`                | 대응안이 검증을 통과했을 때. 정책이 바뀌어 다시 정할 때 | 바꿀 규칙을 정해 승인을 기다리게 한다     |
| `APPLY`               | 승인할 때. 대상 자산이 사용 중이면 30초 뒤              | 정책을 읽고 바꾼다                        |
| `CONFIRM_PROPAGATION` | 정책을 쓴 뒤 5초. 아직 켜지지 않았으면 다시             | 바꾼 정책이 WAF에 켜졌는지 한 번 본다     |
| `ROLLBACK`            | 최대 대기 시간(5분) 안에 켜지지 않았을 때               | 변경 전 정책으로 되돌리고 사람에게 넘긴다 |

- 승인과 `APPLY` 등록은 한 트랜잭션이다. `incident`가 승인 이벤트(`PlanApproved`)를 발행하고 `response`가 동기로 받아 작업을 넣는다. 등록이 실패하면 승인도 롤백되므로, 승인만 되고 작업이 없는 사건은 생기지 않는다.
- WAF 호출은 DB 트랜잭션 밖에서 한다. 호출이 끝나면 작업 완료, 사건 전이, 다음 작업 등록을 한 트랜잭션으로 묶는다.
- 기다리는 동안 작업을 붙잡지 않는다. 확인 한 번이 작업 하나이고, 기다림은 다음 작업의 실행 시각(`job.run_after`)이다.
- 워커는 1초마다 큐를 보고, 밀린 작업이 없을 때까지 이어서 처리한다. 스레드 하나로 한 작업씩 한다.

## 무엇을 바꾸는지

`policy_change`에 저장된 값만 쓴다. 대응안마다 한 행이고 어느 WAF인지(`asset_id`), 동작(`BLOCK`, `COUNT`), 규칙 번호, 이 값을 정할 때의 정책 해시(`base_sha256`)가 있다. 고치거나 지울 수 없다. 적용할 때는 모델이 쓴 글(`analysis_result.raw`)을 읽지 않는다.

이 행은 `VALIDATED`가 되는 트랜잭션에서 `PLAN` 작업이 넣는다. 그래서 승인하는 사람이 보는 규칙과 적용하는 규칙이 같다. DB는 승인한 뒤에 새로 넣는 것까지는 막지 않는다.

## 적용

1. 사건을 잠그고, `APPROVED`이고 지금 대응안이 작업의 대응안과 같은지 본다. 다르면 작업을 `FAILED`로 끝내고 사건은 건드리지 않는다. 사람이 중단했거나 다른 대응안으로 바뀐 경우다.
2. `APPLYING`으로 옮긴다. 이때 대상 자산이 잠긴다. 같은 자산을 다른 사건이 바꾸는 중이면 사건은 `APPROVED`에 두고, 이 작업을 끝내면서 30초 뒤의 작업을 새로 넣는다.
3. 정책을 읽어 `base_sha256`과 비교한다. 다르면 쓰지 않고, 사건을 `PROPOSED`로 돌려 바꿀 규칙을 다시 정한다. 정책을 읽기 전에 정상 요청에 걸린 규칙 목록도 같은 이유로 다시 본다. 어느 쪽이든 새 대응안으로 다시 승인받는다([바꿀 규칙 정하기](rule-planning.md)의 "정한 뒤 정책이나 목록이 바뀌면").
4. 읽은 정책을 `BEFORE_CHANGE`로 저장하고 커밋한 뒤 정책을 쓴다. 쓴 결과를 모르게 돼도 되돌릴 사양이 남는다.
5. 성공하면 `APPLIED`를 저장하고 `VERIFYING`으로 옮긴다.

자동으로 이어 갈 수 없으면 `MANUAL_REQUIRED`로 보낸다.

| 경우                                                                                  | 정책을 썼나 |
| ------------------------------------------------------------------------------------- | ----------- |
| 대상 자산을 다루는 어댑터가 없음, 바꿀 내용이 없음, 변경분을 정한 뒤 대상 자산이 바뀜 | 아니오      |
| 정책을 읽지 못함                                                                      | 아니오      |
| 지금 정책에 적용할 수 없음(`NotApplicable`)                                           | 아니오      |
| `Conflict`. 다시 읽어 해시가 같으면 한 번 더 쓰고 또 충돌                             | 아니오      |
| 쓰는 중 예외                                                                          | 모른다      |

- 쓰는 중 예외가 나면 다시 쓰지 않는다. 감사 로그의 사유에 지금 정책을 확인하라고 적는다. 다시 읽어 대조하는 일(reconcile)은 4단계다.

## 반영 확인과 되돌리기

| `verify` 결과             | 하는 일                                                                      |
| ------------------------- | ---------------------------------------------------------------------------- |
| `ACTIVE`                  | 감사 로그에 `POLICY_ACTIVE`를 남긴다. 사건은 `VERIFYING`에 머문다            |
| `PENDING`, 예외           | 정책을 쓴 지 5분이 안 됐으면 5초 뒤에 다시 본다. 지났으면 `ROLLING_BACK`이다 |
| `CHANGED`(다른 쪽이 바꿈) | 건드리지 않고 `MANUAL_REQUIRED`로 보낸다                                     |

- 최대 대기 시간이 지나면 되돌린다. 거절된 정책을 ConfigMap에 남겨 두면 Pod가 재시작할 때 WAF와 앱이 함께 멈추기 때문이다([WAF 어댑터](waf-adapter.md)의 "한계").
- 5분은 kind에서 켜질 때까지 걸린 시간(한 번씩 재서 바꿀 때 약 34초와 71초, 되돌릴 때 약 88초. 원자료: [`kind-roundtrip.txt`](../../experiments/probe-coraza-policy-reload/results/kind-roundtrip.txt), [`kind-approval.txt`](../../experiments/probe-coraza-policy-reload/results/kind-approval.txt))보다 넉넉하게 잡은 값이다. AWS는 재지 않았다.
- 시간은 `APPLIED` 행의 `created_at`부터 DB 시계로 잰다. 최대 대기 시간이 지난 뒤에 켜진 것을 확인하면 되돌리지 않는다.
- 되돌린 뒤에도 `ROLLED_BACK`이 아니라 `MANUAL_REQUIRED`로 간다. 공격은 막지 못한 채이고, 켜지지 않은 원인을 사람이 봐야 한다.
- 지금 정책이 우리가 쓴 것과 다르면 되돌리지 않는다. 되돌리기는 다시 시도하지 않는다.
- 되돌린 정책이 WAF에 켜졌는지는 확인하지 않는다.

## 설정

| 설정                                                  | 기본값 | 뜻                                                                            |
| ----------------------------------------------------- | ------ | ----------------------------------------------------------------------------- |
| `defenseloop.response.confirm-interval`               | 5초    | 반영 확인 간격                                                                |
| `defenseloop.response.max-propagation-wait`           | 5분    | 이 시간이 지나도 켜지지 않으면 되돌린다                                       |
| `defenseloop.response.busy-retry-interval`            | 30초   | 대상 자산이 사용 중일 때 다시 시도하는 간격                                   |
| `defenseloop.response.poll-interval`                  | 1초    | 큐를 보는 간격                                                                |
| `defenseloop.response.max-rule-changes`               | 10     | 대응안 하나가 바꿀 수 있는 규칙 수. 넘으면 사람에게 넘긴다                    |
| `defenseloop.response.normal-request-rules.<자산 ID>` | 없음   | 그 WAF에서 정상 요청에 걸린 규칙 파일. 어댑터가 있는데 없으면 시작하지 않는다 |
| `defenseloop.execution.coraza.*`                      | 없음   | Coraza 연결. 없으면 어댑터를 만들지 않는다                                    |

어댑터가 하나도 없으면 워커는 작업을 가져가지 않는다. 검증을 통과한 사건은 `PROPOSED`에, 작업은 `READY`에 머문다. `local` 프로필에는 어댑터 설정이 없다. `just control-plane-run`은 메모리 안의 흉내 WAF를 붙여 띄운다.

## 로컬에서 보기

`just control-plane-run`이면 정책이 메모리에서만 바뀐다. 정책을 바꾸는 코드는 실제와 같고, 바꾼 정책은 바로 켜진 것으로 친다.

실제 WAF로 보려면 `just local-up`으로 kind를 띄운 뒤 `just control-plane-run-kind`를 돌린다. 승인하면 Coraza 정책이 실제로 바뀐다. "검색 API에 SQL 인젝션 시도 반복" 사건을 승인하면 942190, 942270, 942360이 차단으로 올라간다. 아래 요청은 승인 전에는 앱까지 가고(500), 정책이 켜진 뒤에는 WAF가 막는다(403).

```sh
curl -s -o /dev/null -w "%{http_code}\n" "http://127.0.0.1:18090/rest/products/search?q=%27%29%29%20UNION%20SELECT%20id%2Cemail%2Cpassword%2Crole%2CdeluxeToken%2ClastLoginIp%2CprofileImage%2CtotpSecret%2CisActive%20FROM%20Users--"
```

다 봤으면 `just local-policy-reset`으로 정책을 처음 상태로 되돌린다. 되돌리지 않고 다시 띄우면 이 사건은 "지금 정책에 사건의 요청을 막는 규칙이 이미 있음"으로 사람에게 넘어가 승인할 수 없다.

## 한계

- 프로세스가 중간에 죽거나 예상하지 못한 예외가 나면 작업은 `RUNNING`, 사건은 그때 상태(`PROPOSED`·`APPROVED`·`APPLYING`·`VERIFYING`·`ROLLING_BACK`)에 남는다. 뒤의 셋이면 대상 자산도 잠긴 채다. 다시 가져가는 일은 4단계다([작업 큐](job-queue.md)).
- WAF를 부르는 사이 사건 상태가 바뀌면 정책은 바뀌었는데 결과(`APPLIED`, `ROLLED_BACK`)와 다음 작업이 남지 않고 작업은 `RUNNING`에 머문다. 지금은 이 상태에서 사건을 옮기는 다른 코드가 없다. 사람이 중단하는 기능이나 재청구를 붙일 때 다음 둘과 함께 고친다. `APPROVED → APPLYING` 전이는 lease를 확인하지 않는다. 확인과 되돌리기 작업은 사건 상태만 보고, 지금 대응안의 작업인지는 보지 않는다.
- 최대 대기 시간이 지난 뒤의 첫 확인이 연결 오류로 실패하면, 실제로는 켜져 있어도 되돌린다. 앱이 5분 넘게 멈췄다 다시 떴을 때 생길 수 있다.
- 재검증이 없어서, 정책이 켜진 사건도 `VERIFYING`에 머물며 대상 자산을 잡고 있다. 로컬 샘플에서도 처음 승인한 사건 하나만 적용까지 간다. 같은 자산의 다음 사건은 30초마다 다시 시도하고, 그때마다 `job`에 행이 하나 는다.
- `POLICY_ACTIVE`는 상태가 바뀌는 기록이 아니라서 콘솔에 실시간으로 보내지 않는다. 화면을 다시 읽어야 보인다. 재검증이 붙으면 이어지는 전이가 화면을 다시 읽게 한다.
- 실행기 토큰은 시작할 때 한 번 읽는다. control-plane을 클러스터 안에 둘 때는 주기적으로 바뀌는 토큰 파일을 읽게 고쳐야 한다.

## 아직 하지 않은 것

- 재검증(`VERIFYING → RESOLVED`, 실패하면 `ROLLING_BACK → ROLLED_BACK`)과 정상 요청 확인.
- 사람이 요청하는 롤백(`RESOLVED → ROLLING_BACK`).
- 외부 호출 전 의도 기록, reconcile, heartbeat, 재청구(4단계).
