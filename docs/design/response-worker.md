# 적용 워커

이 문서는 WAF 대응을 적는다. 네트워크 정책도 같은 워커가 처리하고, 다른 점은 [네트워크 정책 대응](network-policy-response.md)에 있다.

승인된 대응을 WAF에 적용하고, 켜졌는지 확인하고, 재검증하고, 켜지지 않거나 나빠졌으면 되돌리는 규칙이다. 재검증에서 무엇을 보내고 어떻게 판정하는지는 [재검증](reverification.md)에 있다. 승인하기 전에 어느 규칙을 바꿀지 정하는 일(`PLAN`)도 이 워커가 하고, 그 규칙은 [바꿀 규칙 정하기](rule-planning.md)에 있다.

- 구현은 `response` 모듈의 [`ResponseWorker`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/ResponseWorker.java)(쓰고 되돌리는 순서, 이어받기, 사건 전이), [`WafTarget`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/WafTarget.java)(WAF에서 무엇을 바꾸고 무엇으로 판정할지), [`PolicyRecords`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/PolicyRecords.java)(기록), 테이블은 [`V5__policy_change.sql`](../../services/control-plane/src/main/resources/db/migration/V5__policy_change.sql)이다.
- 역할을 나눠 띄우면 WAF의 작업은 WAF 실행기에서만 돈다. 같은 워커가 네트워크 정책 실행기에서는 네트워크 정책의 작업을 돌린다([네트워크 정책 대응](network-policy-response.md)). 대응안을 저장하거나 승인할 때 첫 작업을 넣는 것은 control-plane의 [`ResponseJobs`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/ResponseJobs.java)다([역할별로 나눠 띄우기](process-roles.md)).
- 모듈을 나눈 이유는 [ADR-001](../adr/ADR-001-response-module.md), 워커와 대상을 나눈 이유는 [ADR-012](../adr/ADR-012-response-target.md), WAF를 읽고 쓰는 규칙은 [WAF 어댑터](waf-adapter.md), 작업 청구와 완료는 [작업 큐](job-queue.md), 워커가 중간에 죽거나 쓴 결과를 모를 때 이어받는 규칙은 [작업 복구](job-recovery.md)에 있다.

## 흐름

| 작업                  | 등록하는 때                                                       | 하는 일                                                     |
| --------------------- | ----------------------------------------------------------------- | ----------------------------------------------------------- |
| `PLAN`                | 대응안이 검증을 통과했을 때. 정책이 바뀌어 다시 정할 때           | 바꿀 규칙을 정해 승인을 기다리게 한다                       |
| `APPLY`               | 승인할 때. 대상 자산이 사용 중이면 30초 뒤                        | 자산을 잠그고 바꾸기 전 정책을 저장한다                     |
| `BASELINE`            | `APPLY` 뒤. 지금 정책이 아직 켜지지 않았으면 5초 뒤 다시          | 바꾸기 전 정책으로 요청 세트를 보낸다                       |
| `CHANGE_POLICY`       | `BASELINE` 뒤. 로그가 덜 왔으면 5초 뒤 다시                       | 기준이 다 모였으면 정책을 바꾼다                            |
| `CONFIRM_PROPAGATION` | 정책을 쓴 뒤 5초. 아직 켜지지 않았으면 다시                       | 바꾼 정책이 켜졌는지 보고, 켜졌으면 요청 세트를 다시 보낸다 |
| `REVERIFY`            | 켜진 것을 확인하고 세트를 보낸 뒤. 로그가 덜 왔으면 5초 뒤 다시   | 전후를 견줘 끝내거나, 되돌리거나, 사람에게 넘긴다           |
| `ROLLBACK`            | 최대 대기 시간(5분) 안에 켜지지 않았을 때, 재검증에서 나빠졌을 때 | 변경 전 정책으로 되돌린다                                   |

- 승인과 `APPLY` 등록은 한 트랜잭션이다. `incident`가 승인 이벤트(`PlanApproved`)를 발행하고 `response`가 동기로 받아 작업을 넣는다. 등록이 실패하면 승인도 롤백되므로, 승인만 되고 작업이 없는 사건은 생기지 않는다.
- WAF 호출은 DB 트랜잭션 밖에서 한다. 호출이 끝나면 작업 완료, 사건 전이, 다음 작업 등록을 한 트랜잭션으로 묶는다.
- 기다리는 동안 작업을 붙잡지 않는다. 확인 한 번이 작업 하나이고, 기다림은 다음 작업의 실행 시각(`job.run_after`)이다. 앞 작업까지의 결과(정책과 보낸 세트의 ID)는 payload로 넘긴다.
- 워커는 1초마다 큐를 보고, 밀린 작업이 없을 때까지 이어서 처리한다. 스레드 하나로 한 작업씩 한다. 요청 세트를 보내는 동안(최대 약 50초)과 AWS 로그를 읽는 동안(30초에서 끊는다) 다른 사건의 작업은 기다린다.

## 무엇을 바꾸는지

`policy_change`에 저장된 값만 쓴다. 대응안마다 한 행이고 어느 WAF인지(`asset_id`), 동작(`BLOCK`, `COUNT`), 규칙 번호, 이 값을 정할 때의 정책 해시(`base_sha256`)가 있다. 고치거나 지울 수 없다. 적용할 때는 모델이 쓴 글(`analysis_result.raw`)을 읽지 않는다.

이 행은 `VALIDATED`가 되는 트랜잭션에서 `PLAN` 작업이 넣는다. 그래서 승인하는 사람이 보는 규칙과 적용하는 규칙이 같다. DB는 승인한 뒤에 새로 넣는 것까지는 막지 않는다.

## 적용

1. 사건을 잠그고, `APPROVED`이고(앞 시도가 자산을 잠그고 끝났으면 `APPLYING`) 지금 대응안이 작업의 대응안과 같은지 본다. 다르면 작업을 `FAILED`로 끝내고 사건은 건드리지 않는다. 사람이 중단했거나 다른 대응안으로 바뀐 경우다. 뒤의 작업도 모두 같은 방법으로 상태와 대응안을 본다.
2. lease가 그대로인지 확인하고 `APPLYING`으로 옮긴다. 이때 대상 자산이 잠긴다. 같은 자산을 다른 사건이 바꾸는 중이면 사건은 `APPROVED`에 두고, 이 작업을 끝내면서 30초 뒤의 작업을 새로 넣는다.
3. 정책을 읽어 `base_sha256`과 비교한다. 다르면 쓰지 않고, 사건을 `PROPOSED`로 돌려 바꿀 규칙을 다시 정한다. 읽은 정책을 비교하기 전에 정상 요청에 걸린 규칙 목록도 같은 이유로 다시 본다. 어느 쪽이든 새 대응안으로 다시 승인받는다([바꿀 규칙 정하기](rule-planning.md)의 "정한 뒤 정책이나 목록이 바뀌면").
4. 읽은 정책을 `BEFORE_CHANGE`로 저장하고 커밋한다. 그 뒤에 정책을 쓰므로, 쓴 결과를 모르게 돼도 되돌릴 사양이 남는다.
5. WAF가 이 정책으로 검사하는 것을 확인하고 요청 세트를 보내 기준을 잰다. 앞서 되돌린 정책이 아직 켜지지 않았으면 옛 정책으로 잰 기준이 되기 때문에 켜질 때까지 기다린다.
6. 세트의 WAF 로그가 다 모이면 3번을 다시 하고 정책을 쓴다. 기준이 없으면 나빠졌는지 알 수 없으므로, 다 모이지 않으면 정책을 바꾸지 않는다. 쓰기 직전에 무엇을 쓰려는지(적용 전 해시, 적용할 해시) 커밋한다.
7. 성공하면 `APPLIED`를 저장하고 `VERIFYING`으로 옮긴다.

자동으로 이어 갈 수 없으면 `MANUAL_REQUIRED`로 보낸다.

| 경우                                                                                  | 정책을 썼나 |
| ------------------------------------------------------------------------------------- | ----------- |
| 대상 자산을 다루는 어댑터가 없음, 바꿀 내용이 없음, 변경분을 정한 뒤 대상 자산이 바뀜 | 아니오      |
| 정책을 읽지 못함                                                                      | 아니오      |
| 바꾸기 전 정책이 5분 안에 켜진 것을 확인하지 못함                                     | 아니오      |
| 바꾸기 전에 보낸 세트의 WAF 로그가 `max-log-wait` 안에 다 오지 않음                   | 아니오      |
| 지금 정책에 적용할 수 없음(`NotApplicable`)                                           | 아니오      |
| `Conflict`. 다시 읽어 해시가 같으면 한 번 더 쓰고 또 충돌                             | 아니오      |
| 앞서 쓴 결과를 모르는데, 지금 정책이 적용 전과도 적용할 것과도 다름                   | 모른다      |
| 최대 시도(3번)를 다 쓰고도 작업이 끝나지 않음                                         | 사유에 적음 |

- 앞서 쓴 결과를 모르는 채 이어받은 시도는 정책을 읽지 못하거나, 적용할 수 없거나, 또 충돌해도 넘기지 않는다. 다음 시도가 지금 정책과 다시 대조한다.
- 쓰는 중 예외가 나면 바로 다시 쓰지도, 사람에게 넘기지도 않는다. 작업을 끝내지 않고 두면 lease가 지난 뒤 다음 시도가 지금 정책을 읽어 반영됐는지 가린다([작업 복구](job-recovery.md#의도-기록과-대조)).
- 정책을 쓰는 사이 사건이 다른 상태가 됐으면 사건은 건드리지 않고 `APPLIED`만 저장한다. 되돌리기도 같다(`ROLLED_BACK`).

## 반영 확인

| `verify` 결과             | 하는 일                                                                      |
| ------------------------- | ---------------------------------------------------------------------------- |
| `ACTIVE`                  | 요청 세트를 보내고, 감사 로그에 `POLICY_ACTIVE`를 남기고, 재검증으로 넘긴다  |
| `PENDING`, 예외           | 정책을 쓴 지 5분이 안 됐으면 5초 뒤에 다시 본다. 지났으면 `ROLLING_BACK`이다 |
| `CHANGED`(다른 쪽이 바꿈) | 건드리지 않고 `MANUAL_REQUIRED`로 보낸다                                     |

- 최대 대기 시간이 지나면 되돌린다. 거절된 정책을 ConfigMap에 남겨 두면 Pod가 재시작할 때 WAF와 앱이 함께 멈추기 때문이다([WAF 어댑터](waf-adapter.md)의 "한계").
- 5분은 kind에서 켜질 때까지 걸린 시간(한 번씩 재서 바꿀 때 약 34초, 71초, 15초, 56초, 되돌릴 때 약 88초와 58초. 원자료: [`kind-roundtrip.txt`](../../experiments/probe-coraza-policy-reload/results/kind-roundtrip.txt), [`kind-approval.txt`](../../experiments/probe-coraza-policy-reload/results/kind-approval.txt), [`kind-reverify.txt`](../../experiments/probe-coraza-policy-reload/results/kind-reverify.txt), [`kind-rollback.txt`](../../experiments/probe-coraza-policy-reload/results/kind-rollback.txt))보다 넉넉하게 잡은 값이다. AWS에서는 바꿀 때만 두 번 재서 약 15초와 10초였다([기록](../../experiments/probe-aws-waf-approval-loop/README.md)).
- 최대 대기 시간은 `APPLIED` 행의 `created_at`부터 DB 시계로 잰다. 최대 대기 시간이 지난 뒤에 켜진 것을 확인하면 되돌리지 않는다.
- `POLICY_ACTIVE`에는 "정책을 쓴 지 약 N초 뒤에 확인"을 적는다. 켜진 것을 본 때까지이고 요청 세트를 보낸 시간은 넣지 않는다. 쓴 때는 의도를 남긴 뒤(`policy_write_intent.created_at`), `APPLIED`를 남기기 전이라는 것만 안다. 초 단위로 다르면 "약 14~45초"처럼 범위로 적는다. 다른 시도가 이어받았으면 범위가 넓어진다.

## 재검증과 되돌리기

바꾸기 전과 켜진 뒤의 결과를 견준다. 판정 규칙은 [재검증](reverification.md)에 있다. 견준 뒤에 `verify`를 한 번 더 부른다. 그 사이 정책이 바뀌었으면 우리가 쓴 정책의 결과가 아니다. 사양의 해시로 보므로, 요청을 보내는 동안 바뀌었다가 그대로 돌아온 것은 알 수 없다.

| 결과                                  | 하는 일                                                                                                              |
| ------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| 다른 쪽이 정책을 바꿈(`CHANGED`)      | 건드리지 않고 `MANUAL_REQUIRED`로 보낸다                                                                             |
| 기준과 재검증의 요청 세트가 다름      | 정책을 그대로 두고 `MANUAL_REQUIRED`로 보낸다                                                                        |
| 되돌림                                | `ROLLING_BACK`으로 옮기고 되돌린다                                                                                   |
| 알 수 없음, 또는 `verify`가 `PENDING` | 세트를 보낸 지 `max-log-wait`이 안 됐으면 5초 뒤에 다시 본다. 지났으면 정책을 그대로 두고 `MANUAL_REQUIRED`로 보낸다 |
| 사람이 판단                           | 정책을 그대로 두고 `MANUAL_REQUIRED`로 보낸다                                                                        |
| 통과                                  | `RESOLVED`                                                                                                           |

- 로그가 오지 않은 것은 나빠졌다는 증거가 아니라서 되돌리지 않는다. 사유에 바꾼 정책이 그대로 있다고 적는다.
- 재검증에서 나빠져 되돌리면 `ROLLED_BACK`이다. 켜지지 않아 되돌리면 `MANUAL_REQUIRED`다. 켜지지 않은 원인을 사람이 봐야 한다.
- 지금 정책이 우리가 쓴 것과 다르면 되돌리지 않는다. 충돌하면 언제나 사람에게 넘긴다. WAF가 거절하면 처음 시도는 바로 넘기고, 앞서 쓴 결과를 모르는 채 이어받은 시도는 다음 시도에 맡긴다([작업 복구](job-recovery.md#의도-기록과-대조)).
- 되돌린 정책이 WAF에 켜졌는지는 그 사건에서 확인하지 않는다. `ROLLED_BACK`이 된 뒤에도 그때까지는 정상 요청이 계속 막힌다(kind에서 한 번 재서 약 58초). 같은 자산의 다음 대응이 기준을 재기 전에 확인한다.

## 설정

| 설정                                                  | 기본값           | 뜻                                                                                                                                     |
| ----------------------------------------------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `defenseloop.response.confirm-interval`               | 5초              | 반영과 WAF 로그를 다시 보는 간격                                                                                                       |
| `defenseloop.response.max-propagation-wait`           | 5분              | 바꾼 정책이 이 시간 안에 켜지지 않으면 되돌린다. 바꾸기 전 정책이 켜진 것을 이 시간 안에 확인하지 못하면 적용하지 않고 사람에게 넘긴다 |
| `defenseloop.response.max-log-wait`                   | 15분             | 세트를 보낸 뒤 이 시간이 지나도 WAF 로그가 다 오지 않으면 사람에게 넘긴다. 로그가 늦게 오는 AWS에 맞췄고 `kind` 프로필은 5분이다       |
| `defenseloop.response.max-retest-wait`                | 10분             | [네트워크 정책 대응](network-policy-response.md#설정)에서만 쓴다                                                                       |
| `defenseloop.response.busy-retry-interval`            | 30초             | 대상 자산이 사용 중일 때 다시 시도하는 간격                                                                                            |
| `defenseloop.response.lease`                          | 30초             | 워커가 죽으면 이 시간이 지난 뒤 다른 시도가 이어받는다. 처리하는 동안에는 1/3마다 늘린다. 1초 이상                                     |
| `defenseloop.response.poll-interval`                  | 1초              | 큐를 보는 간격                                                                                                                         |
| `defenseloop.response.max-rule-changes`               | 10               | 대응안 하나가 바꿀 수 있는 규칙 수. 넘으면 사람에게 넘긴다                                                                             |
| `defenseloop.response.normal-request-rules.<자산 ID>` | 없음             | 그 WAF에서 정상 요청에 걸린 규칙 파일. 어댑터가 있는데 없으면 시작하지 않는다                                                          |
| `defenseloop.response.request-set`                    | 빌드에 넣은 세트 | 재검증에 보내는 세트의 `manifest.json`                                                                                                 |
| `defenseloop.execution.coraza.*`                      | 없음             | Coraza 연결. 없으면 어댑터를 만들지 않는다                                                                                             |
| `defenseloop.execution.aws-waf.*`                     | 없음             | AWS WAF 연결([WAF 어댑터](waf-adapter.md)). `aws` 프로필이 넣는다. 정상 요청 규칙 파일이 없으면 앱이 시작하지 않는다                   |
| `defenseloop.waflog.coraza.*`                         | 없음             | Coraza 로그를 읽는 연결. 어댑터가 있는데 없으면 시작하지 않는다                                                                        |
| `defenseloop.waflog.account.*`                        | 없음             | 토큰의 [계정 번호를 해시하는 키와 번호가 있는 자리](account-access-incident.md). WAF 로그를 읽는데 없으면 시작하지 않는다              |
| `defenseloop.waflog.aws-waf.*`                        | 없음             | AWS WAF 로그를 읽는 연결([WAF 로그 수집](waf-log-ingest.md)). 어댑터가 있는데 없으면 시작하지 않는다                                   |

어댑터가 하나도 없으면 워커는 작업을 가져가지 않는다. 검증을 통과한 사건은 `PROPOSED`에, 작업은 `READY`에 머문다. `local` 프로필에는 어댑터 설정이 없다. `just control-plane-run`은 메모리 안의 흉내 WAF를 붙여 띄운다.

## 로컬에서 보기

`just control-plane-run`이면 정책이 메모리에서만 바뀐다. 정책을 바꾸는 코드는 실제와 같고, 바꾼 정책은 바로 켜진 것으로 친다. 재검증 요청에는 [실험](../../experiments/probe-coraza-policy-reload/README.md)에서 실제 Coraza로 잰 규칙이 걸린다.

실제 WAF로 보려면 `just local-up`으로 kind를 띄운 뒤 `just control-plane-run-kind`를 돌린다. 승인하면 Coraza 정책이 실제로 바뀐다. "검색 API에 SQL 인젝션 시도 반복" 사건을 승인하면 942190, 942270, 942360이 차단으로 올라가고, 재검증까지 끝나면 사건이 `RESOLVED`가 된다. 한 번 돌렸을 때 승인하고 약 24초 뒤에 끝났다([기록](../../experiments/probe-coraza-policy-reload/results/kind-reverify.txt)). 아래 요청은 승인 전에는 앱까지 가고(500), 정책이 켜진 뒤에는 WAF가 막는다(403).

```sh
curl -s -o /dev/null -w "%{http_code}\n" "http://localhost:18090/rest/products/search?q=%27%29%29%20UNION%20SELECT%20id%2Cemail%2Cpassword%2Crole%2CdeluxeToken%2ClastLoginIp%2CprofileImage%2CtotpSecret%2CisActive%20FROM%20Users--"
```

주소는 `localhost`로 쓴다. IP로 부르면 모든 요청이 `920350`에도 걸린다([WAF 로그로 사건 만들기](waf-incident.md#한계)).

다 봤으면 `just local-policy-reset`으로 정책을 처음 상태로 되돌린다. 되돌리지 않고 다시 띄우면 이 사건은 "지금 정책에 사건의 요청을 막는 규칙이 이미 있음"으로 사람에게 넘어가 승인할 수 없다.

AWS WAF로 보는 것은 미니 스택을 띄운 회차에서만 한다([회차 진행](../../infra/terraform/mini-stack/README.md)).

## 한계

- 프로세스가 중간에 죽거나 예상하지 못한 예외가 나면 lease(30초)가 지날 때까지 사건은 그때 상태로 멈춰 있다. `APPLYING`·`VERIFYING`·`ROLLING_BACK`이면 그동안 대상 자산도 잠긴 채다. 이어받기의 한계는 [작업 복구](job-recovery.md#한계)에 있다.
- 정책을 쓰는 사이 사건이 다른 상태가 되면 바뀐 정책은 그대로 남는다. 저장한 `APPLIED`를 보고 사람이 되돌려야 한다. 사람이 중단하는 기능은 아직 없어서, 지금은 lease보다 오래 멈춘 시도를 다른 워커가 이어받아 사건을 옮긴 경우에만 생긴다.
- 최대 대기 시간이 지난 뒤의 첫 확인이 연결 오류로 실패하면, 실제로는 켜져 있어도 되돌린다. 앱이 5분 넘게 멈췄다 다시 떴을 때 생길 수 있다.
- 대상 자산이 사용 중이면 다음 사건은 30초마다 다시 시도하고, 그때마다 `job`에 행이 하나 는다. 기준 재기, 반영, 재검증이 끝날 때까지 자산을 잡고 있다. 기본값의 최대 대기 시간을 모두 채우면 약 40분이다(반영 5분과 로그 15분을 두 번씩).
- `POLICY_ACTIVE`는 상태가 바뀌는 기록이 아니라서 콘솔에 실시간으로 보내지 않는다. 화면을 다시 읽거나 재검증이 끝나 상태가 바뀌면 보인다.
- 기준을 재는 동안 사건은 `APPLYING`이다. 콘솔에는 적용 중으로만 보이고, 기준을 재는 중인지 정책을 쓰는 중인지는 나오지 않는다.
- `just control-plane-run-kind`는 실행기 토큰과 로그를 읽는 토큰을 띄울 때 한 번 받는다. 8시간 뒤 끝나면 다시 띄워야 한다. [역할별로 kind에 띄우면](process-roles.md#kind에-띄우기) Pod의 토큰 파일을 다시 읽으므로 끝나지 않는다.

## 아직 하지 않은 것

- 재검증에서 응답 시간과 오류율 보기([재검증](reverification.md)의 "아직 하지 않은 것").
- 사람이 요청하는 롤백(`RESOLVED → ROLLING_BACK`).
