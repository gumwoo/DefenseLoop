# 분석 결과 수신과 승인

모델이 쓴 분석 결과를 받아 저장하고, 검증하고, 사람이 승인하거나 반려하기까지의 규칙이다. 사건 상태는 [상태 머신](incident-state-machine.md), 검증 규칙은 [결정적 검증기](plan-validation.md)가 기준이다.

- 구현
  - 받기: `analysis` 모듈의 [`AnalysisIntake`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/analysis/AnalysisIntake.java)
  - 승인·반려: `incident` 모듈의 [`ResponsePlans`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/ResponsePlans.java)와 [`ResponsePlanController`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/ResponsePlanController.java)
  - 테이블: [`V4__analysis_result.sql`](../../services/control-plane/src/main/resources/db/migration/V4__analysis_result.sql)
- 지금 `AnalysisIntake`를 부르는 것은 테스트와 로컬 샘플([`LocalSamples`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/LocalSamples.java), `just control-plane-run`으로 띄울 때)뿐이다. 에이전트 연결은 4단계 이후다.
- 승인자가 보는 화면과 조회 API는 [콘솔](console.md)에 있다.

## 분석 결과 받기

`AnalysisIntake.receive(incidentId, raw)`는 다음을 한 트랜잭션에서 한다.

1. 사건 행을 `FOR UPDATE`로 잠근다. 상태가 `TRIAGED`가 아니면 아무것도 저장하지 않고 끝낸다(`STALE`).
2. 잠근 뒤에 읽은 근거·자산·대상으로 검증한다(READ COMMITTED 전제). 호출한 쪽이 REPEATABLE READ 이상이면 그 트랜잭션이 첫 문장을 실행할 때의 근거와 자산으로 검증하게 되므로, 그렇게 부르지 않는다.
3. 원문을 `analysis_result`에 저장하고, 사건의 `analysis_result_id`가 이 결과를 가리키게 한다.
4. 사건을 옮긴다.

| 검증 결과                                                      | 전이                                          |
| -------------------------------------------------------------- | --------------------------------------------- |
| 통과                                                           | `TRIAGED → PROPOSED → VALIDATED`              |
| `SCHEMA_INVALID`, `MANUAL_REQUIRED_SELECTED`, `TARGET_MISSING` | `TRIAGED → MANUAL_REQUIRED` (대응안이 아니다) |
| 그 밖의 거절                                                   | `TRIAGED → PROPOSED → MANUAL_REQUIRED`        |

- 저장·검증·전이를 나누지 않는 이유는 `IncidentTransitions`가 사건 ID와 현재 상태만 비교하기 때문이다. 나누면 검증하는 사이 사건이 다시 분석돼 `PROPOSED`가 됐을 때, 검증하지 않은 분석 결과가 `VALIDATED`가 된다. 검증은 외부 호출이 없는 계산이라 행을 잠근 채 해도 된다.
- 그래서 `PROPOSED`에 머무는 사건은 이 경로에서 생기지 않고, 검증 작업을 따로 등록하지도 않는다.
- 호출한 쪽에 트랜잭션이 있으면 거기에 참여한다. 분석 워커를 만들 때 `JobQueue.succeed`와 묶을 수 있다([작업 큐](job-queue.md)의 "완료와 펜싱"). 같은 트랜잭션에서 근거를 먼저 붙이고 부르지는 않는다. 그런 호출 둘이 겹치면 교착이 난다(PostgreSQL이 하나를 끊는다).
- 감사 로그의 사유에는 규칙 코드와 위치만 쓴다. 10개까지만 쓰고 나머지는 개수로 적는다. 대응안이 아닌 이유(위 표의 둘째 줄)는 맨 앞에 쓴다.

### 저장하는 것

- 받은 것은 계약에 맞지 않아도 저장한다. 모델이 무엇을 잘못 썼는지 볼 수 있어야 한다. 고치거나 지울 수 없다(트리거가 막는다).
- 형식은 `TEXT`다. JSONB는 같은 키 가운데 뒤의 값만 남기고, `\u0000`이 든 값은 저장에 실패한다.
- PostgreSQL이 받지 못하는 글자는 검증하기 전에 바꾼다. NUL 문자는 U+FFFD로, 짝이 없는 surrogate는 `?`로 바꾼다. 그래서 검증한 글자와 저장한 글자가 늘 같다. 이런 글자가 든 결과만 받은 원문과 다르다.
- `target_asset_id`는 검증할 때의 대상 자산이다. 사건의 대상이 그 뒤에 바뀌면 승인을 거절하는 데 쓰고, 무엇을 승인했는지도 여기에 남는다.

## 승인과 반려

| 요청                                    | 전이                          | 감사 로그에 더 남는 기록          |
| --------------------------------------- | ----------------------------- | --------------------------------- |
| `POST /api/response-plans/{id}/approve` | `VALIDATED → APPROVED`        | `PLAN_APPROVED` (대상: 대응안 ID) |
| `POST /api/response-plans/{id}/reject`  | `VALIDATED → MANUAL_REQUIRED` | `PLAN_REJECTED` (대상: 대응안 ID) |

- `{id}`는 사건이 아니라 대응안의 ID이고, `analysis_result.id`와 같다. 승인자가 화면을 보는 사이 사건이 다시 분석되면 새 대응안의 ID가 달라지므로, 옛 화면에서 누른 승인은 거절된다.
- 본문은 `{"reason": "..."}`다. 승인도 사유가 있어야 한다. 1000자까지다.
- 응답
  - 204: 옮겼다.
  - 400: 사유가 없거나, ID나 본문의 형식이 틀렸다.
  - 401: 로그인하지 않았다.
  - 403: CSRF 토큰이 없거나, `SECURITY_OPERATOR`가 아니거나, 콘솔 주소가 아닌 이름으로 왔다(아래).
  - 404: 이 대응안을 쓰는 사건이 없다. 없는 ID이거나 다른 대응안으로 바뀌었다.
  - 409: 지금은 결정할 수 없다. 이미 결정했거나, 검증을 통과하지 못했거나, 검증한 뒤 사건의 `target_asset_id`가 바뀌었다. 같은 요청을 이어서 두 번 보내면 두 번째는 409다.
    - 대상이 바뀐 경우에도 반려는 된다. 반려한 뒤 재분석해야 새 대상으로 승인할 수 있다.
- 승인할 때 다시 보는 것은 대응안 ID, 사건 상태, `target_asset_id`다. 검증한 뒤 그 자산의 종류(`asset.kind`)나 근거가 바뀐 것은 보지 않는다. 지금 이 둘을 바꾸는 코드는 없다.
- 사건 행을 잠그고 확인한다. 잠금을 기다리는 사이 대응안이 바뀌면 PostgreSQL이 조건을 다시 확인해 그 행을 뺀다(READ COMMITTED 전제).
- 전이 기록의 대상은 사건이라 어느 대응안이었는지 남지 않는다. 그래서 대응안을 대상으로 한 기록을 같은 트랜잭션에서 하나 더 남긴다.
- 승인하면 같은 트랜잭션에서 적용 작업을 등록한다. 등록이 실패하면 승인도 롤백된다. 그 뒤는 [적용 워커](response-worker.md)가 맡는다.

### 누가 부를 수 있나

로그인한 `SECURITY_OPERATOR`만 부를 수 있다. 규칙은 [콘솔 로그인과 접근 규칙](console-login.md)에 있다.

- 감사 로그의 `actor`는 로그인한 계정이다(`user:<계정 ID>`). 요청 본문에서 받지 않는다.
- CSRF 토큰이 없으면 403이다. JSON 본문만 받고, 다른 출처를 허락하는 CORS 설정은 없다.
- 대상 자산별 권한(기획서 10절)은 보지 않는다.

## 허용 템플릿

- `defenseloop.validation.templates`에서 읽는다. 기본 설정에는 없고, 없으면 모든 대응이 `TEMPLATE_NOT_ALLOWED`로 거절된다.
- `local` 프로필에는 승인까지 가는지 확인하려고 `waf-block-path-v1`(대상: `WAF_WEB_ACL`) 하나를 뒀다. 실제로 쓸 템플릿은 `waf-rule-block-v1`과 `waf-rule-count-v1`로 정했고, 어느 규칙을 바꿀지 계산하는 코드와 함께 `policies/`에 목록을 만든다([WAF 어댑터](waf-adapter.md)). `kind` 프로필(`just control-plane-run-kind`)에는 실제로 적용되는 시연 사건을 위해 `waf-rule-block-v1`을 더했다.

## 아직 하지 않은 것

- 재분석 요청(`MANUAL_REQUIRED → TRIAGED`)과 사람이 닫기(`MANUAL_REQUIRED → RESOLVED`) API.
- 대상 자산을 정하는 방법. 지금은 사건을 넣는 쪽이 `incident.target_asset_id`를 채운다. 비어 있으면 `MANUAL_REQUIRED`로 간다.
- `APPLYING → PROPOSED`로 돌아온 사건의 재검증. `AnalysisIntake`는 `TRIAGED`에서만 받는다. 바꿀 규칙을 계산하는 코드와 함께 만든다. 그 전에는 적용 워커가 `MANUAL_REQUIRED`로 보낸다.
  - 이때 대응안 ID를 새로 줘야 한다. 같은 분석 결과를 새 행으로 복사하고 `analysis_result_id`를 옮기면 된다. ID를 그대로 쓰면 첫 승인 전에 열어 둔 화면의 요청이 다시 통과해, 바뀐 사양을 보지 않은 승인이 된다.
- `incident.risk_level`을 채우지 않는다. 콘솔은 읽을 때 대응안 원문에서 `riskLevel`을 꺼내 보여 준다([콘솔](console.md)의 "조회 API"). 칼럼을 쓸 곳(정렬, 검색)이 생기면 그때 옮긴다.
