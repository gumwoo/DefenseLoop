# 분석 결과 수신과 승인

분석 결과를 받아 저장하고, 검증하고, 사람이 승인하거나 반려하거나 사건을 닫기까지의 규칙이다. 사건 상태는 [상태 머신](incident-state-machine.md), 검증 규칙은 [결정적 검증기](plan-validation.md)가 기준이다.

- 구현
  - 받기: `analysis` 모듈의 [`AnalysisIntake`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/analysis/AnalysisIntake.java)
  - 승인·반려: `incident` 모듈의 [`ResponsePlans`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/ResponsePlans.java)와 [`ResponsePlanController`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/ResponsePlanController.java)
  - 사람이 닫기: `incident` 모듈의 [`IncidentController`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentController.java)와 [`IncidentTransitions`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentTransitions.java)
  - 테이블: [`V4__analysis_result.sql`](../../services/control-plane/src/main/resources/db/migration/V4__analysis_result.sql). 누가 답했는지는 [`V11__analysis_result_analyzer.sql`](../../services/control-plane/src/main/resources/db/migration/V11__analysis_result_analyzer.sql)
- `AnalysisIntake`를 부르는 것은 [분석 에이전트의 워커](analysis-agent.md#control-plane과-잇기), [규칙으로 하는 분석](rule-analysis.md), 테스트, 로컬 샘플([`LocalSamples`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/LocalSamples.java), `just control-plane-run`으로 띄울 때)이다. 규칙으로 만든 답도 모델의 답과 똑같이 검증한다.
- 승인자가 보는 화면과 조회 API는 [콘솔](console.md)에 있다.

## 분석 결과 받기

`AnalysisIntake.receive(incidentId, raw)`는 다음을 한 트랜잭션에서 한다.

1. 사건 행을 `FOR UPDATE`로 잠근다. 상태가 `TRIAGED`가 아니면 아무것도 저장하지 않고 끝낸다(`STALE`).
2. 잠근 뒤에 읽은 근거·자산·대상으로 검증한다(READ COMMITTED 전제). 호출한 쪽이 REPEATABLE READ 이상이면 그 트랜잭션이 첫 문장을 실행할 때의 근거와 자산으로 검증하게 되므로, 그렇게 부르지 않는다.
3. 원문을 `analysis_result`에 저장하고, 사건의 `analysis_result_id`가 이 결과를 가리키게 한다.
4. 사건을 옮긴다.

| 검증 결과                                                                            | 전이                                                     |
| ------------------------------------------------------------------------------------ | -------------------------------------------------------- |
| 통과                                                                                 | `TRIAGED → PROPOSED`. 바꿀 규칙을 정하는 작업을 등록한다 |
| `SCHEMA_INVALID`, `MANUAL_REQUIRED_SELECTED`, `NO_ACTION_SELECTED`, `TARGET_MISSING` | `TRIAGED → MANUAL_REQUIRED` (대응안이 아니다)            |
| 그 밖의 거절                                                                         | `TRIAGED → PROPOSED → MANUAL_REQUIRED`                   |

- 저장·검증·전이를 나누지 않는 이유는 `IncidentTransitions`가 사건 ID와 현재 상태만 비교하기 때문이다. 나누면 검증하는 사이 사건이 다시 분석돼 `PROPOSED`가 됐을 때, 검증하지 않은 분석 결과가 다음 단계로 간다. 검증은 외부 호출이 없는 계산이라 행을 잠근 채 해도 된다.
- 검증을 통과한 사건은 `PROPOSED`에서 바꿀 규칙이 정해지기를 기다린다. 정해지면 `VALIDATED`가 되고, 바꿀 규칙이 없으면 `MANUAL_REQUIRED`로 간다([바꿀 규칙 정하기](rule-planning.md)). WAF 정책을 읽어야 해서 이 트랜잭션에서 함께 하지 않는다. 작업 등록은 이 트랜잭션에 들어 있어, 등록이 실패하면 대응안 저장도 롤백된다.
- 호출한 쪽에 트랜잭션이 있으면 거기에 참여한다. 분석 에이전트의 워커는 `JobQueue.succeed`와 묶는다([작업 큐](job-queue.md)의 "완료와 펜싱"). 같은 트랜잭션에서 근거를 먼저 붙이려면 사건 행을 `FOR UPDATE`로 잠근 뒤에 붙인다. 잠그지 않고 붙이면 그런 호출 둘이 겹칠 때 교착이 난다(PostgreSQL이 하나를 끊는다).
- 대응이 필요 없다는 답(`NO_ACTION`)도 사건을 닫지 않고 사람에게 보낸다. 모델이 놓친 공격을 "막은 공격"으로 잘못 읽으면, 바로 닫을 때 아무도 보지 못하기 때문이다. 이유는 [ADR-007](../adr/ADR-007-no-action-closed-by-a-person.md)에 있다.
- 검증을 통과했다는 기록은 따로 남기지 않는다. `system:validator`의 기록은 거절뿐이다. 바꿀 규칙은 통과한 대응안에만 정하므로, `PROPOSED → VALIDATED` 기록이 있으면 통과한 것이다.
- 감사 로그의 사유에는 규칙 코드와 위치만 쓴다. 10개까지만 쓰고 나머지는 개수로 적는다. 대응안이 아닌 이유(위 표의 둘째 줄)는 맨 앞에 쓴다. 규칙으로 하는 분석이 사람에게 넘긴 것이면 코드 대신 넘긴 이유를 한국어로 쓴다. 에이전트가 답하지 못해 규칙으로 분석했으면 그 이유를 맨 뒤에 붙인다.

### 저장하는 것

- 받은 것은 계약에 맞지 않아도 저장한다. 모델이 무엇을 잘못 썼는지 볼 수 있어야 한다. 고치거나 지울 수 없다(트리거가 막는다).
- 모델이 쓴 것인지 규칙으로 만든 것인지 `analyzer`에 남긴다([규칙으로 하는 분석](rule-analysis.md#누가-답했는지)).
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
  - 409: 지금은 결정할 수 없다. 이미 결정했거나, 검증을 통과하지 못했거나, 바꿀 규칙이 아직 정해지지 않았거나, 검증한 뒤 사건의 `target_asset_id`가 바뀌었다. 같은 요청을 이어서 두 번 보내면 두 번째는 409다.
    - 대상이 바뀐 경우에도 반려는 된다. 반려한 뒤 재분석해야 새 대상으로 승인할 수 있다.
- 승인하는 사람은 어느 규칙이 어떻게 바뀌는지 보고 결정한다([콘솔](console.md)). 그 값은 대응안 ID에 묶여 있고 고칠 수 없다. 다시 정하면 대응안 ID가 달라진다.
- 승인할 때 다시 보는 것은 대응안 ID, 사건 상태, `target_asset_id`다. 검증한 뒤 그 자산의 종류(`asset.kind`)나 근거가 바뀐 것은 보지 않는다. 지금 이 둘을 바꾸는 코드는 없다.
- 사건 행을 잠그고 확인한다. 잠금을 기다리는 사이 대응안이 바뀌면 PostgreSQL이 조건을 다시 확인해 그 행을 뺀다(READ COMMITTED 전제).
- 전이 기록의 대상은 사건이라 어느 대응안이었는지 남지 않는다. 그래서 대응안을 대상으로 한 기록을 같은 트랜잭션에서 하나 더 남긴다.
- 승인하면 같은 트랜잭션에서 적용 작업을 등록한다. 등록이 실패하면 승인도 롤백된다. 그 뒤는 [적용 워커](response-worker.md)가 맡는다.

### 누가 부를 수 있나

로그인한 `SECURITY_OPERATOR`만 부를 수 있다. 규칙은 [콘솔 로그인과 접근 규칙](console-login.md)에 있다.

- 감사 로그의 `actor`는 로그인한 계정이다(`user:<계정 ID>`). 요청 본문에서 받지 않는다.
- CSRF 토큰이 없으면 403이다. JSON 본문만 받고, 다른 출처를 허락하는 CORS 설정은 없다.
- 대상 자산별 권한(기획서 10절)은 보지 않는다.

## 사람이 닫기

사람이 처리를 끝낸 사건은 `POST /api/incidents/{id}/close`로 닫는다. `MANUAL_REQUIRED → RESOLVED`로 옮기고, 부를 수 있는 역할과 본문(`{"reason": "..."}`)은 승인·반려와 같다.

- 사유는 전이 기록에 남는다. 승인·반려처럼 대응안을 대상으로 한 기록을 더 남기지 않는다. 대응안이 아니라 사건에 대한 결정이고, 대응안이 없는 사건도 닫기 때문이다.
- `MANUAL_REQUIRED`로 온 이유는 가리지 않는다. 모델이 대응 없음을 고른 사건, 검증에서 거절한 사건, 적용하다 멈춘 사건을 모두 같은 방법으로 닫는다. WAF 정책은 건드리지 않는다.
- 응답은 승인·반려와 같되 다음이 다르다.
  - 404: 없는 사건이다.
  - 409: `MANUAL_REQUIRED`가 아니다. 이미 닫았거나 아직 처리가 진행 중이다. 둘이 함께 닫으면 하나만 204다.
- WAF 로그로 만든 사건을 닫으면, 그 뒤에 온 같은 묶음의 요청은 새 사건이 된다([WAF 로그로 사건 만들기](waf-incident.md)의 5번). 공격이 이어지고 있으면 닫아도 다시 목록에 나온다. 다만 "여러 경로" 사건이 열려 있으면 새로 나오지 않고 그 사건에 수만 더해질 수 있다(같은 문서의 6번).
- 닫은 사건을 다시 여는 방법은 없다.

## 허용 템플릿

- 목록은 [`policies/response-templates.yaml`](../../policies/response-templates.yaml)에 있다. 빌드할 때 클래스패스에 넣고 모든 프로필이 `defenseloop.validation.templates`로 읽는다.
- 지금은 `waf-rule-block-v1`과 `waf-rule-count-v1` 둘이고, 대상은 `WAF_WEB_ACL`이다([WAF 어댑터](waf-adapter.md)). 목록에 있는 템플릿마다 바꿀 규칙을 정하는 방법이 있는지 테스트가 본다.

## 아직 하지 않은 것

- 닫기 전에 볼 정보. 콘솔은 근거 ID만 보여 준다. 근거의 내용도, 근거를 붙인 뒤 같은 사건에 더 들어온 요청 수도 볼 수 없다. [대량 조회 사건](lookup-incident.md)만 IP마다 지금까지의 요청 수를 보여 준다. 사람은 WAF 로그(연결 시험으로 만든 사건이면 DB의 시험 결과)를 따로 확인해야 하고, 더 들어온 요청이 있는지 모른 채 닫을 수 있다.
- 재분석 요청(`MANUAL_REQUIRED → TRIAGED`) API. 만들 때 닫기 요청도 함께 고친다. 지금은 사건 ID만 받으므로, 화면을 보는 사이 재분석을 거쳐 다시 `MANUAL_REQUIRED`가 된 사건을 옛 화면에서 닫을 수 있게 된다. 지금은 `MANUAL_REQUIRED`에서 나가는 길이 닫기뿐이라 생기지 않는다.
- 대상 자산을 정하는 방법. 지금은 사건을 넣는 쪽이 `incident.target_asset_id`를 채운다. [WAF 로그로 만든 사건](waf-incident.md)은 설정에 적은 WAF다. 비어 있으면 `MANUAL_REQUIRED`로 간다.
- `incident.risk_level`을 채우지 않는다. 콘솔은 읽을 때 대응안 원문에서 `riskLevel`을 꺼내 보여 준다([콘솔](console.md)의 "조회 API"). 칼럼을 쓸 곳(정렬, 검색)이 생기면 그때 옮긴다.
