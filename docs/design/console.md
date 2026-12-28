# 콘솔

보안 운영자가 사건을 보고 대응안을 승인하거나 반려하고, 수동 조치가 끝난 사건을 닫는 화면의 규칙이다. 서버 런타임을 두지 않는 이유는 기술선택 근거 4-2절, 로그인과 접근 규칙은 [콘솔 로그인과 접근 규칙](console-login.md), 실시간 갱신은 [사건 이벤트 스트림](incident-events.md)이 기준이다.

- 구현
  - 화면: [`apps/console`](../../apps/console)(Next.js 정적 export). 화면 컴포넌트는 `app/_components/`에 있고, 화면이 아닌 코드(API 호출, 이벤트 스트림, 표시 이름)는 `src/`에 있다.
  - 조회 API: `incident` 모듈의 [`IncidentController`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentController.java), [`IncidentQueries`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentQueries.java), [`IncidentViews`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentViews.java)
  - 로컬 샘플: [`LocalSamples`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/LocalSamples.java)(테스트 소스. `just control-plane-run`으로 띄울 때만 들어간다)

## 띄우기

1. `just console-build`로 `apps/console/out/`을 만든다.
2. `just control-plane-run`으로 띄우고 `http://127.0.0.2:8080/`을 연다. 계정 준비는 [콘솔 로그인과 접근 규칙](console-login.md)의 "계정"에 있다.

- `local` 프로필은 `out/`을 API와 같은 주소에서 내준다(`spring.web.resources.static-locations`). 세션 쿠키와 CSRF 토큰이 같은 출처를 전제로 하기 때문이다. 로그인 없이 열리는 정적 경로는 [콘솔 로그인과 접근 규칙](console-login.md)의 "정적 파일"에 있다.
- `just control-plane-run`으로 띄우면 사건 9개를 넣는다(`TestControlPlaneApplication`이 `LocalSamples`를 함께 띄운다). 분석 대상으로 옮기는 전이는 `system:local-samples`, 분석 결과 수신, 검증 거절, 바꿀 규칙 계산은 실제 경로대로 `system:analysis`, `system:validator`, `system:response`로 감사 로그에 남는다.
- WAF는 메모리 안의 흉내다. 승인하면 재검증까지 돌아 해결됨이 되지만 실제 WAF는 바뀌지 않는다. 그 전에 승인해 둔 다른 사건은 앞 사건이 정책을 바꿨으므로 바꿀 규칙을 다시 정해 승인 대기로 돌아온다. 한 번 더 승인해야 적용된다. 대상 자산 이름에 "메모리 흉내"라고 적혀 있다. 실제 WAF로 보는 방법은 [적용 워커](response-worker.md)의 "로컬에서 보기"에 있다.

| 사건                             | 상태                                            |
| -------------------------------- | ----------------------------------------------- |
| 검색 API SQL 인젝션, 관리자 경로 | 승인 대기                                       |
| 로그인 API SQL 인젝션            | 수동 조치 필요(걸린 규칙이 정상 요청에도 걸림)  |
| 로그인 실패 급증                 | 수동 조치 필요(모델이 `MANUAL_REQUIRED`를 고름) |
| 검색 API 스크립트 삽입           | 수동 조치 필요(모델이 `NO_ACTION`을 고름)       |
| 쿠폰 파라미터 변조               | 수동 조치 필요(허용 목록에 없는 템플릿)         |
| XML 외부 엔티티                  | 수동 조치 필요(계약 형식이 아닌 원문)           |
| FTP 경로 탐색                    | 탐지됨(분석 전)                                 |
| 리뷰 수정 NoSQL 주입             | 탐지됨으로 시작해 1분 뒤 승인 대기로 간다       |

- 마지막 사건은 띄운 뒤 화면이 이벤트로 바뀌는지 보려고 늦게 분석 결과를 받는다.

## 조회 API

| 요청                      | 응답                                                                                             |
| ------------------------- | ------------------------------------------------------------------------------------------------ |
| `GET /api/incidents`      | 상태가 바뀐 시각이 최근인 순으로 200건까지. 더 있으면 `truncated: true`                          |
| `GET /api/incidents/{id}` | 사건, 탐지 자산(`source`)과 대상 자산(`target`), 지금 대응안(원문 포함), 기록. 없는 사건이면 404 |

- 두 역할 모두 부를 수 있다(`/api/**`의 GET).
- 한 요청의 여러 쿼리(사건, 대응안 목록, 감사 기록)는 REPEATABLE READ 트랜잭션 하나에서 읽어 같은 시점을 본다. 읽기만 하므로 트랜잭션 ID를 받지 않아 SSE의 경계를 붙잡지 않는다.
- 기록은 사건의 전이와, 이 사건이 받은 모든 대응안의 승인·반려 기록, 적용한 정책이 켜진 것을 확인한 기록(`POLICY_ACTIVE`)을 감사 로그의 행 ID 순으로 합친 것이다.
- 위험도는 `incident.risk_level` 칼럼이 아니라, 읽을 때 지금 대응안의 원문에서 꺼낸다. 칼럼은 채우는 코드가 없어 쓰지 않는다.
- 승인하면 바뀔 규칙(`change`)은 `policy_change`에서 읽는다. 아직 정하지 않았거나 바꿀 규칙이 없으면 빠진다. 네트워크 정책을 고치는 대응안이면 대신 바꾸기 전후의 출발지(`networkChange`)가 있고, `network_policy_change`에서 읽는다.
- 대응안 원문이 계약(JSON Schema)을 통과하지 못하면 구조(`analysis`)를 비우고 원문만 준다(`PlanValidator.parse`). 콘솔은 이때 원문만 보여 준다.

## 화면

- 한 페이지다. 고른 사건은 주소의 `?incident=<id>`에 둔다. 정적 export는 `/incidents/[id]` 같은 동적 경로를 빌드할 때 모두 만들어야 해서(`generateStaticParams` 없이는 빌드가 실패한다. Next.js 16.5.3 빌드 코드에서 확인), 실행 중에 생긴 사건 ID를 경로로 쓸 수 없다. 없는 사건(404)이나 사건 ID 형식이 아닌 값(400)이면 "사건을 찾을 수 없습니다"를 보인다.
- 처음 화면은 사건 표다. 행을 누르면 그 사건의 상세만 보인다. 표와 상세를 나란히 두지 않는다. 한 건을 끝까지 읽고 승인하는 화면이라 그렇다. Cloudscape는 나란히 두는 배치(split view)를 여러 건을 훑거나 비교할 때 쓰고 상세 페이지를 대신하게 하지 말라고 한다([Split view](https://cloudscape.design/patterns/resource-management/view/split-view/), 2026-12-23 확인).
  - 표의 칸은 상태, 사건, 대상 자산, 위험도, 상태 바뀐 시각이다. 폭이 959px 이하면 행마다 제목을 첫 줄에, 나머지를 둘째 줄에 쌓는다.
  - 사건 제목은 링크라서 새 탭으로도 열린다. 행의 다른 곳을 눌러도 같은 상세로 간다.
  - 목록으로 돌아오면 조건과 스크롤 위치를 되돌리고, 마지막에 본 사건에 초점을 둔다. 승인해서 그 사건이 조건에서 벗어났으면 본문에 초점을 둔다. 이전·다음으로 멀리 갔거나 승인으로 순서가 바뀌어 그 행이 화면 밖이면, 보일 만큼만 화면을 움직인다. 새로 고치면 조건 없이 시작한다.
- 제목 옆에 승인 대기와 수동 조치 필요 건수를 적는다. 이 콘솔에서 사람이 할 일이 이 둘이라 조건과 상관없이 보여 주고, 목록을 읽지 못하면 낡은 건수라서 숨긴다. 그 아래에 검색과 조건을 한 줄로, 그 아래에 표를 둔다.
  - 검색은 사건 제목, 대상 자산 이름, 사건 ID에서 찾는다. 대소문자를 가리지 않고, 띄어 쓴 낱말이 모두 있어야 한다. 입력하는 대로 바로 거른다.
  - 선택상자는 상태, 위험도, 상태 바뀐 시각(최근 1시간, 24시간, 7일, 30일) 셋이다. 대상 자산은 검색으로 찾는다. Cloudscape는 이런 선택 필터를 두 개보다 많이 쓰지 않기를 권하지만([Collection select filter](https://cloudscape.design/components/collection-select-filter/?tabId=usage), 2026-12-23 확인), Microsoft Sentinel의 사건 목록도 상태, 위험도, 기간을 함께 둔다.
  - 상태는 처리 필요(승인 대기와 수동 조치 필요), 승인 대기(`VALIDATED`), 수동 조치 필요(`MANUAL_REQUIRED`), 진행 중, 끝남(`RESOLVED`, `ROLLED_BACK`)에서 고른다. 처음에는 상태마다 건수가 붙은 탭으로 뒀다가 검색과 조건을 넣으면서 없앴다. 목록을 거르는 장치가 세 겹이 되고, 두 상태를 함께 볼 수 없었다. PagerDuty도 상태 탭을 여러 개를 고르는 상태 필터로 바꿨다([Navigate the Incidents Page](https://docs.pagerduty.com/incident-management/incidents/navigate-incidents-page), 2026-12-23 확인).
  - 조건을 걸면 "71건 중 4건"과 초기화 버튼이 표 위에 나온다. 걸어 둔 채 잊으면 새 사건을 놓칠 수 있어서다. 표를 내리면 이 줄은 보이지 않는다.
  - 거르는 일은 브라우저가 읽어 온 목록 안에서 한다. 서버에 검색 요청을 보내지 않는다.
- 상세 위의 이동 막대에 사건 목록, 승인 대기 건수, 이전·다음이 있다. 상세를 보는 동안에는 목록이 보이지 않으므로 승인 대기 건수를 여기에 둔다. 새 사건이 들어오면 건수가 바뀌고, 누르면 다른 조건을 비우고 승인 대기만 고른 목록으로 간다. 이 건수는 조건과 상관없이 센다. 목록을 읽지 못하면 낡은 건수 대신 불러오지 못했다고 알린다. 폭 960px 이상에서는 상세를 내려도 막대가 위에 붙어 있다.
  - 이전·다음은 사건을 연 순간 표에 보이던 순서를 따른다. 목록은 상태가 바뀐 시각 순이라, 승인하면 그 사건이 맨 위로 가거나 조건에서 벗어난다. 지금 목록을 따라가면 넘기는 도중에 순서가 바뀐다. 그 뒤에 들어온 사건은 목록으로 돌아가야 순서에 들어간다. 주소로 바로 들어왔으면 처음 읽은 목록의 순서를 쓴다.
  - 이전·다음으로 넘긴 사건은 방문 기록에 쌓지 않는다. 브라우저의 뒤로 가기가 바로 목록으로 간다.
- 대응안 아래에 "WAF에서 바꿀 규칙" 구역을 따로 둔다. 규칙마다 번호, 찾는 공격, 바뀌는 동작(관측 → 차단)을 보여 주고, 요청에 걸렸지만 바꾸지 않는 규칙도 이유와 함께 보여 준다. 바꿔도 계속 통과하는 요청이 있으면 몇 건인지 표 위에 적는다. 모델이 아니라 control-plane이 정한 값이라([바꿀 규칙 정하기](rule-planning.md)) 제목에 "WAF 로그로 계산"을 붙여 위의 대응안과 구분한다. "찾는 공격"은 CRS 규칙 번호의 앞 세 자리로 정한 이름이다(`src/labels.ts`).
- [네트워크 정책을 고치는 대응안](network-policy-response.md)이면 같은 자리에 "네트워크 정책에서 바꿀 출발지" 구역을 둔다. 정책, 목적지, 포트를 적고, 출발지마다 제거, 추가, 그대로 둠을 보여 준다. 바꾸기 전후를 나란히 놓지 않고 항목마다 적는 것은 Google Cloud의 권한 추천 화면을 따랐다. 추천을 적용하기 전에 권한마다 유지, 제거, 추가를 표시한다([Review and apply role recommendations](https://docs.cloud.google.com/policy-intelligence/docs/review-apply-role-recommendations), 2026-12-25 확인). Palo Alto 방화벽은 설정 두 벌을 나란히 놓고 색으로 가리지만([Preview Changes](https://docs.paloaltonetworks.com/ngfw/administration/firewall-administration/launch-the-web-interface/commit-validate-and-preview-firewall-configuration-changes), 2026-12-25 확인), 여기서 바뀌는 것은 출발지 몇 개뿐이다.
  - 바꾸기 전 정책이 네임스페이스의 모든 Pod를 허용했으면 남길 출발지는 "그대로 둠"이다. 이미 되던 통신이라 "추가"로 적으면 새로 여는 것으로 읽힌다. `network-role` 값 하나로 고르지 않은 출발지는 셀렉터를 그대로 보여 준다. 콘솔은 그 셀렉터가 남길 출발지까지 골랐는지 따지지 않는다. 그래서 셀렉터를 제거하면서 이름이 새로 들어가면 "추가(제거할 셀렉터가 이미 허용했을 수 있음)"로 적는다.
- [대량 조회](lookup-incident.md)로 만든 사건이면 대응안 위에 "기준을 넘은 IP" 구역을 둔다. IP마다 서로 다른 값의 수, 요청 수, 넘은 기준, 넘은 시각, 마지막 요청을 보여 주고, 서로 다른 값이 많은 순서로 놓는다. Datadog도 신호에 묶인 값을 많이 나온 순서로 보여 준다([Investigate Security Signals](https://docs.datadoghq.com/security/cloud_siem/triage_and_investigate/investigate_security_signals/), 2026-12-28 확인). 사람이 막을 대상을 정하는 데 쓰는 값이라 대응안보다 먼저 놓았다. 100개까지만 보여 주고, 더 있으면 전체 수를 표 위에 적는다. 제목에는 "WAF 로그로 계산"을 붙인다.
- 다시 승인하라는 안내, 사유 입력칸의 예시, `POLICY_ACTIVE`의 이름은 대상 자산이 네임스페이스(`K8S_NAMESPACE`)면 네트워크 정책의 말로 바꾼다.
- 대응안 구역 제목에는 모델이 쓴 것이면 "모델 출력"을, [규칙으로 만든 것](rule-analysis.md)이면 "규칙 분석"을 붙인다. LLM 출력은 신뢰하지 않는 입력이라, 검증기를 통과했어도 모델이 쓴 값이라는 것을 드러낸다. 불확실성은 규칙 분석에만 나온다. 모델에게는 묻지 않는다([ADR-015](../adr/ADR-015-uncertainty-from-the-log.md)). 묻던 때 저장한 결과에는 모델이 쓴 값이 그대로 나온다. 불확실성에는 색을 쓰지 않는다. 위험도에도 같은 이유로 쓰지 않았는데, 급한 사건을 찾기 어려워 색을 넣었다(아래 "모양과 문구"의 위험도). 모델이 틀리거나 속으면 위험도와 색도 틀린다. 목록은 상태가 바뀐 시각 순서라 그래도 순서는 바뀌지 않는다. 누가 매긴 값인지는 상세에서만 보인다.
- 감사 로그에서 시스템(`system:`)이 남긴 사유는 `src/labels.ts`가 한국어로 바꾼다(규칙 코드 → 설명). 모르는 형식은 원문 그대로 둔다. 대응 워커(`system:response`)와 규칙 분석(`system:rule-analysis`)이 사람에게 넘긴 이유는 처음부터 한국어다. 사람이 쓴 사유는 바꾸지 않는다. 원문은 감사 로그에 그대로 있다.
- 승인·반려 한 번은 감사 로그에 사건 전이와 대응안 기록으로 둘 남는다([분석 결과 수신과 승인](approval-flow.md)). 콘솔은 둘을 한 줄로 합치고 사유 앞에 "대응안 승인"이나 "대응안 반려"를 붙인다. 바로 이어지고 시각, 계정, 사유가 모두 같을 때만 합치고, 아니면 따로 보여 준다. 조회 API는 둘 다 준다.
- 승인·반려 양식은 `SECURITY_OPERATOR`가 `VALIDATED` 사건을 볼 때만 나온다. 감사자에게는 결정 권한이 없다는 안내만 보인다.
  - 승인한 뒤 정책이나 정상 요청 목록이 바뀌어 다시 정한 대응안([바꿀 규칙 정하기](rule-planning.md))이면 그 이유를 양식 위에 적는다. 같은 화면이 다시 나와 승인이 먹지 않은 것처럼 보이기 때문이다. 마지막으로 `PROPOSED`가 된 전이가 `APPLYING`에서 왔는지로 안다.
  - 검증한 뒤 대상 자산이 바뀌었으면 승인 버튼을 끄고 반려만 받는다. 서버도 그 승인을 409로 거절한다([분석 결과 수신과 승인](approval-flow.md)).
  - 사유는 승인과 반려 모두 받는다.
  - 응답을 받으면 결과와 상관없이 목록과 상세를 다시 읽는다(아래 "실시간 갱신"과 같은 함수). 401이면 로그인 화면으로 간다.
- `MANUAL_REQUIRED` 사건에는 같은 자리에 사유와 "해결" 버튼이 나온다. 누르면 사건을 닫는다([분석 결과 수신과 승인](approval-flow.md)의 "사람이 닫기"). 사유와 응답 처리는 승인·반려 양식과 같은 컴포넌트를 쓴다.
  - 대응안 구역에 분석 결과의 사건 유형을 보여 준다. 유형이 WAF가 놓친 공격이거나 "판단 못 함"인데 대응 없음을 고른 답이면, 양식 위에 로그를 직접 확인하라고 적는다. 놓친 공격이 그대로 닫히는 것을 막으려고 사람에게 넘긴 것이라([ADR-007](../adr/ADR-007-no-action-closed-by-a-person.md)) 여기서 알아보지 못하면 소용이 없다. 버튼은 막지 않는다. 모델이 유형을 틀렸을 수도 있다.

## 실시간 갱신

[사건 이벤트 스트림](incident-events.md)을 이렇게 쓴다. 구현은 `src/events.ts`와 `app/_components/Workspace.tsx`, 다시 보일 때의 세션 확인은 `app/_components/Console.tsx`다.

- SSE에 연결해 `ready`를 받은 뒤에 REST로 목록(과 고른 사건의 상세)을 읽는다. 순서를 바꾸면 그 사이에 끝난 전이를 놓칠 수 있다. 사건을 고르면 그 상세는 바로 읽는다. 이것만으로 놓친 전이가 있어도 `ready` 뒤에 다시 읽는다.
- `incident-transition`을 받으면 이벤트의 `data`는 쓰지 않고 REST로 다시 읽는다. 150ms 안에 몰려 온 이벤트는 한 번만 다시 읽는다.
- 이벤트 때문에 다시 읽는 요청과 아래의 세션 확인에는 `DefenseLoop-Background` 헤더를 붙인다. 서버는 이 요청을 세션을 쓴 것으로 세지 않는다. 세면 사건이 계속 들어오는 동안 비워 둔 화면이 로그아웃되지 않는다([콘솔 로그인과 접근 규칙](console-login.md)의 "사건 스트림과 세션").
  - 그래서 같은 전이를 두 번 받거나 순서가 바뀌어 와도 화면은 서버의 지금 상태와 같다. 요청이 겹쳐 응답이 거꾸로 와도 옛 상태로 덮이지 않게, 목록과 상세는 각각 마지막에 보낸 요청의 응답만 쓴다. 사건별 `sequence`를 기억할 필요가 없고, `data`의 TypeScript 타입도 만들지 않았다.
  - 대가는 전이 하나마다 REST를 한 번 더 부르는 것이다. 콘솔 사용자가 한두 명이라는 전제([사건 이벤트 스트림](incident-events.md)의 "한계")에서는 문제가 되지 않는다고 봤다(측정하지 않았다).
- `ready`의 위치가 이어 가려던 위치와 다르면(DB를 다시 만든 경우 등) 다시 읽는다.
- 브라우저가 연결을 닫으면(200이 아닌 응답) `GET /api/session`으로 로그인 상태를 본다. 로그인이 끝났으면 로그인 화면으로 가고, 아니면 REST로 한 번 읽은 뒤 기다렸다가 새로 연결한다. 세션 확인 자체가 실패하면 읽지 않고 기다렸다가 다시 연결만 한다. 기다리는 시간은 3초에서 두 배씩 늘려 60초까지 두고, `ready`를 받으면 3초로 되돌린다. 서버가 계속 오류를 내는 동안 요청을 몰아 보내지 않기 위해서다. 받은 위치가 있으면 `?lastEventId=`로 붙인다.
- 보이지 않는 탭은 스트림을 닫는다. 다시 보이면 마지막 위치부터 이어 받고, 그 사이 전이가 있었으면 REST로 다시 읽는다.
  - 브라우저는 HTTP/1.1에서 주소 하나에 연결을 6개까지만 연다. 로컬은 HTTP/1.1이다. 탭마다 스트림을 열어 두면 여섯 번째 탭부터 멈춘다([TS-005](../troubleshooting/TS-005-console-tabs-stall-and-login-403.md)).
  - 주소를 직접 바꿔 떠난 화면도 브라우저가 뒤로 가기용으로 보관하면서 스트림을 붙잡고 있었다. 그래서 탭 하나에서도 여러 번 옮겨 다니면 멈췄다. 떠난 화면도 보이지 않는 화면이라 함께 풀린다.
  - 탭끼리 스트림 하나를 나눠 쓰는 방법(`SharedWorker` 등)도 있지만 탭 사이에 이벤트를 나르는 코드가 는다. 보이지 않는 동안 갱신할 이유가 없어서 쓰지 않았다. 뒤에 있는 탭의 제목이나 알림으로 새 사건을 알리게 되면 다시 정한다.
- 다시 보일 때 `GET /api/session`으로 세션도 확인한다. 가려진 동안 다른 탭에서 로그아웃하거나 다른 계정으로 로그인했을 수 있다. 확인하지 않으면 예전 계정 이름과 승인 칸이 그대로 남는다(승인은 서버가 막는다).
  - 로그아웃해도 가려진 탭의 내용은 그 탭을 다시 볼 때까지 남아 있다. 다시 보면 로그인 화면으로 바뀐다.
- REST를 주기적으로 부르지 않는다. 그러면 세션이 끝나지 않는다([콘솔 로그인과 접근 규칙](console-login.md)의 "사건 스트림과 세션"). "n분 전" 표시는 30초마다 브라우저 시계로만 다시 그린다.

## 응답 타입

콘솔 API의 응답 타입은 손으로 쓰지 않는다. control-plane 코드에서 OpenAPI 문서를 만들고, 그 문서에서 TypeScript 타입을 만든다.

```
control-plane 코드 ─(springdoc, ConsoleApiDocumentTest)→ apps/console/src/generated/openapi.json ─(openapi-typescript)→ src/generated/api.ts
```

- `just gen-api`(Docker 필요)가 문서를 다시 쓰고 타입을 만든다. 문서만 바뀌었으면 `just gen-console`이 타입만 만든다.
- `ConsoleApiDocumentTest`는 커밋된 문서와 지금 코드가 만든 문서가 같은지 본다(control-plane 테스트에 들어 있다). `just gen-check`는 문서에서 만든 타입이 최신인지 본다.
- springdoc은 테스트 의존성이라 실행 jar에는 없다. 테스트에서도 꺼 두고 `ConsoleApiDocumentTest`만 켠다.
- 문서의 `servers`는 지운다. 테스트 서버 주소이고, 콘솔은 같은 출처로 부른다.

## 모양과 문구

관리 화면이라 소비자 앱의 기본값을 그대로 쓰지 않는다. 기준은 실제 운영 콘솔(Grafana, OpenSearch Dashboards, AWS Cloudscape, Microsoft Sentinel·Defender, Datadog)을 보고 정했다(2026-12-22).

- 문장은 합니다체로 쓴다. 상태와 빈 화면은 "불러오는 중", "사건 없음" 같은 명사형으로, 요청은 "~하세요"로 쓴다. 해요체는 쓰지 않는다. AWS Cloudscape와 Grafana의 한국어 UI 문구가 이렇다(확인).
- 자동 처리를 멈춘 `MANUAL_REQUIRED`는 "수동 조치 필요"로 적는다. 처음 이름은 "사람 판단 필요"였다. 같은 이름의 상태를 둔 제품은 찾지 못했다. 자동이 아닌 일을 "수동"이라고 부르는 것은 한국어 제품 문서를 따랐다(Microsoft Defender for Office 365의 "[수동 복구 조치](https://learn.microsoft.com/ko-kr/defender-office-365/air-view-investigation-results)", Google Security Operations의 "[수동 작업](https://docs.cloud.google.com/chronicle/docs/soar/investigate/working-with-cases/what-actions-can-you-take-on-a-case?hl=ko)", 2026-12-23 확인).
- 버튼 이름은 "승인", "반려" 같은 명사다. AWS CodePipeline과 Microsoft Defender 한국어판도 "승인", "거부"처럼 명사로 쓴다. "거부" 대신 "반려"를 쓰는 것은 감사 기록의 "대응안 반려"와 맞추려는 것이다.
- 사건을 닫는 버튼은 "해결"이다. 누르면 상태가 "해결됨"이 되므로 이름을 맞췄다. "닫기"는 화면을 닫는 것으로 읽힐 수 있다. PagerDuty는 Resolve를 누르면 Resolved가 되고([Incidents](https://docs.pagerduty.com/incident-management/incidents/overview)), GitLab 한국어 번역도 "해결"과 "해결됨"이다([gitlab.po](https://gitlab.com/gitlab-org/gitlab/-/raw/master/locale/ko/gitlab.po), 2026-12-23 확인).
- 상태: 목록 행은 글자로만 그린다. 처음에는 색을 구분하지 못해도 읽히게 앞에 원과 마름모를 붙였는데, 상태 이름이 글자로 있어 겹치므로 뺐다. 상세 머리에만 진한 라벨을 하나 둔다. 색은 사람이 처리할 두 상태에만 쓴다.
- 위험도: 낮음, 보통, 높음, 긴급 네 단계이고 목록과 상세에 회색, 노랑, 주황, 빨강 바탕의 라벨로 그린다. 처음에는 네 단계를 같은 색의 글자로만 그려 급한 사건이 눈에 띄지 않았다. 글자색만 바꾼 안도 그려 봤는데 높음과 보통이 거의 같아 보이고, 목록에서 옆 칸의 상태 글자와 헷갈려서 바탕을 칠했다. 상세에서는 긴급과 "수동 조치 필요"가 같은 빨강 라벨이지만 자리와 이름이 다르다. 긴급은 빨강, 높음은 주황으로 두는 것은 Elastic을 따랐다([Health and Severity](https://eui.elastic.co/docs/patterns/severity/), 2026-12-24 확인). `CRITICAL`의 이름은 "매우 높음"이었는데 "높음"과 헷갈리지 않게 "긴급"으로 바꿨다. 제품마다 이름이 달라 정해진 번역은 찾지 못했다. Sophos Central 문서의 기계 번역 한국어판은 한 쪽에서 "긴급"과 "치명적"을 섞어 쓴다([위협 분석 센터](https://docs.sophos.com/central/Customer/help/ko-kr/ManageYourProducts/ThreatAnalysisCenter/index.html), 2026-12-24 확인). 이름은 화면에만 쓰고 계약의 값은 그대로다.
- 크기: 본문 14px, 버튼과 입력칸 32px. 폭 959px 이하에서는 손가락으로 누르므로 44px로 키우고, 입력 글자는 16px로 한다(iOS Safari가 초점을 줄 때 확대하지 않는 크기로 알려져 있다. 확인하지 않았다).
- 머리글: 어두운 막대. 오른쪽에 연결 상태와 계정 메뉴를 두고, 로그아웃은 계정 메뉴 안에 둔다(Cloudscape top navigation 지침). 좁은 화면에서는 연결돼 있을 때 연결 상태를 숨긴다.
- 모서리는 4px 하나다. 구역은 상자 대신 구분선으로 나누고, 테두리 상자는 결정 구역과 로그인 화면에만 둔다.
- 로그인 화면은 옅은 회색 바탕에 흰 상자 하나다. 아이디, 비밀번호, 로그인 버튼만 두고 입력칸은 40px로 키운다. Datadog, Elastic Cloud, Grafana Cloud의 로그인 화면이 좁은 양식 하나에 입력칸 높이 36~43px이다(2026-12-23, 창 폭 1440px 화면에서 잼). 계정을 미리 만들어 두는 콘솔이라([콘솔 로그인과 접근 규칙](console-login.md)의 "계정") 회원가입, 소셜 로그인, 비밀번호 찾기는 두지 않는다.
- 왼쪽 사이드바는 아직 두지 않는다. 옮겨 다닐 화면이 사건 하나뿐이다. Cloudscape는 여러 페이지를 오갈 필요가 없으면 위쪽 막대만 쓰라고 한다([Service navigation](https://cloudscape.design/patterns/general/service-navigation/), 2026-12-23 확인). 기획서에는 화면이 일곱 개 있으므로 두 번째 화면을 만들 때 함께 넣는다.
- 글꼴: Pretendard Variable을 저장소에 두고(`src/fonts/`, SIL OFL 1.1) 콘솔이 직접 내준다. 보안 콘솔이 외부 CDN에 기대지 않게 한다.

## 아직 하지 않은 것

- Content-Security-Policy. Next.js가 만든 `index.html`에는 인라인 스크립트가 있어(확인), CSP를 붙이려면 해시나 nonce를 어떻게 줄지 정해야 한다.
- 재분석 요청. API가 없다([분석 결과 수신과 승인](approval-flow.md)).
- 다른 사람이 먼저 결정해 409를 받으면 안내가 양식 안에 뜨는데, 다시 읽은 상태에는 양식이 없어 안내와 적던 사유가 곧 사라진다. 누가 무엇을 결정했는지는 기록에 나온다.
- 정렬, 200건이 넘는 목록 넘겨 보기. 검색과 조건, 승인 대기와 수동 조치 필요 건수도 모두 최근에 상태가 바뀐 200건 안에서만 다룬다. Cloudscape는 필터가 불러온 항목이 아니라 전체를 대상으로 해야 한다고 하므로, 사건이 200건을 넘기 시작하면 서버 검색으로 옮겨야 한다.
- 출발지 IP로 찾기. 목록 API가 IP를 내려주지 않는다.
- 콘솔 창을 여섯 개 이상 나란히 보이게 띄우는 경우. 보이는 창마다 스트림을 하나씩 열어 연결 6개 제한에 다시 걸린다. HTTP/2로 내주면 걸리지 않는다고 알려져 있다(확인하지 않았다).
- AWS에서 정적 파일을 내주는 방법. 지금은 `local` 프로필과 kind의 control-plane Pod에서 control-plane이 내준다.
- 확인하지 않은 범위: 다크 모드, 실제 모바일 기기, 스크린 리더. 화면은 데스크톱 Chromium에서 폭 360, 390, 768, 960, 1100, 1280, 1440, 1920px로만 그려 봤다.
