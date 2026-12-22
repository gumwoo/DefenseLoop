# 콘솔

보안 운영자가 사건을 보고 대응안을 승인하거나 반려하는 화면의 규칙이다. 서버 런타임을 두지 않는 이유는 기술선택 근거 4-2절, 로그인과 접근 규칙은 [콘솔 로그인과 접근 규칙](console-login.md), 실시간 갱신은 [사건 이벤트 스트림](incident-events.md)이 기준이다.

- 구현
  - 화면: [`apps/console`](../../apps/console)(Next.js 정적 export). 화면 컴포넌트는 `app/_components/`에 있고, 화면이 아닌 코드(API 호출, 이벤트 스트림, 표시 이름)는 `src/`에 있다.
  - 조회 API: `incident` 모듈의 [`IncidentController`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentController.java), [`IncidentQueries`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentQueries.java), [`IncidentViews`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentViews.java)
  - 로컬 샘플: [`LocalSamples`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/LocalSamples.java)(테스트 소스. `just control-plane-run`으로 띄울 때만 들어간다)

## 띄우기

1. `just console-build`로 `apps/console/out/`을 만든다.
2. `just control-plane-run`으로 띄우고 `http://127.0.0.2:8080/`을 연다. 계정 준비는 [콘솔 로그인과 접근 규칙](console-login.md)의 "계정"에 있다.

- `local` 프로필은 `out/`을 API와 같은 주소에서 내준다(`spring.web.resources.static-locations`). 세션 쿠키와 CSRF 토큰이 같은 출처를 전제로 하기 때문이다. 로그인 없이 열리는 정적 경로는 [콘솔 로그인과 접근 규칙](console-login.md)의 "정적 파일"에 있다.
- `just control-plane-run`으로 띄우면 사건 8개를 넣는다(`TestControlPlaneApplication`이 `LocalSamples`를 함께 띄운다). 분석 대상으로 옮기는 전이는 `system:local-samples`, 분석 결과 수신, 검증 거절, 바꿀 규칙 계산은 실제 경로대로 `system:analysis`, `system:validator`, `system:response`로 감사 로그에 남는다.
- WAF는 메모리 안의 흉내다. 승인하면 재검증까지 돌아 해결됨이 되지만 실제 WAF는 바뀌지 않는다. 그 전에 승인해 둔 다른 사건은 앞 사건이 정책을 바꿨으므로 바꿀 규칙을 다시 정해 승인 대기로 돌아온다. 한 번 더 승인해야 적용된다. 대상 자산 이름에 "메모리 흉내"라고 적혀 있다. 실제 WAF로 보는 방법은 [적용 워커](response-worker.md)의 "로컬에서 보기"에 있다.

| 사건                             | 상태                                            |
| -------------------------------- | ----------------------------------------------- |
| 검색 API SQL 인젝션, 관리자 경로 | 승인 대기                                       |
| 로그인 API SQL 인젝션            | 사람 판단 필요(걸린 규칙이 정상 요청에도 걸림)  |
| 로그인 실패 급증                 | 사람 판단 필요(모델이 `MANUAL_REQUIRED`를 고름) |
| 쿠폰 파라미터 변조               | 사람 판단 필요(허용 목록에 없는 템플릿)         |
| XML 외부 엔티티                  | 사람 판단 필요(계약 형식이 아닌 원문)           |
| FTP 경로 탐색                    | 탐지됨(분석 전)                                 |
| 리뷰 수정 NoSQL 주입             | 분석 대기로 시작해 1분 뒤 승인 대기로 간다      |

- 마지막 사건은 띄운 뒤 화면이 이벤트로 바뀌는지 보려고 늦게 분석 결과를 받는다.

## 조회 API

| 요청                      | 응답                                                                                             |
| ------------------------- | ------------------------------------------------------------------------------------------------ |
| `GET /api/incidents`      | 상태가 바뀐 시각이 최근인 순으로 200건까지. 더 있으면 `truncated: true`                          |
| `GET /api/incidents/{id}` | 사건, 탐지 자산(`source`)과 대상 자산(`target`), 지금 대응안(원문 포함), 기록. 없는 사건이면 404 |

- 두 역할 모두 부를 수 있다(`/api/**`의 GET).
- 한 요청의 여러 쿼리(사건, 대응안 목록, 감사 기록)는 REPEATABLE READ 트랜잭션 하나에서 읽어 같은 시점을 본다. 읽기만 하므로 트랜잭션 ID를 받지 않아 SSE의 경계를 붙잡지 않는다.
- 기록은 사건의 전이와, 이 사건이 받은 모든 대응안의 승인·반려 기록, 적용한 정책이 WAF에 켜진 것을 확인한 기록(`POLICY_ACTIVE`)을 감사 로그의 행 ID 순으로 합친 것이다.
- 위험도는 `incident.risk_level` 칼럼이 아니라, 읽을 때 지금 대응안의 원문에서 꺼낸다. 칼럼은 채우는 코드가 없어 쓰지 않는다.
- 승인하면 바뀔 규칙(`change`)은 `policy_change`에서 읽는다. 아직 정하지 않았거나 바꿀 규칙이 없으면 빠진다.
- 대응안 원문이 계약(JSON Schema)을 통과하지 못하면 구조(`analysis`)를 비우고 원문만 준다(`PlanValidator.parse`). 콘솔은 이때 원문만 보여 준다.

## 화면

- 한 페이지다. 고른 사건은 주소의 `?incident=<id>`에 둔다. 정적 export는 `/incidents/[id]` 같은 동적 경로를 빌드할 때 모두 만들어야 해서(`generateStaticParams` 없이는 빌드가 실패한다. Next.js 16.5.3 빌드 코드에서 확인), 실행 중에 생긴 사건 ID를 경로로 쓸 수 없다. 없는 사건(404)이나 사건 ID 형식이 아닌 값(400)이면 "사건을 찾을 수 없습니다"를 보인다.
- 폭이 960px 이상이면 왼쪽에 목록, 오른쪽에 상세를 둔다. 좁으면 목록과 상세를 번갈아 보여 준다.
- 목록의 상태 탭은 전체, 승인 대기(`VALIDATED`), 사람 판단 필요(`MANUAL_REQUIRED`), 진행 중, 끝남(`RESOLVED`, `ROLLED_BACK`) 다섯이다. 사람이 처리할 두 상태를 따로 뺐다.
- 대응안 아래에 "WAF에서 바꿀 규칙" 구역을 따로 둔다. 규칙마다 번호, 찾는 공격, 바뀌는 동작(관측 → 차단)을 보여 주고, 요청에 걸렸지만 바꾸지 않는 규칙도 이유와 함께 보여 준다. 바꿔도 계속 통과하는 요청이 있으면 몇 건인지 표 위에 적는다. 모델이 아니라 control-plane이 정한 값이라([바꿀 규칙 정하기](rule-planning.md)) 제목에 "WAF 로그로 계산"을 붙여 위의 모델 출력과 구분한다. "찾는 공격"은 CRS 규칙 번호의 앞 세 자리로 정한 이름이다(`src/labels.ts`).
- 대응안 구역 제목에는 "모델 출력"을 붙인다. LLM 출력은 신뢰하지 않는 입력이라, 검증기를 통과했어도 모델이 쓴 값이라는 것을 드러낸다. 같은 이유로 위험도와 불확실성에는 색을 쓰지 않는다.
- 감사 로그에서 시스템(`system:`)이 남긴 사유는 `src/labels.ts`가 한국어로 바꾼다(규칙 코드 → 설명). 모르는 형식은 원문 그대로 둔다. 대응 워커(`system:response`)는 사유를 처음부터 한국어로 남긴다. 사람이 쓴 사유는 바꾸지 않는다. 원문은 감사 로그에 그대로 있다.
- 승인·반려 한 번은 감사 로그에 사건 전이와 대응안 기록으로 둘 남는다([분석 결과 수신과 승인](approval-flow.md)). 콘솔은 둘을 한 줄로 합치고 사유 앞에 "대응안 승인"이나 "대응안 반려"를 붙인다. 바로 이어지고 시각, 계정, 사유가 모두 같을 때만 합치고, 아니면 따로 보여 준다. 조회 API는 둘 다 준다.
- 결정 양식은 `SECURITY_OPERATOR`가 `VALIDATED` 사건을 볼 때만 나온다. 감사자에게는 결정 권한이 없다는 안내만 보인다.
  - 승인한 뒤 정책이나 정상 요청 목록이 바뀌어 다시 정한 대응안([바꿀 규칙 정하기](rule-planning.md))이면 그 이유를 양식 위에 적는다. 같은 화면이 다시 나와 승인이 먹지 않은 것처럼 보이기 때문이다. 마지막으로 `PROPOSED`가 된 전이가 `APPLYING`에서 왔는지로 안다.
  - 검증한 뒤 대상 자산이 바뀌었으면 승인 버튼을 끄고 반려만 받는다. 서버도 그 승인을 409로 거절한다([분석 결과 수신과 승인](approval-flow.md)).
  - 사유는 승인과 반려 모두 받는다.
  - 응답을 받으면 결과와 상관없이 목록과 상세를 다시 읽는다(아래 "실시간 갱신"과 같은 함수). 401이면 로그인 화면으로 간다.

## 실시간 갱신

[사건 이벤트 스트림](incident-events.md)을 이렇게 쓴다. 구현은 `src/events.ts`와 `app/_components/Workspace.tsx`다.

- SSE에 연결해 `ready`를 받은 뒤에 REST로 목록(과 고른 사건의 상세)을 읽는다. 순서를 바꾸면 그 사이에 끝난 전이를 놓칠 수 있다. 사건을 고르면 그 상세는 바로 읽는다. 이것만으로 놓친 전이가 있어도 `ready` 뒤에 다시 읽는다.
- `incident-transition`을 받으면 이벤트의 `data`는 쓰지 않고 REST로 다시 읽는다. 150ms 안에 몰려 온 이벤트는 한 번만 다시 읽는다.
- 이벤트 때문에 다시 읽는 요청과 아래의 세션 확인에는 `DefenseLoop-Background` 헤더를 붙인다. 서버는 이 요청을 세션을 쓴 것으로 세지 않는다. 세면 사건이 계속 들어오는 동안 비워 둔 화면이 로그아웃되지 않는다([콘솔 로그인과 접근 규칙](console-login.md)의 "사건 스트림과 세션").
  - 그래서 같은 전이를 두 번 받거나 순서가 바뀌어 와도 화면은 서버의 지금 상태와 같다. 요청이 겹쳐 응답이 거꾸로 와도 옛 상태로 덮이지 않게, 목록과 상세는 각각 마지막에 보낸 요청의 응답만 쓴다. 사건별 `sequence`를 기억할 필요가 없고, `data`의 TypeScript 타입도 만들지 않았다.
  - 대가는 전이 하나마다 REST를 한 번 더 부르는 것이다. 콘솔 사용자가 한두 명이라는 전제([사건 이벤트 스트림](incident-events.md)의 "한계")에서는 문제가 되지 않는다고 봤다(측정하지 않았다).
- `ready`의 위치가 이어 가려던 위치와 다르면(DB를 다시 만든 경우 등) 다시 읽는다.
- 브라우저가 연결을 닫으면(200이 아닌 응답) `GET /api/session`으로 로그인 상태를 본다. 로그인이 끝났으면 로그인 화면으로 가고, 아니면 REST로 한 번 읽은 뒤 기다렸다가 새로 연결한다. 세션 확인 자체가 실패하면 읽지 않고 기다렸다가 다시 연결만 한다. 기다리는 시간은 3초에서 두 배씩 늘려 60초까지 두고, `ready`를 받으면 3초로 되돌린다. 서버가 계속 오류를 내는 동안 요청을 몰아 보내지 않기 위해서다. 받은 위치가 있으면 `?lastEventId=`로 붙인다.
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
- 버튼 이름은 "승인", "반려" 같은 명사다. AWS CodePipeline과 Microsoft Defender 한국어판도 "승인", "거부"처럼 명사로 쓴다. "거부" 대신 "반려"를 쓰는 것은 감사 기록의 "대응안 반려"와 맞추려는 것이다.
- 상태: 목록 행은 모양과 글자로 그린다(찬 원은 승인 대기, 마름모는 사람 판단 필요, 빈 원은 그 밖의 상태). 상세 머리에만 진한 라벨을 하나 둔다. 색은 사람이 처리할 두 상태에만 쓴다.
- 크기: 본문 14px, 버튼과 입력칸 32px. 폭 959px 이하에서는 손가락으로 누르므로 44px로 키우고, 입력 글자는 16px로 한다(iOS Safari가 초점을 줄 때 확대하지 않는 크기로 알려져 있다. 확인하지 않았다).
- 머리글: 어두운 막대. 오른쪽에 연결 상태와 계정 메뉴를 두고, 로그아웃은 계정 메뉴 안에 둔다(Cloudscape top navigation 지침). 좁은 화면에서는 연결돼 있을 때 연결 상태를 숨긴다.
- 모서리는 4px 하나다. 구역은 상자 대신 구분선으로 나누고, 테두리 상자는 결정 구역에만 둔다.
- 글꼴: Pretendard Variable을 저장소에 두고(`src/fonts/`, SIL OFL 1.1) 콘솔이 직접 내준다. 보안 콘솔이 외부 CDN에 기대지 않게 한다.

## 아직 하지 않은 것

- Content-Security-Policy. Next.js가 만든 `index.html`에는 인라인 스크립트가 있어(확인), CSP를 붙이려면 해시나 nonce를 어떻게 줄지 정해야 한다.
- 재분석 요청과 사람이 닫기. API가 없다([분석 결과 수신과 승인](approval-flow.md)).
- 검색, 정렬, 200건이 넘는 목록 넘겨 보기.
- AWS에서 정적 파일을 내주는 방법. 지금은 `local` 프로필에서만 control-plane이 내준다.
- 확인하지 않은 범위: 다크 모드, 실제 모바일 기기, 스크린 리더. 화면은 모바일(390px)과 데스크톱(1440px) 폭에서만 그려 봤다.
