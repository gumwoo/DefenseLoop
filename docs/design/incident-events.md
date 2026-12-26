# 사건 이벤트 스트림(SSE)

콘솔이 사건 상태 전이를 실시간으로 받는 규칙이다.

- 구현은 `incident` 모듈의 [`IncidentEventController`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentEventController.java)·[`IncidentEventStream`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentEventStream.java)와 `audit` 모듈의 [`AuditFeed`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/audit/AuditFeed.java)다.
- SSE를 고른 이유와 heartbeat·`Last-Event-ID`가 필요한 이유는 기술선택 근거 4-3절에 있다. 이 문서는 지금 코드가 하는 일, 콘솔이 지킬 규칙, 아직 남은 일을 적는다.

## 연결

`GET /api/incidents/events`(`text/event-stream`). 보내는 것은 세 가지다.

| 종류                         | `id`                | `data`                                                                                                |
| ---------------------------- | ------------------- | ----------------------------------------------------------------------------------------------------- |
| `ready` 이벤트               | 이 연결의 시작 위치 | `id`와 같은 값                                                                                        |
| `incident-transition` 이벤트 | 그 전이의 위치      | JSON: `incidentId`, `sequence`, `fromState`, `toState`, `actor`, `reason`, `occurredAt`(ISO-8601 UTC) |
| 주석 줄 `:heartbeat`         | 없음                | 없음                                                                                                  |

- 위치는 `<트랜잭션 ID>-<행 ID>` 문자열이다(`AuditPosition`). 콘솔은 이 값을 해석하지 않고 그대로 돌려보내기만 한다.
- 콘솔은 `incident-transition`의 `data`를 쓰지 않는다. 받으면 REST로 다시 읽는다([콘솔](console.md)의 "실시간 갱신"). 그래서 `data`의 TypeScript 타입은 만들지 않았다.
- `Last-Event-ID` 헤더가 없으면 지금 이후에 확정되는 전이부터 보낸다. 있으면 그 위치 뒤의 전이부터 보낸다. 브라우저 `EventSource`는 마지막으로 받은 이벤트의 `id`를 다시 연결할 때 이 헤더로 보낸다.
- 같은 값을 쿼리 파라미터 `lastEventId`로도 받는다. `EventSource`는 200이 아닌 응답(재시작 중의 502·503 등)을 받으면 다시 연결하지 않으므로 콘솔이 새로 만들어야 하는데, 그때는 헤더를 넣을 수 없다. 둘 다 있으면 헤더를 쓴다. 자동 재연결 때는 헤더가 더 최신이다.
- 보낸 위치가 지금의 경계보다 뒤면 이 DB에서 나온 위치가 아니다(DB를 다시 만든 경우 등). 그때는 지금 위치에서 시작한다. 콘솔은 `ready`의 `data`가 자기가 보낸 위치와 다르면 화면을 REST로 다시 채운다.
- `ready`를 먼저 보내는 이유: 전이를 하나도 받기 전에 끊기면 브라우저가 돌려보낼 ID가 없다. 그러면 다시 연결할 때 "지금 이후"부터 받게 되어, 끊긴 동안의 전이를 놓친다.
- `ready`에는 다시 연결하기 전 기다릴 시간(`retry: 3000`, 밀리초)도 붙인다.
- 마지막으로 무언가를 보낸 뒤 15초가 지나면 주석 줄을 보낸다. ALB 유휴 타임아웃(기본 60초)에 연결이 끊기지 않게 하기 위해서다. 브라우저는 주석 줄을 이벤트로 받지 않는다.
- 서버는 세션 유휴 시간(30분)이 지나면 연결을 끊는다. 브라우저는 마지막 ID로 다시 연결한다. 끊긴 연결을 서버가 오래 붙들지 않게 하기 위해서다.
- 로그인해야 연결할 수 있다(아니면 401). 로그아웃하거나 세션이 만료되면 서버가 스트림을 끝낸다([콘솔 로그인과 접근 규칙](console-login.md)). 401을 받은 `EventSource`는 다시 연결하지 않으므로 콘솔은 로그인 화면으로 보낸다. 상태 코드는 `EventSource`가 알려 주지 않아 `GET /api/session`으로 확인한다.
- 위치 형식이 틀리면(헤더든 쿼리 파라미터든) 400이다. 브라우저 `EventSource`는 200이 아닌 응답을 받으면 다시 연결하지 않는다.

## 순서와 누락

- 원본은 `audit_log`다. 사건 전이는 상태 변경과 같은 트랜잭션에서 `audit_log`에 남는다([사건 상태 머신](incident-state-machine.md)의 "전이 규칙"). 그래서 커밋된 전이는 모두 있고 롤백된 전이는 없다.
- 위치는 그 행을 쓴 트랜잭션 ID(`tx_id`, `V2` 마이그레이션에서 추가)와 행 ID(`id`)의 쌍이고, 이 순서로 이어 읽는다.
- 행 ID만으로는 안 된다. 행 ID는 INSERT할 때 정해지고 커밋 순서와 다르다.
  - 예: 트랜잭션 A가 ID 10을, B가 ID 11을 받은 뒤 B가 먼저 커밋했다.
  - 11을 보낸 뒤 A가 커밋하면, "11 뒤"로 이어 읽는 쪽은 10을 영영 받지 못한다.
- 그래서 끝나지 않은 트랜잭션 가운데 가장 오래된 것의 ID(`pg_snapshot_xmin(pg_current_snapshot())`)를 경계로 두고, `tx_id`가 그보다 작은 기록만 읽는다.
  - 경계보다 앞선 트랜잭션은 모두 끝났다.
  - 앞으로 커밋될 기록은 모두 `tx_id`가 경계 이상이다. 그래서 이미 보낸 위치 앞에 새 기록이 끼어들지 않는다.
  - 위 예에서 A가 열려 있는 동안 경계는 A의 트랜잭션 ID 이하에 머문다. 어느 쪽이 트랜잭션 ID를 먼저 받았는지에 따라, B의 기록은 A가 끝날 때까지 기다리거나(A가 먼저 받은 경우) 먼저 나간다(B가 먼저 받은 경우). 어느 경우든 A의 기록은 이미 보낸 위치 뒤에 온다. 두 경우 모두 `AuditFeedTest`가 확인한다.
- `tx_id`는 `BEFORE INSERT` 트리거가 `pg_current_xact_id()`로 덮어쓴다. 쓰는 쪽이 다른 값을 넣으면 이어 읽기에서 기록이 빠질 수 있기 때문이다. `V2` 이전에 있던 행은 `V2`를 적용한 트랜잭션의 ID를 받는다.
- 대가는 지연이다.
  - 트랜잭션 ID를 받은 트랜잭션이 오래 열려 있으면, 그보다 늦게 트랜잭션 ID를 받은 트랜잭션의 전이는 이미 커밋됐어도 그 트랜잭션이 끝날 때까지 나가지 않는다. 빠지지는 않는다.
  - 무언가를 쓰거나 행을 잠그면(`SELECT … FOR UPDATE`) 트랜잭션 ID를 받는다. 같은 PostgreSQL 인스턴스의 다른 DB에서 연 트랜잭션도 경계를 붙잡는다. 일회용 컨테이너에서 두 경우 모두 그 트랜잭션이 열려 있는 동안 경계가 그 트랜잭션 ID에 머무는 것을 확인했다.
  - 읽기만 하는 트랜잭션은 트랜잭션 ID를 받지 않으므로 경계를 붙잡지 않는다(PostgreSQL 문서 "Transactions and Identifiers").
  - 멈춘 동안에도 heartbeat는 나가므로 콘솔은 멈춘 줄 모른다. 아직 경계가 늦어지는 것을 알리는 로그나 지표가 없다.
- 같은 사건 안에서도 스트림 순서는 전이 순서와 다를 수 있다.
  - 스트림 순서는 트랜잭션이 ID를 받은 순서이고, 커밋 순서가 아니다.
  - 예: T2가 다른 쓰기(작업 lease를 확인하는 UPDATE 등)로 먼저 트랜잭션 ID를 받았다. 그 뒤 T1이 이 사건을 `DETECTED`→`TRIAGED`로 옮기고 커밋했다. T2가 `TRIAGED`→`PROPOSED`로 옮기고 커밋했다. 스트림에는 T2의 전이가 먼저 나간다.
  - 그래서 `data`에 `sequence`(감사 행 ID)를 넣는다. 같은 사건 안에서는 `sequence`가 전이 순서를 따른다. 전이는 사건 행을 조건부로 UPDATE한 뒤 감사 행을 쓰고, 앞 전이가 커밋되기 전에는 그 UPDATE가 성공하지 못하기 때문이다(`audit_log.id`는 캐시 없는 identity다). 사건끼리는 비교하지 않는다.
  - 이벤트 내용으로 화면을 바꾸는 클라이언트는 사건마다 가장 큰 `sequence`를 기억하고, 그보다 작거나 같은 `sequence`의 이벤트를 버려야 한다. `IncidentEventStreamTest`가 위 예와 같은 순서를 만들어 확인한다. 지금 콘솔은 이벤트를 받으면 REST로 다시 읽기만 하므로 이 규칙이 필요 없다.
- 트랜잭션 ID는 한 PostgreSQL 클러스터 안에서만 순서가 있다. `pg_dump` 같은 논리 백업으로 다른 클러스터에 옮기면, 새 클러스터의 트랜잭션 ID가 옮겨 온 `tx_id`보다 작을 수 있어 이 순서가 깨진다. 그렇게 옮길 일이 생기면 `tx_id`를 다시 매기는 방법을 그때 정한다.
- 처음 연결할 때의 순서: 먼저 연결해 `ready`를 받고, 그 뒤에 REST로 현재 상태를 받는다.
  - 시작 위치는 "지금의 경계"다. `tx_id`가 경계보다 작은 전이는 보내지 않는다. 이 전이들은 연결 전에 이미 끝났으므로 그 뒤에 받은 REST 결과에 들어 있다.
  - 경계보다 늦게 트랜잭션 ID를 받은 전이는 이미 커밋됐어도 시작 위치 뒤에 있어 연결 뒤에 보내진다. 그래서 REST 결과에 이미 반영된 전이를 한 번 더 받을 수 있다. 콘솔은 그때 한 번 더 다시 읽을 뿐이다.
  - 순서를 반대로 하면(REST를 먼저 받고 연결하면) 그 사이에 끝난 전이가 REST 결과에도 스트림에도 없을 수 있다.

### Spring Modulith outbox를 쓰지 않은 이유

기술선택 근거 4-3은 처음에 `Last-Event-ID`로 outbox 이벤트 ID를 쓰려 했다. Spring Modulith 2.2.0의 발행 기록(`event_publication`)은 이 용도에 맞지 않는다. 아래는 `spring-modulith-events-core`·`spring-modulith-events-jdbc` 2.2.0 jar의 설정 메타데이터, SQL, 클래스에서 확인했다.

- 행은 리스너마다 하나씩 생긴다(`listener_id`). 이벤트 하나에 행이 여럿이다.
- ID는 무작위 UUID라 순서가 없다.
- 트랜잭션 리스너가 없는 이벤트는 기록되지 않는다.
- 완료된 기록은 `spring.modulith.events.completion-mode`(`update`·`delete`·`archive`, 기본 `update`)에 따라 지우거나 보관 테이블로 옮긴다.

outbox는 근거 4-4대로 "상태 변경과 이벤트 발행을 한 트랜잭션에 묶어 다른 모듈이 커밋 뒤 반응하게 하는" 용도로 남긴다. 아직 그 이벤트를 받을 소비자가 없어서 이번에는 만들지 않았다.

## 서버 구현

- 구독자마다 가상 스레드 하나(`incident-events`)가 읽은 위치를 들고 1초마다 `audit_log`를 읽어 보낸다. 한 번에 100개씩 읽고, 100개가 차면 바로 이어 읽는다. 구독자가 없으면 DB를 읽지 않는다.
- 응답을 읽지 않는 클라이언트에 쓰기가 막혀도 그 구독자의 스레드만 멈춘다. 임시 프로브로 그런 클라이언트가 막혀 있는 동안 다른 구독자가 새 전이를 바로 받는 것을 확인했다.
- 연결이 끊긴 것은 다음 쓰기(전이나 heartbeat)가 실패할 때 알아채고, 그 구독자의 스레드를 끝낸다. 콘솔은 탭이 가려질 때마다 스트림을 닫으므로, 끊긴 구독자가 다음 heartbeat까지 잠깐 남아 있을 수 있다.
- DB를 읽다 실패하면 다음 주기에 같은 위치부터 다시 읽는다. 그동안에도 heartbeat는 보낸다. 연결이 끊기면 다시 연결할 때 시작 위치를 잡는 쿼리도 실패해 500이 되고, `EventSource`는 다시 연결하지 않기 때문이다. WARN은 구독자마다 실패가 시작될 때 한 번 남기고, 회복하면 INFO를 남긴다.
- 서버가 여러 대여도 각자 DB를 읽으므로 같은 결과를 보낸다. 프로세스 안의 이벤트에 기대지 않는다.
- 종료: `IncidentEventStream`은 `SmartLifecycle`이고 기본 phase라, 웹 서버의 graceful shutdown(Boot 4.2.1에서 phase `Integer.MAX_VALUE - 1024`)보다 먼저 멈춘다. 이때 열린 스트림을 모두 끝낸다. 그러지 않으면 heartbeat가 계속 나가 graceful shutdown이 제한 시간(기본 30초)을 다 기다린다. 멈춘 동안 들어온 연결은 `ready`만 보내고 끝낸다.
- 한계: 콘솔 사용자가 한두 명이라는 전제다.
  - 구독자 수만큼 쿼리가 나간다. 사용자가 늘면 같은 위치의 구독자를 묶어 한 번만 읽는다.
  - 응답을 읽지 않는 클라이언트의 연결은 쓰기가 실패할 때까지 남는다. 쓰기 제한 시간은 Tomcat의 `connectionTimeout`이고, 따로 정하지 않아 Tomcat 기본값(60초)이다. 이 값이 graceful shutdown 제한 시간(30초)보다 길어서, 그런 연결이 있으면 종료는 30초를 다 기다린다(임시 프로브로 확인).
  - 어떤 기록을 읽다 계속 실패하면 그 구독자는 그 위치를 넘어가지 못한다. WARN은 처음 한 번만 남고 heartbeat는 계속 나가므로 콘솔은 멈춘 줄 모른다. 보내기에서 실패하면(이벤트 변환 오류 등) WARN을 남기고 연결을 끝내는데, 브라우저가 같은 위치로 다시 연결해 같은 실패를 되풀이할 수 있다. 그런 기록이 생길 수 있는 경로는 아직 찾지 못했다.
- 설정(기본값): `defenseloop.incident-events.poll-interval`(1s), `heartbeat-interval`(15s).

## 아직 정하지 않은 것

- 경계 지연 감시. 경계가 오래 멈추면 로그나 지표로 알릴지 정한다. control-plane 이미지의 앱이 트랜잭션을 연 채 멈춘 경우는 DB가 20초 뒤 연결을 닫는다(`idle_in_transaction_session_timeout`, [작업 복구](job-recovery.md#db와의-통신이-끊겼을-때)). 질의를 계속 보내는 긴 트랜잭션과, 이 설정이 없는 문서 색인은 여전히 경계를 붙잡는다.
- 사건 전이 이벤트 발행(outbox). 첫 소비자가 생길 때 붙인다. 검증은 분석 결과를 받는 트랜잭션에서 바로 하므로 필요하지 않았다([분석 결과 수신과 승인](approval-flow.md)). 검증을 통과했을 때 바꿀 규칙을 정하는 작업을, 승인할 때 적용 작업을 등록하는 것도 같은 트랜잭션의 동기 이벤트로 했다([적용 워커](response-worker.md)).

## 참고

- [PostgreSQL: System Information Functions(`pg_current_xact_id`, `pg_current_snapshot`, `pg_snapshot_xmin`)](https://www.postgresql.org/docs/current/functions-info.html)
- [PostgreSQL: Transactions and Identifiers](https://www.postgresql.org/docs/current/transaction-id.html)
- [WHATWG HTML: Server-sent events](https://html.spec.whatwg.org/multipage/server-sent-events.html)
