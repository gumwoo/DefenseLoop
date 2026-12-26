# TS-007 · DB와의 통신이 소리 없이 끊기면 작업을 이어받지 못하고, 끊긴 실행기가 돌아오지 못할 수 있음

- 날짜: 2026-12-25
- 영향: 정책을 바꾼 결과를 저장하는 중에 실행기가 있는 노드의 통신이 끊기면, 정책은 바뀌었는데 사건이 그 자리에 멈춘다. 끊긴 사이에 DB가 연결을 닫으면, 끊겼던 실행기는 통신이 돌아와도 일하지 않는다. 실제로 겪은 장애는 아니고 kind에서 장애 복구를 시험하다 찾았다
- 관련: [PR 78](https://github.com/gumwoo/DefenseLoop/pull/78)(찾은 시험), [kind에서 장애 복구](../../experiments/run-kind-failover/README.md), [조건별 측정](../../experiments/probe-db-connection-cut/README.md), [작업 복구](../design/job-recovery.md#db와의-통신이-끊겼을-때)
- 상태: 해결. 고친 앱의 두 제한이 kind에서 걸리는 것은 봤고, 통신을 끊는 시험은 다시 하지 않았다

## 증상

실행기 둘을 서로 다른 노드에 띄우고, 하나가 정책을 쓴 결과를 커밋하는 중에 그 노드의 통신을 끊었다.

- 작업의 lease(30초)가 지나도 다른 실행기가 이어받지 못했다. 120초를 기다린 뒤 DB 세션을 직접 끊자, 끊은 지 120.6초 <!-- src: ../../experiments/run-kind-failover/results/run/report.json :: faults[2].takeovers[0].after_fault_seconds --> 만에 이어받았다.
- 통신이 돌아온 뒤에도 끊겼던 실행기는 작업을 가져가지 않았다. 마지막으로 답을 받은 지 483.6초 <!-- src: ../../experiments/run-kind-failover/results/run/stuck-executor.txt :: /lastrcv:(48\d+)/ /1000 -->가 지난 뒤에도 그대로여서 프로세스를 끝냈다([스레드와 연결](../../experiments/run-kind-failover/results/run/stuck-executor.txt)).
- 끊긴 동안에는 lease를 늘리지 못했다는 경고가 남았지만, 통신이 돌아온 뒤에는 그것도 없었다([로그](../../experiments/run-kind-failover/results/run/defenseloop-failover-worker-previous.log)). Pod는 `Ready`였다.

실행기의 프로세스나 kind의 노드 컨테이너를 죽였을 때는 이런 일이 없었다. 그때는 호스트의 커널이 살아 있어 연결을 닫아 줬다. 실제 노드는 전원이 나가면 닫아 줄 커널도 함께 멈추므로 통신이 끊긴 것과 같다. 닫는 패킷이 나가지 않게 하고 앱을 죽여 보니 잠금이 남았다([검증](#검증)).

## 재현

[`RoleFlowTest.theOtherExecutorTakesOverWhenOneIsCutOffFromTheDatabase`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/RoleFlowTest.java)가 kind 없이 같은 상황을 만든다.

1. 실행기 둘을 각각 [중계기](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/CuttableLink.java)를 거쳐 PostgreSQL에 붙인다. 중계기는 시키면 양쪽에 알리지 않고 전달만 멈춘다.
2. 한 실행기가 정책을 쓰면, 결과를 저장하는 트랜잭션을 DB의 잠금으로 세워 두고 그 실행기의 통신을 끊는다.
3. 다른 실행기가 이어받아 사건을 끝내는지, 통신이 돌아온 뒤 끊겼던 실행기가 혼자서 다음 사건을 처리하는지 본다.

고치기 전 설정에서는 60초를 기다려도 DB의 세션이 닫히지 않아 실패한다.

중계기는 DB의 답을 대신 받고 버리므로 TCP가 다시 보내지 않는다. 이 차이를 보려고 [이미지로 띄운 앱의 패킷을 커널에서 버리는 시험](../../experiments/probe-db-connection-cut/packets.py)도 따로 만들었다.

## 조사

- **lease가 길거나 이어받기가 잘못됐다**: 아니다. 잠근 것이 없을 때 끊으면 시간 제한이 없어도 30.2초 <!-- src: ../../experiments/probe-db-connection-cut/results/none-40s.json :: moments.WRITTEN.marksMs["attempt 2 of the job"] /1000 --> 만에 이어받는다.
- **DB에 잠금이 남는다**: 맞다. 끊긴 실행기의 세션이 `idle in transaction`으로 남아 있었다([그때 읽은 것](../../experiments/run-kind-failover/results/run/node-cut-stuck.txt)). 이 트랜잭션이 사건 행과 작업 행을 잠그고 있고, 작업을 가져가는 질의는 잠긴 행을 건너뛴다(`SKIP LOCKED`).
- **잠금만 풀면 된다**: 아니다. DB의 시간 제한만 넣으면 이어받기는 되지만 끊겼던 실행기가 돌아오지 않는다(아래 표). 워커 스레드가 옛 연결에서 답을 기다리고 있었다.
- **통신이 돌아오면 스스로 풀린다**: DB의 세션이 남아 있을 때만 그렇다. 제한 없이 60초를 끊으면 이은 지 45.1초 뒤에 끊겼던 앱이 하던 일을 끝냈다. 그동안은 아무도 이어받지 못하고, 앱이 죽었으면 더 기다린다.

## 원인

기다리는 쪽 둘 다 끝을 정해 두지 않았다. 기본값이 모두 "끝없이"다.

- **DB**: 트랜잭션을 연 채 아무것도 보내지 않는 세션을 닫지 않는다(`idle_in_transaction_session_timeout`의 기본값 0, [PostgreSQL 문서](https://www.postgresql.org/docs/18/runtime-config-client.html)). 통신이 끊긴 것은 TCP가 포기해야 안다. 보낸 답이 남아 있으면 리눅스 기본값으로 924.6초를 넘겨야 포기한다([커널 문서](https://docs.kernel.org/networking/ip-sysctl.html)의 `tcp_retries2`. 재지는 않았다).
- **앱**: pgjdbc가 답을 끝없이 기다린다(`socketTimeout`의 기본값 0, [pgjdbc 문서](https://jdbc.postgresql.org/documentation/use/)). DB가 연결을 닫아도 그 신호가 끊긴 동안 사라지면 앱은 모른다. 작업을 가져가는 스레드가 하나라, 이 스레드가 멈추면 그 실행기는 아무 일도 하지 않는다.

## 해결

두 값을 [`application.yaml`](../../services/control-plane/src/main/resources/application.yaml)의 연결 풀 설정에 넣었다. 마이그레이션은 없다.

| 설정                                      | 하는 일                                                                      | 값을 정한 이유                                                                                                                                              |
| ----------------------------------------- | ---------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `idle_in_transaction_session_timeout=20s` | DB가 놀고 있는 트랜잭션의 연결을 닫아 잠금을 푼다                            | lease(30초)의 2/3다. lease는 1/3마다 늘어나 끊긴 때 20~30초가 남아 있으므로, 이보다 길면 이어받기가 늦어질 수 있다                                          |
| `socketTimeout=30`                        | 앱이 답을 30초까지만 기다리고 연결을 버린다. 풀은 버린 연결 대신 새로 맺는다 | HikariCP가 권하는 최솟값이다("가장 긴 트랜잭션의 2~3배와 30초 중 긴 쪽", [Rapid Recovery](https://github.com/brettwooldridge/HikariCP/wiki/Rapid-Recovery)) |

- **실행기뿐 아니라 모든 역할에 넣었다.** 로그 수집기나 control-plane이 트랜잭션을 연 채 끊겨도 [콘솔의 실시간 이벤트](../design/incident-events.md)가 그 앞에서 멈추기 때문이다.
- **스키마를 올리는 연결에는 걸지 않는다.** Flyway는 마이그레이션이 도는 동안 다른 연결의 트랜잭션으로 잠금을 쥐고 있다. 풀을 함께 쓰면 20초가 넘는 마이그레이션은 잠금을 잃고, 30초가 넘는 문장은 끊긴다. 그래서 `spring.flyway.url`로 연결을 따로 맺게 했다.

고르지 않은 방법:

- 마이그레이션에서 `ALTER ROLE ... SET`: 역할 계정을 관리자가 먼저 만들어 둔 곳에서는 마이그레이션 계정에 그 계정을 바꿀 권한이 없어 실패한다([ALTER ROLE](https://www.postgresql.org/docs/18/sql-alterrole.html)). 앱 쪽의 `socketTimeout`은 어차피 접속 설정에 있어야 한다.
- 접속 주소(`DB_URL`)에 붙이기: 매니페스트마다 적어야 하고, 하나를 빠뜨려도 드러나지 않는다.
- 연결할 때 실행할 문장(`connection-init-sql`): DB 쪽 값만 넣을 수 있다.
- TCP keepalive: 통신이 끊긴 것만 알아챈다. 앱이 살아 있는 채 트랜잭션을 열고 멈춘 경우는 풀지 못한다. 앱 쪽에서는 pgjdbc의 `tcpKeepAlive`가 켜고 끄기만 해서, 얼마 만에 알아챌지가 OS 설정에 달렸다.

## 검증

배포할 때와 같은 이미지로 앱 둘을 띄우고, 하나가 결과를 저장하는 중에 DB와 오가는 패킷을 60초 동안 버렸다. 앱의 lease는 기본값 그대로 두고 시간 제한만 바꿔 가며 한 번씩 돌렸다. 이어받은 시각은 끊은 때부터, 돌아온 시각은 다시 이은 때부터 센 것이다([방법과 나머지 조건](../../experiments/probe-db-connection-cut/README.md#패킷을-버렸을-때)).

| 넣은 제한 | 다른 앱이 이어받았는가                                                                                                                  | 끊겼던 앱이 돌아왔는가     |
| --------- | --------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| 없음      | 끊긴 동안 못 함                                                                                                                         | 50.1초 뒤                  |
| DB만      | 30.0초 <!-- src: ../../experiments/probe-db-connection-cut/results/packets-saving-idle.json :: marksMs["second attempt"] /1000 --> 만에 | 150초를 봐도 돌아오지 않음 |
| 앱만      | 끊긴 동안 못 함                                                                                                                         | 23.5초 뒤                  |
| 둘 다     | 30.1초 <!-- src: ../../experiments/probe-db-connection-cut/results/packets-saving-both.json :: marksMs["second attempt"] /1000 --> 만에 | 0.1초 뒤                   |

- 제한이 없으면 끊긴 동안 아무도 이어받지 못한다. 다시 이으면 TCP가 답을 다시 보내 끊겼던 앱이 하던 일을 끝낸다. kind에서 돌아오지 않은 것은 끊긴 사이에 DB의 세션을 직접 닫았기 때문이다.
- 통신을 끊은 채 앱을 죽여 전원이 나간 것처럼 만들면, 제한이 없을 때는 60초 안에 이어받지 못했고 둘 다 넣었을 때는 30.0초 <!-- src: ../../experiments/probe-db-connection-cut/results/packets-poweroff-both.json :: marksMs["second attempt"] /1000 --> 만에 이어받았다.
- 작업을 가져가는 커밋의 답을 못 받았을 때는 30.1초 <!-- src: ../../experiments/probe-db-connection-cut/results/packets-claiming-both.json :: marksMs["second attempt"] /1000 --> 만에 다른 앱이 이어받았고, 분석 결과는 하나만 저장됐다.
- 끊긴 앱의 heartbeat가 다른 연결에서 같은 작업을 기다리고 있어도 늦어지지 않았다(29.9초 <!-- src: ../../experiments/probe-db-connection-cut/results/packets-heartbeat-both.json :: marksMs["second attempt"] /1000 -->).

아래는 정책을 쓰는 실행기를 [중계기로 끊은 것](../../experiments/probe-db-connection-cut/README.md#중계기로-끊었을-때)이다. 40초와 120초를 끊었다.

- 둘 다 넣었을 때 DB는 끊은 지 20.1초 <!-- src: ../../experiments/probe-db-connection-cut/results/both-40s.json :: moments.SAVING.marksMs["session closed by the database"] /1000 -->에 세션을 닫았다. lease보다 먼저라, 잠근 채 끊긴 경우도 잠근 것이 없는 경우(30.1초 <!-- src: ../../experiments/probe-db-connection-cut/results/both-40s.json :: moments.WRITTEN.marksMs["attempt 2 of the job"] /1000 -->)와 같은 때에 이어받는다.
- 끊겼던 실행기는 통신이 돌아온 지 0.3~10.1초 뒤에 다음 사건의 대응안을 냈다(여섯 번, [원자료](../../experiments/probe-db-connection-cut/README.md#결과)). 돌아온 때 이미 기다리던 답이 있으면 그 30초를 마저 기다리므로 더 걸릴 수 있다.
- **커밋했는데 답만 못 받은 경우**에도 작업을 다시 하지 않았다. DB에는 끝난 작업으로 남아 다른 실행기가 다음 작업부터 이어 갔다. 끝까지 간 사건에서는 모두 정책이 한 번 바뀌고 한 번 되돌아갔다.
- 평소 동작은 이 제한에 한참 못 미친다. 합성 로그 49,668건 <!-- src: ../../experiments/probe-db-connection-cut/results/longest-under-flood.json :: wafEventsAtEnd -->을 읽어 들이고 1분마다 같은 구간을 다시 읽는 5분 동안 가장 오래 걸린 질의는 0.154초 <!-- src: ../../experiments/probe-db-connection-cut/results/longest-under-flood.json :: longestSeconds.active[0].seconds -->, 트랜잭션을 연 채 가장 오래 논 시간은 0.026초 <!-- src: ../../experiments/probe-db-connection-cut/results/longest-under-flood.json :: longestSeconds["idle in transaction"][0].seconds -->였다. 로그를 읽어 사건을 만드는 일만 쟀다.

자동 테스트:

| 테스트                                                                                                     | 고치기 전                                                 | 고친 뒤 |
| ---------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- | ------- |
| `RoleFlowTest`의 위 테스트                                                                                 | 실패(60초 안에 세션이 닫히지 않음)                        | 통과    |
| `RoleStartupTest.limitsHowLongAConnectionWaits`(역할 다섯)                                                 | 다섯 모두 실패(`idle_in_transaction_session_timeout`이 0) | 통과    |
| `DatabaseRolesTest.aMigrationMayTakeLongerThanTheLimitsOfTheApp`(제한을 1초로 줄이고 3초짜리 마이그레이션) | 실패(마이그레이션이 풀의 제한에 걸림)                     | 통과    |

"고치기 전"은 `application.yaml`을 바꾸기 전에 같은 테스트를 한 번 돌린 결과다. 출력은 저장소에 두지 않았다. 두 시간 제한이 없는 것은 위의 "없음"과 같고, 마이그레이션이 앱의 연결 풀을 함께 쓴 것은 다르다.

## 남은 문제

- 고친 앱으로 통신을 끊는 시험은 kind에서 다시 하지 않았다. DB의 답을 늦추고 앱을 얼렸을 때 두 제한이 기본 설정으로 걸리는 것은 봤다([결과](../../experiments/run-kind-network-policy/README.md#결과)). kind에서 통신을 끊고 본 것은 같은 값을 계정과 접속 주소에 넣었을 때다(29.1초 <!-- src: ../../experiments/run-kind-failover/results/run-timeouts/report.json :: faults[0].takeovers[0].after_fault_seconds --> 만에 이어받음, 29.9초 끊음). EKS와 RDS에서는 하지 않았다.
- 실제 패킷을 버린 시험은 분석 작업으로만 했다. 정책을 쓰는 실행기는 자동 테스트의 중계기로만 봤다.
- 정상이어도 30초 넘게 답이 없는 질의는 끊긴다. 잰 범위와 자동 테스트에서는 그런 질의가 없었다. 넣게 되면 그 질의만 따로 정해야 한다.
- DB가 결과를 보내다 막힌 채 끊기면 그 세션은 노는 것이 아니라 이 제한에 걸리지 않는다(문서로만 봤다). 실행기가 행을 잠근 채 읽는 것은 몇 행뿐이라 그럴 일이 드물다. 로그 수집기는 사건으로 묶는 잠금을 쥔 채 로그를 1,000건씩 읽으므로 그럴 수 있다. 시험하지 않았다.
- 분석 에이전트와 문서 색인은 Python이라 이 설정을 쓰지 않는다. 문서 색인이 트랜잭션 안에서 끊기면 잠금이 남고 실시간 이벤트가 멈춘다. 색인은 사람이 가끔 돌리는 명령이라 그대로 뒀다.
- 정책을 쓰기 전에 의도를 남기는 커밋의 답을 못 받은 경우는 시험하지 않았다. 코드로 보면 lease가 지난 뒤 다음 시도가 [의도 기록](../design/job-recovery.md)과 지금 정책을 대조한다.

## 재발 방지

- 위 테스트 셋이 CI에서 돈다. `RoleFlowTest`의 테스트는 기본 lease와 시간 제한을 그대로 쓰므로 이 PC에서 1분쯤 걸린다.
- lease를 줄이면 DB의 제한도 그 2/3 이하로 줄인다. 두 값의 관계는 `application.yaml`에 적었다.
- `Ready`는 프로세스가 답하는지만 본다. 워커가 일하는지는 알려 주지 않는다. 이번에는 멈추지 않게 했을 뿐, 멈춘 워커를 알아채는 것은 만들지 않았다.
