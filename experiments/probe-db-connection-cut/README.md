# DB와의 통신이 끊겼을 때 시간 제한이 하는 일

실행기와 DB 사이의 통신이 소리 없이 끊겼을 때, DB 시간 제한 두 가지가 각각 무엇을 푸는지 쟀다([TS-007](../../docs/troubleshooting/TS-007-db-cut-leaves-lock-and-stuck-worker.md)). 2026-12-25에 개인 PC에서 돌렸다. kind는 쓰지 않았다.

- `idle_in_transaction_session_timeout`(DB)은 잠금을 풀어 **다른 실행기가 이어받게** 한다.
- `socketTimeout`(앱)은 DB가 연결을 닫은 뒤에도 **끊겼던 실행기가 돌아오게** 한다.
- 둘 다 있어야 둘 다 풀린다. DB의 제한만 넣으면 끊겼던 쪽은 오히려 돌아오지 못한다.

두 가지로 쟀다. 하나는 배포할 때와 같은 이미지로 앱을 띄우고 커널에서 패킷을 버린 것이고, 다른 하나는 자동 테스트 안에서 중계기로 끊은 것이다.

## 패킷을 버렸을 때

PostgreSQL과 `control-plane` 역할의 앱 둘을 컨테이너로 띄운다. 둘이 분석 작업을 나눠 하고, 분석 에이전트는 스크립트가 대신한다. 한 앱이 정한 때에 이르면 그 컨테이너의 `iptables`로 DB와 오가는 패킷을 60초 동안 버린다. 다시 이은 뒤에는 **다른 앱을 죽이고** 새 사건을 넣는다.

| 끊는 때     | 그때의 상태                                                                                     |
| ----------- | ----------------------------------------------------------------------------------------------- |
| `saving`    | 분석 결과를 저장하는 중. 사건 행과 작업 행을 잠근 트랜잭션이 열려 있다                          |
| `heartbeat` | `saving`과 같고, 끊긴 앱의 heartbeat가 다른 연결에서 그 작업의 잠금을 기다리고 있다             |
| `claiming`  | 작업을 가져가는 커밋이 끝났는데 앱이 그 답을 받지 못했다                                        |
| `poweroff`  | `saving`과 같은 때 끊고 앱을 죽인다. 연결을 닫는 패킷도 나가지 않아 전원이 나간 노드와 비슷하다 |

조건마다 한 번씩 돌렸다. 시각은 끊은 때부터 센 초이고, 약 61초에 다시 이었다. "못 함"은 지켜본 동안 일어나지 않은 것이다. 다시 이은 뒤 150초까지 지켜봤고, `poweroff`는 잇지 않고 끊은 뒤 60초까지만 봤다. `saving`의 없음과 둘 다는 누가 기다리는지 적는 기록을 더하느라 두 번 돌렸고, 표는 두 번째 것이다. 첫 번째에는 돌아온 시각이 51.4초와 5.1초였고 나머지는 0.1초 안에서 같았다(없음에서 분석이 끝난 때만 1.1초 늦었다).

| 넣은 제한 | 끊는 때     | DB의 세션이 닫힘 | 이어받음 | 분석이 끝남 | 끊겼던 앱이 돌아옴(이은 뒤) | 원자료                                                          |
| --------- | ----------- | ---------------- | -------- | ----------- | --------------------------- | --------------------------------------------------------------- |
| 없음      | `saving`    | 못 함            | 못 함    | 106.3       | 50.1                        | [`packets-saving-none`](results/packets-saving-none.json)       |
| DB만      | `saving`    | 20.1             | 30.0     | 30.2        | 못 함                       | [`packets-saving-idle`](results/packets-saving-idle.json)       |
| 앱만      | `saving`    | 84.7             | 84.7     | 84.7        | 23.5                        | [`packets-saving-socket`](results/packets-saving-socket.json)   |
| 둘 다     | `saving`    | 20.0             | 30.1     | 30.2        | 0.1                         | [`packets-saving-both`](results/packets-saving-both.json)       |
| 둘 다     | `heartbeat` | 20.0             | 29.9     | 30.1        | 5.0                         | [`packets-heartbeat-both`](results/packets-heartbeat-both.json) |
| 없음      | `claiming`  | 못 함            | 30.1     | 30.2        | 54.8                        | [`packets-claiming-none`](results/packets-claiming-none.json)   |
| 둘 다     | `claiming`  | 84.7             | 30.1     | 30.2        | 1.1                         | [`packets-claiming-both`](results/packets-claiming-both.json)   |
| 없음      | `poweroff`  | 못 함            | 못 함    | 못 함       | -                           | [`packets-poweroff-none`](results/packets-poweroff-none.json)   |
| 둘 다     | `poweroff`  | 20.0             | 30.0     | 30.2        | -                           | [`packets-poweroff-both`](results/packets-poweroff-both.json)   |

- **제한이 없어도 끊겼던 앱은 돌아왔다.** DB의 세션이 남아 있어, 다시 이으면 TCP가 답을 다시 보낸다. 다시 보내는 간격이 끊긴 동안 벌어져서 45.1초가 걸렸다. 그 앱이 첫 시도로 하던 일을 마저 끝냈고, 그때까지 아무도 이어받지 못했다.
- **DB의 제한만 넣으면 돌아오지 못한다.** DB가 끊긴 사이에 세션을 닫고 잊어버려, 다시 보내 줄 쪽이 없다.
- **앱의 제한만 넣으면 이은 뒤에야 풀린다.** 이은 지 23.4초 뒤에 DB의 세션이 닫혔다. 앱이 연결을 버리며 보낸 신호가 그때 닿은 것으로 본다. 두 번째 시도는 돌아온 앱이 스스로 했다. 다른 앱은 다시 이을 때 죽였다. 전원이 나갔으면 보내 줄 앱도 없다.
- 끊긴 지 10초 뒤에 보면(기록을 더한 세 번 모두) 다른 앱의 워커도 잠근 세션을 기다리고 있었다. 분석을 기다리는 사건을 작업으로 등록하려다 멈춘 것이라, 그동안 다른 사건도 분석하지 못한다. 원자료의 `waitingForCutOffSessionAfter10s`에 있다.
- 끝난 사건의 분석 결과는 모두 하나다. 두 번 시도해도 두 번 저장하지 않았다.

## 중계기로 끊었을 때

### 방법

[`RoleFlowTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/RoleFlowTest.java)가 역할마다 앱을 띄운다(WAF 실행기는 둘). DB는 Testcontainers의 PostgreSQL이고 Kubernetes API와 WAF는 대역이다. 실행기는 저마다 [중계기](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/CuttableLink.java)를 거쳐 DB에 붙는다. 한 실행기가 정책을 쓰면 정한 때에 그 실행기의 중계기만 전달을 멈춘다. 어느 쪽에도 연결이 닫혔다고 알리지 않는다.

| 끊는 때     | 그때의 상태                                                       |
| ----------- | ----------------------------------------------------------------- |
| `SAVING`    | 결과를 저장하는 중. 사건 행과 작업 행을 잠근 트랜잭션이 열려 있다 |
| `COMMITTED` | 커밋은 됐는데 앱이 그 답을 받지 못했다                            |
| `WRITTEN`   | 정책을 썼다는 답을 받기 직전. 잠근 것이 없다                      |

사건이 끝나고 끊어 둘 시간이 지나면 다시 잇고, **다른 실행기를 끈 뒤** 새 사건을 만든다. 끊겼던 실행기가 일하지 않으면 새 사건은 멈춘다. 일마다 60초를 기다린다. lease는 앱의 기본값(30초)이다.

### 결과

조건마다 한 번씩 돌렸다. 시각은 끊은 때부터 센 초다. "못 함"은 60초를 기다려도 일어나지 않은 것이다.

| 넣은 제한 | 끊은 시간 | 끊는 때     | DB가 세션을 닫음 | 이어받음  | 사건이 끝남 | 끊겼던 실행기가 돌아옴(이은 뒤) | 원자료                                  |
| --------- | --------- | ----------- | ---------------- | --------- | ----------- | ------------------------------- | --------------------------------------- |
| 없음      | 40초      | `SAVING`    | 못 함            | 보지 못함 | 보지 못함   | 보지 못함                       | [`none-40s`](results/none-40s.json)     |
| 없음      | 40초      | `COMMITTED` | -                | -         | 0.2         | 못 함                           | [`none-40s`](results/none-40s.json)     |
| 없음      | 40초      | `WRITTEN`   | -                | 30.2      | 30.3        | 못 함                           | [`none-40s`](results/none-40s.json)     |
| DB만      | 40초      | `SAVING`    | 20.0             | 29.9      | 30.2        | 못 함                           | [`idle-40s`](results/idle-40s.json)     |
| DB만      | 40초      | `COMMITTED` | -                | -         | 0.2         | 못 함                           | [`idle-40s`](results/idle-40s.json)     |
| DB만      | 40초      | `WRITTEN`   | -                | 30.1      | 30.3        | 못 함                           | [`idle-40s`](results/idle-40s.json)     |
| 앱만      | 40초      | `SAVING`    | 못 함            | 보지 못함 | 보지 못함   | 보지 못함                       | [`socket-40s`](results/socket-40s.json) |
| 앱만      | 40초      | `COMMITTED` | -                | -         | 0.2         | 10.0                            | [`socket-40s`](results/socket-40s.json) |
| 앱만      | 40초      | `WRITTEN`   | -                | 30.1      | 30.3        | 10.1                            | [`socket-40s`](results/socket-40s.json) |
| 둘 다     | 40초      | `SAVING`    | 20.1             | 30.0      | 30.3        | 10.0                            | [`both-40s`](results/both-40s.json)     |
| 둘 다     | 40초      | `COMMITTED` | -                | -         | 0.2         | 10.0                            | [`both-40s`](results/both-40s.json)     |
| 둘 다     | 40초      | `WRITTEN`   | -                | 30.1      | 30.3        | 10.1                            | [`both-40s`](results/both-40s.json)     |
| 둘 다     | 120초     | `SAVING`    | 20.1             | 30.0      | 30.2        | 5.1                             | [`both-120s`](results/both-120s.json)   |
| 둘 다     | 120초     | `COMMITTED` | -                | -         | 0.2         | 5.0                             | [`both-120s`](results/both-120s.json)   |
| 둘 다     | 120초     | `WRITTEN`   | -                | 30.1      | 30.3        | 0.3                             | [`both-120s`](results/both-120s.json)   |

- 이어받은 시각은 `CHANGE_POLICY`의 두 번째 시도가 시작된 때다. `COMMITTED`는 작업이 이미 끝나 두 번째 시도가 없다. 다른 실행기가 다음 작업부터 이어 갔다.
- 끝난 사건에서는 모두 정책이 두 번(바꾸기, 되돌리기) 바뀌었다. 테스트가 확인한다.
- `none`과 `socket`의 `SAVING`은 세션이 닫히기를 기다리다 실패해서 그 뒤를 보지 못했다.
- `없음`에서 끊겼던 실행기가 돌아오지 못한 것은 중계기 때문이다. 중계기는 DB의 답을 대신 받고 버려서, TCP가 다시 보내지 않는다. 실제로 끊기면 위의 `saving`처럼 돌아온다.
- 돌아오는 데 걸리는 시간은 다시 이은 때 기다리던 답이 언제 시간 초과되는지에 달렸다. 위의 값보다 길 수 있다.

## 평소에 이 제한에 걸리는가

로그 폭주 시험의 가짜 로그를 앱에 읽히면서 5분 동안 `pg_stat_activity`를 0.02초쯤마다 읽었다([원자료](results/longest-under-flood.json)). 로그는 미리 쌓아 뒀다. 앱은 처음에 49,663건을 20.3초에 읽어 저장했고, 1분 쉬고 거의 같은 구간을 다시 읽기를 세 번 더 했다([호출 기록](results/flood-calls.jsonl)). 끝났을 때 DB에 있던 로그는 49,668건이다. 재기 시작한 것은 첫 읽기가 시작되고 1~2초 뒤다.

|                                    | 가장 길었던 때 | 제한 |
| ---------------------------------- | -------------- | ---- |
| 답을 기다린 질의                   | 0.154초        | 30초 |
| 트랜잭션을 연 채 아무것도 안 한 때 | 0.026초        | 20초 |

앱 로그에 연결이 끊겼다는 경고는 없었다(로그는 저장소에 두지 않았다). 이 앱은 로그를 읽어 사건을 만드는 일만 했다. 다른 역할은 이렇게 재지 않았고, 이 설정으로 자동 테스트가 모두 통과한 것까지만 봤다. DB에 쌓인 양이 훨씬 많을 때도 보지 않았다.

## 다시 하기

Docker가 떠 있어야 한다. 저장소 루트에서 돌린다. 패킷을 버리는 시험은 한 번에 1~4분 걸린다. `kindest/node` 이미지의 `iptables`를 쓴다.

```sh
docker build -f services/control-plane/Dockerfile -t defenseloop-probe/control-plane:local .
uv run --project services/agent python experiments/probe-db-connection-cut/packets.py saving both 60 experiments/probe-db-connection-cut/results/packets-saving-both.json
```

중계기로 하는 시험은 JDK도 있어야 하고, 한 번에 3~7분 걸린다.

```sh
python experiments/probe-db-connection-cut/run.py both 40 experiments/probe-db-connection-cut/results/both-40s.json
```

제한을 고르는 인자는 둘 다 `none`, `idle`(DB만), `socket`(앱만), `both`(앱의 기본값 그대로)다. 평소 테스트에서는 `SAVING`만, 이어받을 때까지만 끊는다.

평소에 가장 오래 걸린 때는 [로그 폭주 시험](../run-log-flood-local/README.md)의 서버와 앱을 차례로 띄우고, 앱이 뜨자마자 잰다. `DATABASE_URL`에는 앱 로그에 찍힌 컨테이너의 주소를 넣는다. 서버의 설정은 [`results/flood-run.json`](results/flood-run.json)에 있다.

```sh
just flood-server <새 폴더> --start-in -640 --calls-per-second 1000
just flood-app
uv run --project services/agent python experiments/probe-db-connection-cut/longest.py 300 experiments/probe-db-connection-cut/results/longest-under-flood.json
```

## 한계

- 조건마다 한 번씩만 돌렸다.
- 중계기는 끊긴 동안에도 새 TCP 연결을 받아 주고 답만 하지 않는다. 노드가 끊기면 연결부터 되지 않는다.
- 중계기는 끊을 때 있던 연결을 다시 이어도 살리지 않는다. DB가 세션을 닫은 뒤에 이은 것과 같고, [kind에서 본 것](../run-kind-failover/README.md#커밋하는-중에-통신만-끊기면-이어받지-못한다)도 그랬다.
- 패킷을 버리는 시험은 분석 작업으로만 했다. WAF와 Kubernetes 정책을 쓰는 실행기는 중계기로만 봤다. 정책을 쓰기 전에 의도를 남기는 커밋의 답을 못 받은 경우는 하지 않았다.
- `poweroff`는 앱 컨테이너를 죽인 것이다. 진짜로 전원을 끊은 것은 아니다.
- 앱 둘과 DB가 한 PC에 있다. EKS와 RDS에서는 하지 않았다.
- 커밋하기 전의 코드로 쟀다. 바탕 커밋은 결과 파일의 `commit`에 있다. `none`은 고치기 전 설정이 아니라, 고친 앱에서 두 제한을 0으로 덮은 것이다.
