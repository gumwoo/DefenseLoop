# kind에서 장애 복구

정책을 적용하는 중에 실행기 Pod와 노드를 죽이고, 다른 노드의 실행기가 lease(30초)가 지난 뒤 이어받는지 봤다. 모델이 꺼졌을 때 규칙 분석으로 넘어가는지도 봤다(기획서 13절 "장애"). 2026-12-25에 개인 PC의 kind에서 돌렸다.

- 실행기나 노드를 죽이면 약 30초 뒤 다른 실행기가 이어받았다. 정책은 정한 횟수만 바뀌었고, 승인한 사건 여섯 건은 모두 기대한 상태로 끝났다. 그 가운데 둘은 DB 세션을 직접 끊어 준 뒤에 끝났다.
- **정책을 쓴 결과를 커밋하는 중에 노드의 통신만 끊기면 이어받지 못했다**(120초를 기다렸다). 통신이 돌아온 뒤에도 끊겼던 실행기는 일하지 않았다. DB와 JDBC의 시간 제한을 함께 넣고 30초쯤 끊어 보니 둘 다 풀렸다. 이 시험에서는 시험용 클러스터에만 넣었다. 그 뒤 기본 구성에 넣었다([TS-007](../../docs/troubleshooting/TS-007-db-cut-leaves-lock-and-stuck-worker.md)). kind에서는 다시 돌리지 않았다.
- 모델에 닿지 못한 사건 여섯 건은 모두 규칙이 분석해 승인 대기까지 갔다.

## 결과

장애마다 한 번씩 돌렸다. 이어받은 시간은 장애를 일으킨 때부터 다른 시도가 작업을 청구한 때까지다. lease가 끝나는 시각에서 거꾸로 계산해, 실제보다 최대 0.4초쯤 길게 나온다. 쓰기는 API 서버의 감사 로그에서 셌다.

| 장애                                | 이어받은 시간               | 받아들여진 쓰기(기대) | 끝난 상태      | 원자료                                             |
| ----------------------------------- | --------------------------- | --------------------- | -------------- | -------------------------------------------------- |
| `node-killed` 정책을 쓴 뒤 노드     | 28.7초                      | 2(2)                  | `ROLLED_BACK`  | [`run`](results/run/report.json)                   |
| `node-killed` 되돌리는 중 실행기 둘 | 28.9초                      | 위와 같은 사건        | 위와 같은 사건 | [`run`](results/run/report.json)                   |
| `pod-killed`                        | 29.2초                      | 2(2)                  | `ROLLED_BACK`  | [`run`](results/run/report.json)                   |
| `node-cut`                          | **못 함**(120초를 기다렸다) | 2(2)                  | `ROLLED_BACK`  | [`run`](results/run/report.json)                   |
| `node-cut`, 시간 제한을 넣고        | 29.1초                      | 2(2)                  | `ROLLED_BACK`  | [`run-timeouts`](results/run-timeouts/report.json) |
| `late-write`                        | 27.9초                      | 1(1), 409로 거절 1    | `RESOLVED`     | [`run`](results/run/report.json)                   |

- lease는 장애를 일으키기 1~2초 전에 시작했다. 그래서 30초보다 조금 짧다.
- 통신은 이어받을 때까지 끊어 뒀다. `node-cut`은 121.5초, 시간 제한을 넣고 한 것은 29.9초다.
- `node-cut`은 120초 뒤에 그 실행기의 DB 세션을 직접 끊어 주자 이어받았다. 그 뒤로는 정상으로 끝났다.
- `late-write`에서는 이어받은 쪽이 먼저 썼고, 길을 연 지 23.2초 뒤 도착한 늦은 쓰기를 API 서버가 409로 거절했다.
- `late-write`는 두 번 했다. 첫 번째는 앞의 `node-cut`에서 끊겼던 실행기가 멈춰 있어 이어받을 실행기가 없었다. 장애가 뜻대로 일어나지 않은 것이라 결과로 세지 않는다. `report.json`에는 `fault_took_effect: false`로 남아 있다. 그 사건은 드라이버가 얼렸던 실행기의 DB 세션을 끊고 얼린 것을 풀자, 그 실행기가 다시 시도해 `RESOLVED`로 끝났다.
- 승인은 사용자가 맡겨 Claude가 콘솔에서 눌렀다. 감사 로그의 사유에 적혀 있다.
- 두 결과 폴더는 같은 DB를 차례로 덤프한 것이다. 그래서 `run/report.json`에는 그 뒤에 승인한 사건이 `VALIDATED`로, `run-timeouts/report.json`에는 앞 실행의 쓰기 9건이 `app_writes_before_first_fault`로 나온다. `writes_by_others`(`run` 1건, `run-timeouts` 2건)는 시험 사이에 `local-policy-reset`으로 정책을 되돌린 것이다.

### 커밋하는 중에 통신만 끊기면 이어받지 못한다

실행기를 결과를 커밋하는 트랜잭션 안에 세워 두고 끊었다. 두 가지가 이어서 일어났다.

1. **DB에 잠금이 남는다.** 끊긴 실행기의 세션이 `idle in transaction`으로 남았고, lease가 지나도 작업은 `RUNNING` 그대로였다([그때 읽은 것](results/run/node-cut-stuck.txt)). 코드로 보면 이 트랜잭션은 사건 행과 작업 행을 잡고 있고, 청구는 잠긴 행을 건너뛴다(`SKIP LOCKED`). 세션을 끊자 1초 안에 다른 실행기가 청구했다. 놀고 있는 트랜잭션을 닫는 설정(`idle_in_transaction_session_timeout`)은 기본이 꺼짐이고, 로컬 매니페스트도 바꾸지 않는다. 노드를 죽였을 때는 커널이 연결을 닫아 줘서([DB 로그](results/postgres-sessions.log)의 `unexpected EOF`) 이런 일이 없었다.
2. **끊겼던 실행기가 돌아오지 않는다.** 끊긴 사이에 DB가 세션을 닫았고, 닫았다는 신호는 실행기에 닿지 않았다. 통신이 돌아온 뒤에도 워커 스레드는 옛 연결에서 `INSERT`의 답을 기다렸다. 마지막으로 받은 지 483초가 지난 뒤에도 그대로여서 프로세스를 끝내고 다시 띄웠다. 그동안 Pod는 `Ready`였다([스레드와 연결](results/run/stuck-executor.txt)). pgjdbc의 `socketTimeout`은 기본이 0이라 끝없이 기다린다([pgjdbc 문서](https://jdbc.postgresql.org/documentation/use/)).

그래서 DB 쪽만 고치면 1은 풀려도, 오래 끊겼을 때 2가 생길 수 있다. 여기서는 120초 뒤에 세션을 직접 끊었을 때 생겼다. 세션이 남아 있었으면 TCP가 답을 다시 보내 스스로 돌아왔을 수 있다. 그 뒤 [60초를 끊어 보니](../probe-db-connection-cut/README.md#패킷을-버렸을-때) 그랬다. 두 값을 함께 넣고 다시 했다.

| 넣은 곳                      | 값                                          | 시험에서 일어난 일                                                                                                                                           |
| ---------------------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 실행기의 DB 계정             | `idle_in_transaction_session_timeout = 20s` | 끊은 지 20.0초 뒤 DB가 그 세션을 닫았다. lease가 지나자 다른 실행기가 이어받았다                                                                             |
| 실행기의 접속 주소(`DB_URL`) | `socketTimeout=30`                          | 끊은 지 29.1초 뒤 `Read timed out`으로 빠져나왔고([로그](results/run-timeouts/defenseloop-failover-worker.log)), 사건이 끝난 뒤 보니 다시 작업을 묻고 있었다 |

- 20초는 lease(30초)보다 짧게 잡은 값이다. 30초는 HikariCP가 권하는 최솟값이다("가장 긴 트랜잭션의 2~3배와 30초 중 긴 쪽", [Rapid Recovery](https://github.com/brettwooldridge/HikariCP/wiki/Rapid-Recovery)). 다른 값은 재 보지 않았다.
- 끊어 둔 시간이 29.9초다. DB는 20.0초, 실행기는 29.1초에 빠져나와 둘 다 통신이 돌아오기 전에 작동했다. 더 오래 끊어 보지는 않았다.
- 한 가지만 넣고는 돌려 보지 않았다. 한 가지만 넣었을 때와 더 오래 끊었을 때는 그 뒤 [따로 쟀다](../probe-db-connection-cut/README.md). kind에서 잰 것은 아니다.
- 직접 끊지 않으면 얼마나 막혀 있는지는 재지 않았다. 이번에는 DB가 보낸 답을 확인받지 못한 채 끊겼으므로, 커널이 다시 보내기를 그만둘 때까지 약 15분을 막혀 있었을 것이다(예측. 노드의 `tcp_retries2`가 15이고, [커널 문서](https://docs.kernel.org/networking/ip-sysctl.html)는 이때 924.6초를 하한으로 적는다). 주고받던 것이 없을 때 끊겼다면 7200초 뒤에야 확인하기 시작한다(`tcp_keepalives_idle`, [읽은 값](results/usual-cluster-after.txt)).

### 모델이 꺼졌을 때

모델 서버를 켜지 않은 채 사건 여섯 건을 만들었다. 모두 모델 호출이 세 번 `MODEL_UNAVAILABLE`로 끝난 뒤 규칙이 분석했고, 승인 대기까지 갔다. 여섯 건 모두 사건이 생긴 뒤 약 2분 36초가 걸렸고, 그 가운데 첫 실패부터 규칙 분석까지가 90초다([호출 기록](results/run/model-calls.jsonl), [상태 기록](results/run/transitions.jsonl)). 에이전트는 모델 서버에 연결하지 못했다고 남겼다([로그](results/run/agent.log)의 `URLError`).

### Kubernetes가 노드를 옮기는 때

실행기가 있는 노드를 죽이고 7분을 봤다([시각표](results/run/timeline.jsonl)의 마지막).

| 죽인 뒤 | 일어난 일                                                         |
| ------- | ----------------------------------------------------------------- |
| 45.6초  | 노드가 `Unknown`이 됐다. 그 전까지는 `Ready`로 보였다             |
| 345.7초 | 그 노드의 Pod를 지우기 시작하고, 대신할 Pod를 만들었다(`Pending`) |

앞의 `node-killed`에서 이어받은 것은 28.7초라, Kubernetes가 노드가 죽은 것을 알기도 전이다. 노드마다 실행기를 하나씩 미리 띄워 두지 않았으면 5분 45초를 넘게 기다렸을 것이다(예측). 대신할 Pod는 실행기를 노드마다 하나로 정해 둔 데다 남은 worker가 하나뿐이라, 관찰이 끝날 때까지 뜨지 못했다.

## 평소 쓰는 kind는 지우지 않는다

노드를 죽이려면 노드가 더 있어야 하는데, kind는 떠 있는 클러스터에 노드를 더하지 못한다([kind 이슈 3205](https://github.com/kubernetes-sigs/kind/issues/3205)). 그래서 이름이 다른 시험용 클러스터(`defenseloop-failover`)를 따로 만들고, 그동안 평소 쓰는 `defenseloop`는 멈춰 둔다.

|                                         | 따로 만든다(고른 것) | 지우고 다시 만든다                                                           |
| --------------------------------------- | -------------------- | ---------------------------------------------------------------------------- |
| DB의 사건 30건, 감사 로그 99건          | 남는다               | 지워진다. `pg_dump`로 백업했다가 되살려야 한다                               |
| 문서 색인 360조각                       | 남는다               | 지워진다. 되살리거나 `just local-knowledge-index`로 다시 만든다(Ollama 필요) |
| WAF 정책(ConfigMap), DB 계정의 비밀번호 | 남는다               | 지워진다. 비밀번호는 `just local-roles`가 새로 만든다                        |
| 평소 쓰는 클러스터의 노드 수            | 하나 그대로          | 셋. 평소에도 메모리를 더 쓴다                                                |

건수는 [2026-12-25에 읽은 값](results/usual-cluster.txt)이다. 멈췄다 켜도 남는다고 보는 근거는 둘이다. 노드의 `/var`가 Docker 볼륨이고, 노드 컨테이너가 2026-12-23에 다시 시작했는데 2026-12-18에 만든 노드 객체가 그대로 있다. DB는 그 뒤에 만들어서 같은 방법으로 확인하지 못했다. 그래서 `up.sh`가 멈추기 전에 DB를 백업하고, 백업을 끝까지 읽어 본다.

시험을 마치고 다시 켜니 표 21개의 행 수가 모두 백업과 같았다([읽은 값](results/usual-cluster-after.txt)). 노드 주소는 바뀌어서 로그 수집기와 실행기가 뜨지 못했고, `just local-roles`를 다시 돌리자 떴다(NetworkPolicy에 주소가 들어 있다). 이때 이미지도 시험하려고 새로 빌드한 것으로 바뀌었다. `down.sh`가 주소를 견줘 이 명령을 알려 준다.

## 실행기를 정해 둔 지점에 세우는 방법

정책을 쓰고 결과를 커밋하기까지는 아주 짧아서, 눈으로 보고 죽일 수 없다. DB에서 테이블 하나를 `SHARE`로 잠가 실행기를 그 지점에 세운다. 읽기는 막히지 않고 넣기만 막힌다. 앱 코드는 바꾸지 않는다.

| 잠그는 테이블         | 서는 지점                                     |
| --------------------- | --------------------------------------------- |
| `policy_write_intent` | 정책을 쓰거나 되돌리기 직전(의도를 남기는 때) |
| `policy_revision`     | 정책을 쓰거나 되돌린 뒤, 결과를 커밋하기 직전 |

EKS 회차의 종료 절차 1번(되돌리는 중에 멈추기)도 이 방법으로 한다. 사건이 `VERIFYING`일 때 `policy_write_intent`를 잠그면, 되돌리기가 `ROLLING_BACK`에서 정책을 쓰기 전에 선다. 실행기를 모두 끝낸 뒤 잠금을 푼다. 테이블 소유자 계정이 필요하다.

막힌 실행기의 트랜잭션은 사건 행과 작업 행을 잠그고 있다. 실제로는 아주 짧은 순간을 길게 늘인 것이라, 죽인 뒤 잠금이 풀리는 데 걸린 시간은 평소 장애에서 늘 나오는 값이 아니다.

## 장애

사건 넷을 만들고 하나에 하나씩 맡긴다. 승인도 하나씩 받는다. 한 번에 모두 승인하면 도중에 깨졌을 때 나머지가 장애 없이 끝나 버린다. 앞의 셋은 정상 요청에 걸리는 규칙(942100)이 목록에서 빠진 상황을 만들어, 재검증에서 되돌아가게 한다.

| 이름              | 공격       | 장애                                                                                              | 볼 것                                                                        |
| ----------------- | ---------- | ------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `node-killed`     | SQL 인젝션 | 정책을 쓴 뒤 커밋하기 전에 노드를 `docker kill`로 죽인다. 되돌리는 중에는 실행기 둘을 모두 끝낸다 | Pod가 옮겨지기 전에 이어받는다. `ROLLING_BACK`에서 멈췄다가 한 번만 되돌린다 |
| `pod-killed`      | SQL 인젝션 | 같은 때 실행기 프로세스를 `SIGKILL`로 끝낸다                                                      | 다른 실행기가 다시 쓰지 않고 이어 간다                                       |
| `node-cut`        | SQL 인젝션 | 같은 때 노드의 통신만 끊는다. 실행기는 살아 있다                                                  | 이어받는지, DB에 남은 세션이 막는지                                          |
| `late-write`      | XSS        | 쓰는 요청이 API 서버에 늦게 닿는다. 그사이 다른 실행기가 이어받아 먼저 쓴다                       | 늦은 쓰기를 API 서버가 409로 거절한다                                        |
| 넷 모두           |            | 모델 서버를 켜지 않은 채 만든다                                                                   | 모델에 닿지 못해 세 번 실패한 뒤 규칙이 분석하고, 사건이 남는다              |
| 마지막(사건 없음) |            | 노드를 죽이고 7분을 본다                                                                          | 노드가 `NotReady`가 되는 때와 Pod가 옮겨지기 시작하는 때                     |

- 중복은 앱의 기록이 아니라 API 서버의 감사 로그로 센다. 정책을 쓴 요청마다 어느 Pod가 보냈고 어떤 답을 받았는지 남는다. 앞의 셋은 적용과 되돌리기가 한 번씩, `late-write`는 적용이 한 번이어야 한다. 사건이 끝난 뒤에 도착한 쓰기도 그 사건의 것으로 센다.
- 유실은 승인한 사건이 기대한 상태(`ROLLED_BACK` 셋, `RESOLVED` 하나)로 끝났는지, `READY`나 `RUNNING`으로 남은 작업이 없는지로 본다. `MANUAL_REQUIRED`로 끝나면 기대와 다른 것이다.
- `report.json`은 셋을 나눠 적는다. 장애가 일어나지 않았거나 도와줘서 끝난 것이 정상으로 읽히지 않게 한다.
  - `fault_took_effect`: 정한 횟수만큼 이어받았다. `late-write`는 죽은 실행기의 쓰기가 409로 거절된 것까지 있어야 한다.
  - `recovered_unaided`: DB 세션을 끊어 주지 않아도 이어받았다.
  - `no_duplicate_no_loss`: 기대한 상태로 끝났고, API 서버가 받아들인 쓰기와 앱의 기록이 정한 횟수와 같다.
- `node-killed`를 먼저 한다. 실행기 둘을 함께 죽이므로 이어받는 시간에 컨테이너가 다시 뜨는 시간이 들어간다. kubelet은 자꾸 죽은 컨테이너를 점점 늦게 띄우고, 10분 동안 멀쩡하면 대기를 되돌린다([Pod 수명](https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/)). 그래서 둘 다 10분 넘게 떠 있을 때 시작한다.
- Pod를 `kubectl delete`로 지우지 않는다. `SIGTERM`이 먼저 가서 앱이 하던 일을 정리할 수 있다.
- 에이전트의 문서 검색은 끈다. 새 DB에는 색인이 없어, 켜 두면 모델을 부르기 전에 검색에서 실패한다. 모델이 꺼져서 넘어간 것인지 알 수 없게 된다.

### 노드 장애를 흉내 내는 방법

| 방법                             | 프로세스                            | 연결                                                         | 쓰는 곳       |
| -------------------------------- | ----------------------------------- | ------------------------------------------------------------ | ------------- |
| `docker stop`                    | `SIGTERM` 뒤 유예, 그다음 `SIGKILL` | 정리하고 닫을 틈이 있다                                      | 안 쓴다       |
| `docker kill`                    | 바로 `SIGKILL`                      | 커널이 바로 닫는다. 예행연습에서 DB 세션 둘이 곧 사라졌다    | `node-killed` |
| `iptables`로 노드 밖 통신을 버림 | 살아 있다                           | 아무것도 오가지 않는다. 전원이나 네트워크가 끊긴 것에 가깝다 | `node-cut`    |
| `docker pause`                   | cgroup째로 얼고, 풀면 이어서 돈다   | 프로세스만 언다. 30초 동안 커널이 패킷을 세 번 다시 보냈다   | `late-write`  |

[stop](https://docs.docker.com/reference/cli/docker/container/stop/), [kill](https://docs.docker.com/reference/cli/docker/container/kill/), [pause](https://docs.docker.com/reference/cli/docker/container/pause/), [cgroup freezer](https://docs.kernel.org/admin-guide/cgroup-v2.html)의 설명을 읽고, `docker stop`을 뺀 셋은 [예행연습](results/rehearsal/timeline.jsonl)에서 해 봤다. kind 노드는 `docker stop`의 유예가 [1초](results/usual-cluster-after.txt)라 그냥 멈추면 강제로 끝난다. `up.sh`는 60초를 준다. `late-write`는 Martin Kleppmann의 펜싱 토큰 예와 같은 순서다([etcd의 재현](https://github.com/etcd-io/etcd/tree/main/contrib/lock)).

## 메모리

Docker VM은 7.65GiB다. 평소 쓰는 노드의 cgroup에서 읽은 값은 2,415MiB다([원자료](results/usual-cluster.txt)). 시험용은 여기에 worker 두 개와 실행기 하나가 더 붙는다. 같은 노드에서 읽은 값으로 치면 worker 하나에 kubelet, containerd, kindnet, kube-proxy가 183MiB(RSS), 실행기 하나가 약 300MB(`crictl stats`)다. 그래서 시험용은 3GiB쯤 쓸 것으로 봤고, `docker stats`로 읽은 세 노드의 합은 약 2.8GiB였다([원자료](results/test-cluster-memory.txt)). 둘을 함께 띄우면 VM의 7할쯤이고, 여기에 이미지 빌드와 파일 캐시가 더해지므로 평소 쓰는 쪽을 멈춘다. `up.sh`는 VM에 남은 메모리가 4GiB보다 적으면 시작하지 않는다.

## 돌리는 순서

```sh
work=C:/Users/<이름>/AppData/Local/Temp/defenseloop-failover   # 저장소 밖
bash experiments/run-kind-failover/up.sh "$work" C:/DefenseLoop/.env
export KUBECONFIG="$work/kubeconfig"
driver="uv run --project services/agent python experiments/run-kind-failover/failover.py"
results=experiments/run-kind-failover/results

$driver rehearse $results/rehearsal     # 사건 없이 잠금과 장애가 되는지 먼저 본다
$driver incidents $results/run          # 사건 넷이 승인 대기까지 간다
$driver faults $results/run             # 먼저 띄워 둔다. 승인할 사건을 하나씩 알려 준다
$driver relocate $results/run           # 이번에는 아래의 run-timeouts까지 마친 뒤에 돌렸다
$driver report $results/run
bash experiments/run-kind-failover/down.sh "$work"
```

`rehearse`와 `incidents`의 결과 폴더는 비어 있어야 한다. 저장소에는 이번 결과가 들어 있으므로, 다시 돌릴 때는 `results`를 다른 폴더로 바꾼다.

지금 앱에는 두 시간 제한이 기본으로 들어 있다. `node-cut`이 이어받지 못하는 것을 다시 보려면 제한이 없던 `02006b2`로 띄운다. 아래는 그때 두 값을 따로 넣은 절차다.

시간 제한을 넣고 `node-cut`을 다시 할 때는 정책을 되돌리고 두 값을 넣은 뒤, 결과 폴더를 `results/run-timeouts`로 바꿔 `incidents`와 `faults`에 `node-cut`만 준다.

```sh
just kind_cluster=defenseloop-failover local-policy-reset
k="kubectl --context kind-defenseloop-failover -n defenseloop"
$k exec postgres-0 -- psql -U defenseloop -d defenseloop -c "ALTER ROLE defenseloop_waf_executor SET idle_in_transaction_session_timeout = '20s'"
$k set env deployment/waf-executor DB_URL='jdbc:postgresql://postgres:5432/defenseloop?socketTimeout=30'
```

- 콘솔은 다른 창에서 연다. 그 창에도 `KUBECONFIG`를 준 뒤 `just kind_cluster=defenseloop-failover local-console`을 돌린다.
- 승인은 콘솔에서 장애마다 한 번씩 한다. `faults`가 떠 있을 때만 승인한다. 승인하고 4~41초 뒤에 정책을 썼으므로, 승인한 뒤에 띄우면 장애를 일으킬 때를 놓친다.
- 도중에 깨지면 그 장애만 다시 한다. `incidents <폴더> <이름>`이 경로를 바꿔 새 사건을 만들고, `faults <폴더> <이름>`부터 이어 간다. 대응이 끝나지 않은 사건이 있거나 바뀐 정책이 남아 있으면 `incidents`가 멈춘다. 정책은 `just kind_cluster=defenseloop-failover local-policy-reset`으로 되돌린다. `report`에는 깨진 것도 남는다.
- `up.sh`는 평소 쓰는 `defenseloop`를 멈추고, `down.sh`는 시험용을 지운 뒤 다시 켠다. `up.sh`가 평소 kind를 멈춘 뒤에 깨져도 `down.sh`로 되돌린다. 시험용 DB와 로그는 되살릴 수 없다.

## 한계

- `node-cut`에서 막힌 것은 사건 행과 작업 행을 잠근 트랜잭션 안에서 통신이 끊겼기 때문이다. 잠그지 않은 때 끊긴 경우는 여기서 시험하지 않았다. 그 뒤 [테스트 안의 중계기로](../probe-db-connection-cut/README.md#중계기로-끊었을-때) 보니 시간 제한이 없어도 lease가 지나면 이어받았다. 시험은 잠금으로 그 순간을 늘려 만들었다. 실제로는 그 구간이 아주 짧아 드물게 일어날 것이다(예측). 얼마나 드문지는 재지 않았다.
- 장애마다 한 번씩만 돌렸다. EKS와 RDS에서는 하지 않았다.
- 시간 제한을 넣고는 `node-cut`만 다시 했다. 다른 장애와 평소 동작은 이 설정으로 보지 않았다. Kubernetes가 노드를 옮기는 때는 이 설정이 들어간 채로 쟀다.
- 노드 셋이 모두 한 PC의 컨테이너다. 커널과 시계를 함께 쓰므로 시계가 어긋난 경우는 보지 못했다. 노드를 죽여도 커널은 살아 있어 연결을 닫아 준다. 실제 노드의 전원이 나가면 `node-killed`가 아니라 `node-cut`처럼 될 것이다(예측). 닫는 패킷이 나가지 않게 하고 앱을 죽여 보니 [잠금이 남았다](../probe-db-connection-cut/README.md#패킷을-버렸을-때).
- DB와 WAF, API 서버가 있는 노드는 죽이지 않았다.
- 커밋하기 전의 작업 폴더에서 돌렸다. 바탕 커밋과 고친 파일 이름은 `timeline.jsonl`의 "시작"에 있다. 두 번째 `late-write`부터는 끊겼던 실행기가 돌아왔는지와 시간 제한 설정을 적는 기록을 드라이버에 더한 뒤 돌렸다. 시험이 끝난 뒤에는 `fault_took_effect`를 더 엄하게 고치고 `report`를 다시 돌렸다. `up.sh`의 `docker stop -t 60`은 클러스터를 띄운 뒤에 고친 것이라 이번에는 유예 1초 뒤에 강제로 끝났고 PostgreSQL이 켜지면서 복구했다. `down.sh`는 이번에 멈추기 전의 `Ready`를 읽고 앱이 떴다고 잘못 알렸다. 그 뒤에 고쳤다. 고친 것은 `kind`, `docker`, `kubectl`을 가짜로 바꿔 갈래마다 돌려 봤고, 실제 클러스터에서는 돌리지 않았다.
