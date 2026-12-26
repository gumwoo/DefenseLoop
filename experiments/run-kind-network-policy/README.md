# kind에서 네트워크 정책 대응

[네트워크 정책 실행기](../../docs/design/network-policy-response.md)를 실제 클러스터에 올려 권한, 대응, 되돌리기, 이어받기를 보는 시험이다. 2026-12-26에 돌렸고 [결과](#결과)가 아래에 있다.

- 돌릴 곳: 이 PC에 따로 만드는 노드 하나짜리 kind(`defenseloop-network-policy`, `v1.37.0`). [`kind-cluster.yaml`](kind-cluster.yaml)
- 증거: 앱의 기록과 따로, API 서버의 감사 로그에 네트워크 정책을 부른 요청을 모두 남긴다([`audit-policy.yaml`](audit-policy.yaml)). 거절된 요청과 저장하지 않은 요청(dry-run)도 남는다.
- 도구: [`network_policy.py`](network_policy.py). 실행기를 정해 둔 지점에 세우는 부분은 [장애 복구 시험](../run-kind-failover/README.md)의 것을 그대로 쓴다. 클러스터에 돌리기 전에 모의 API 서버에 실제 앱, PostgreSQL, 프로브를 붙여 단계마다 끝까지 돌려 봤다(2026-12-26). 권한, 승인 정책, 정책이 켜지는 시간은 흉내 낸 것이라 그때의 결과는 여기에 싣지 않는다.

## 결과

2026-12-26에 한 번 돌렸다. 앱의 코드는 `a83e432`이고, 매니페스트와 도구는 이 결과와 함께 커밋한 것이다. **예측은 모두 맞았고, 기록의 문구 두 가지가 사실과 달랐다.**

| 시험        | 나온 것                                                                                                                                                            | 원자료                                                   |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------- |
| `admission` | 요청 61건(dry-run 29건)이 모두 기대한 곳에서 받아들여지거나 거절됐다. 승인 정책은 422, RBAC은 403이었고 dry-run도 같았다. 끝난 뒤 `shop`의 정책은 그대로였다       | [`admission.jsonl`](results/admission/admission.jsonl)   |
| `delay`     | 막을 때 20번은 모두 61ms, 열 때 20번은 모두 50ms 안에 바뀌었다. 50ms마다 연결해서 그보다 잘게는 모른다. 40번 가운데 35번은 쓴 뒤의 첫 연결에서 이미 바뀌어 있었다  | [`delay.jsonl`](results/delay/delay.jsonl)               |
| `empty`     | 프로브의 답은 여섯 번 모두 `TIMEOUT`이었고 앱의 판정은 모름이었다. 새 사건은 0건이고, Pod를 되살린 뒤 원래 판정으로 돌아왔다                                       | [`timeline.jsonl`](results/empty/timeline.jsonl)         |
| `timeouts`  | 네 역할 모두 `Read timed out`을 남기고 잠금이 풀린 뒤 다시 물었다. 얼린 실행기의 연결은 20.1초 뒤 DB가 닫았다                                                      | [`timeouts.log`](results/timeouts/timeouts.log)          |
| `netassert` | Kubernetes 1.37에서도 돌았다. 배포한 그대로는 넷 모두 통과, `web`을 더하면 `web-to-ledger`만 실패, Pod가 없으면 `ledger-to-orders`와 `orders-to-ledger`가 실패했다 | [`netassert`](results/netassert)                         |
| 역할 점검   | 93개 통과, 1개 실패. 실패한 것은 에이전트에서 이 PC의 11435로 가는 연결이고, 그 포트에 Ollama가 떠 있지 않았다. 이 시험은 모델을 쓰지 않는다                       | [`local-roles-check.log`](results/local-roles-check.log) |

사건은 하나씩 돌렸다. 쓰기는 API 서버의 감사 로그에서 실행기가 보낸 것만 셌다.

| 사건              | 끝난 상태         | 받아들여진 쓰기 | 승인부터 끝까지 | 본 것                                                                                                                                                               |
| ----------------- | ----------------- | --------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `resolved`        | `RESOLVED`        | 1               | 32.6초          |                                                                                                                                                                     |
| `killed`          | `RESOLVED`        | 1               | 63.7초          | 죽인 지 30.5초 뒤 다시 뜬 실행기가 이어받았다. 정책이 이미 바뀐 것을 보고 다시 쓰지 않았다                                                                          |
| `already-blocked` | `RESOLVED`        | 1               | 32.5초          | 쓰기 전부터 막혀 있었는데 "켜진 것을 확인"으로 남았다(아래). `web`의 라벨을 바꿔 필수 통신 `web-to-orders`도 막혔고, 사유에 다른 목적지에 전부터 있던 문제로 적혔다 |
| `rolled-back`     | `MANUAL_REQUIRED` | 2               | 33.0초          | 필수 통신이 끊긴 것을 보고 되돌렸다. 적용부터 되돌리기까지 23.1초이고, 정책은 `podSelector: {}`로 돌아갔다. 통신이 다시 열렸는지는 시험하지 않았다                  |

- 원자료: [`incidents`](results/incidents)(DB의 기록, 감사 로그, 실행기 로그), [화면](results/console), [클러스터의 버전과 끝난 상태](results/cluster.txt)(도구가 정책과 라벨을 되돌린 뒤다). 이 PC의 폴더 경로는 `<작업 폴더>`로 바꿨다.
- 네 사건 모두 정책이 처음 바뀌기 전에 실행기의 dry-run이 감사 로그에 있다.
- 정책을 느슨하게 한 때부터 사건이 생길 때까지는 46.4~79.0초였다.
- 승인은 사용자가 맡겨 Claude가 콘솔에서 눌렀다. 앱의 감사 로그에는 "시험 담당자의 허락을 받아 도구가 대신 누름"으로 남아 있고, 도구의 기록(`timeline.jsonl`)에는 "사람이 정함"으로 나온다. 사람이 화면을 보고 정하는 데 걸리는 시간은 알 수 없다.
- 화면은 `killed`와 `already-blocked`의 승인하기 전 것을 남기지 못했다. 바꿀 내용은 `resolved`와 같았다.
- 사건을 처리하는 동안의 로그는 실행기 것만 남겼다. control-plane과 로그 수집기, WAF 실행기에 오류가 있었는지는 모른다.
- 콘솔은 `127.0.0.1:8080`으로 열었다. 그 주소로 답하도록 control-plane에만 `DEFENSELOOP_AUTH_CONSOLEHOST=127.0.0.1`을 넣어 다시 띄웠다. 다른 설정은 매니페스트 그대로다.

### 기록이 사실과 다른 곳

앱이 감사 로그에 남기고 콘솔에 보여 주는 `POLICY_ACTIVE`의 문구가 사실과 다르다. 이번 네 사건에서 정책과 사건의 상태는 기대와 같았다. 아래는 고치기 전 앱의 기록이다. 그 뒤에 고쳤고([TS-008](../../docs/troubleshooting/TS-008-policy-active-without-evidence.md)), 고친 앱으로 이 시험을 다시 하지는 않았다.

- **켜진 것을 확인하지 못했는데 확인했다고 적는다.** `already-blocked`에서 정책을 쓰기 전 시험(05:42:17 UTC)의 `web-to-ledger`는 이미 막힘이었다([연결 시험](results/incidents/connectivity.jsonl)). 쓴 뒤에도 막혀 있으니 앱은 "네트워크 정책이 켜진 것을 확인"이라고 적었다([화면](results/console/already-blocked-after.jpg)). 막혀 있던 까닭은 `web`의 라벨이 달라서였다. 이 사건은 정책이 켜졌다는 증거 없이 `RESOLVED`가 됐다. 정책이 실제로 켜지지 않았더라도 같은 기록이 남는다. 쓰기 전 결과가 DB에 있으므로 앱이 가를 수 있다. 코드로 보면 정책과 상관없는 까닭으로 필수 통신이 끊겼을 때도 같은 문구가 남는다.
- **걸린 시간이 짧게 적힌다.** 네 사건 모두 "정책을 바꾼 지 약 5초 뒤에 확인"이다. 정책을 쓴 때부터 이 기록까지는 14.0~14.1초였고, `killed`는 45.1초였다. 앱은 정책을 쓴 때가 아니라 변경 기록을 DB에 저장한 때부터, 확인하는 시험을 시작한 때까지를 잰다. 실행기가 죽으면 이어받은 쪽이 저장하므로 그사이가 빠진다. 켜지기를 기다리는 한도(5분)와 재검증의 한도(10분)도 같은 때부터 세는데, 이것은 [일부러 정한 것](../../docs/design/job-recovery.md)이라 고치지 않았다.

### 연결할 Pod가 없으면

- 이 kind에서는 거절이 아니라 시간 초과로 보인다. [결함 425](https://github.com/kubernetes-sigs/kube-network-policies/issues/425)와 같은 모습이지만, 그 결함 때문인지는 가르지 않았다.
- netassert는 이때도 `web-to-ledger`를 통과로 적는다. 앱은 목적지의 프로브가 답하지 않으므로 모름으로 둔다.
- `empty`의 첫 판정에는 `orders-to-ledger`가 열림으로 나온다. Pod를 없애는 명령보다 2.6초 먼저 시작한 시험이다.

### 다시 돌리기와 내리기

위의 시험이 끝난 뒤, 같은 날 클러스터를 새로 띄워 그때 돌리지 않은 명령을 봤다([기록](results/local-shop-again.log)). 사건은 만들지 않았다.

- `local-shop`을 두 번째로 돌리고, 떠 있는 채로 `local-roles`를 다시 돌려도 통신 정책과 권한은 그대로였다. 역할 점검은 93개 통과, 1개 실패로 처음과 같았다.
- `local-shop-down`은 `shop`, 실행기, 승인 정책을 지웠다. 그 뒤의 점검은 네트워크 정책 실행기를 건너뛰고 59개 통과, 1개 실패였다. 한 번 더 돌려도 성공으로 끝났고, 다시 `local-shop`으로 띄울 수 있었다.
- `deploy/overlays/local/roles`를 먼저 지우면 `local-shop-down`이 다시 띄울 로그 수집기를 찾지 못해 실패로 끝난다. 지울 것은 모두 지운다.
- 실패한 1개는 모두 에이전트에서 이 PC의 11435로 가는 연결이다.
- 기록의 "실행기 → DB" 두 줄은 쓰지 않는다. 아무것도 지우기 전에도 실패해, 재는 쪽이 잘못됐다.

## 평소 쓰는 kind에서 하지 않는 이유

- 평소 쓰는 kind의 DB에는 승인하면 안 되는 시험용 사건이 승인을 기다리고 있다. 여기서 만든 사건을 승인하다 잘못 누를 수 있다.
- 감사 로그와 변경 기록은 지울 수 없게 만들었다. 시험한 기록이 그대로 남는다.
- API 서버의 감사 로그는 클러스터를 만들 때 켜야 한다. 평소 쓰는 kind에는 없다.
- 권한을 일부러 넓히고 네임스페이스의 라벨을 떼는 시험이 있다.

장애 복구 시험 때처럼 평소 쓰는 kind를 멈추지는 않는다. 멈췄다 켜면 노드의 주소가 바뀌어 역할을 다시 띄워야 했다. 대신 메모리를 더 쓴다. Docker VM에 4GiB가 남아 있지 않으면 [`up.sh`](up.sh)가 멈춘다.

## 순서

1. 띄운다. 이미지를 만들고, 클러스터를 만들고, `just local-up`, `local-roles`, `local-shop`, `local-roles-check`를 차례로 돌린다. 점검에서 에이전트의 11434와 11435는 이 PC에 Ollama가 떠 있어야 통과한다. 이 시험은 규칙으로 분석하므로 그 둘은 실패해도 넘어가고, 다른 것이 실패하면 `up.sh`가 실패로 끝난다.

   ```sh
   bash experiments/run-kind-network-policy/up.sh <저장소 밖의 작업 폴더> <.env의 경로>
   export KUBECONFIG=<작업 폴더>/kubeconfig
   ```

2. 사람이 없어도 되는 것을 돌린다. `netassert`는 마지막에 한다. 시험용 서비스의 Pod에 임시 컨테이너를 넣기 때문이다. 끝나면 Pod를 다시 띄운다.

   ```sh
   run="python experiments/run-kind-network-policy/network_policy.py"
   $run admission <결과 폴더>/admission
   $run delay <결과 폴더>/delay
   $run empty <결과 폴더>/empty
   $run timeouts <결과 폴더>/timeouts
   $run netassert <결과 폴더>/netassert <netassert 실행 파일>
   ```

3. 콘솔을 열고(`just kind_cluster=defenseloop-network-policy local-console`) 사건을 하나씩 승인한다. 도구가 승인할 사건을 알려 주고 기다린다. 평소 쓰는 kind의 콘솔도 같은 주소(127.0.0.2:8080)를 쓰므로 먼저 끈다.

   ```sh
   $run incident <결과 폴더>/incidents resolved killed already-blocked rolled-back
   ```

   승인하기 전에 멈추면 정책과 라벨은 도구가 되돌리지만 사건은 남아 다음 사건을 막는다. 콘솔에서 그 사건을 반려한 뒤 해결로 닫고 다시 돌린다. `rolled-back`을 다시 돌릴 때도 앞의 사건을 먼저 닫는다.

4. 지운다. DB와 로그도 함께 없어진다. 결과 폴더에 옮긴 것만 남는다.

   ```sh
   kind delete cluster --name defenseloop-network-policy --kubeconfig <작업 폴더>/kubeconfig
   rm <작업 폴더>/kubeconfig
   ```

## 무엇을 보고, 무엇을 기대하는가

돌리기 전에 적은 그대로다. 표와 글의 기대는 모두 예측이다.

### 권한과 승인 정책(`admission`)

실행기의 계정으로 API 서버를 바로 부른다. 관리자가 그 계정인 척하는 방식(impersonation)이라 토큰을 꺼내지 않는다. 내용마다 dry-run을 먼저 보내고, 기대와 같을 때만 실제로 보낸다. 무엇이 거절했는지(RBAC, 승인 정책, 그 밖)까지 가른다.

| 요청                                                                                                                                                       | 기대(예측)                 |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| `ledger-ingress`에 허용한 출발지만 남기기, `podSelector: {}`로 열기                                                                                        | 받음                       |
| `ipBlock`, 다른 네임스페이스, `from`이 없거나 빈 규칙, 빈 규칙, 규칙이 없음, 다른 포트, 포트 범위, 포트가 없음, 지키는 대상, 나가는 방향, 라벨, annotation | 승인 정책이 거절(HTTP 422) |
| 네임스페이스에서 허용 라벨을 뗀 뒤 바르게 좁히기                                                                                                           | 승인 정책이 거절           |
| 다른 정책 읽기와 고치기, 목록, 만들기, 지우기, 다른 네임스페이스의 정책, Secret 읽기, 네임스페이스 라벨 고치기                                             | RBAC이 거절(HTTP 403)      |
| 실행기에게 `shop`과 `defenseloop`의 `edit` 권한을 일부러 준 뒤 만들기, 지우기, 다른 네임스페이스의 정책 고치기                                             | 승인 정책이 거절           |
| 위의 모두를 dry-run으로                                                                                                                                    | 실제로 보낼 때와 같음      |

- 거절될 때의 상태 번호와 dry-run은 [Kubernetes 1.37의 소스](https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/apiserver/pkg/admission/plugin/policy/validating/dispatcher.go)([상태 번호](https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/apiserver/pkg/admission/plugin/policy/validating/policy_decision.go))와 [문서](https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run)를 보고 적었다. 승인 정책이 dry-run에서도 돈다고 바로 적은 문장은 찾지 못했다.
- 승인 정책은 어느 정책을 고칠지는 가리지 않는다. RBAC까지 넓히면 `shop`의 다른 정책도 같은 모양 안에서 고칠 수 있다.

### 막히는 데 걸리는 시간(`delay`)

`web`에서 `ledger`로 50ms마다 새로 연결하면서 정책을 20번 열고 20번 막는다. API 서버가 쓰기를 받은 때부터, 결과가 바뀐 뒤의 첫 연결까지를 잰다. 둘은 같은 커널의 시계를 쓴다.

- 기대(예측): 40번 모두 1.5초 안에 바뀐다. 얼마인지는 예측하지 않는다.
- 하나라도 1.5초를 넘기면 앱이 정책이 켜지기를 기다리는 방식(5초마다 다시 시험)을 다시 본다.

### 연결할 Pod가 없는 Service(`empty`)

`ledger`의 Pod를 0개로 줄이고 `orders`와 `web`에서 연결한다. 거절 응답이 사라져 시간 초과로 보이는 [결함](https://github.com/kubernetes-sigs/kube-network-policies/issues/425)이 우리 kind에 있는지 본다. 이 결함은 v1.1.3(2026-11-02)에서 고쳐졌고 kind의 최신 릴리스 v0.33.0(2026-08-26)은 그보다 앞선다.

- 기대(예측): 프로브의 답은 `REFUSED`나 `TIMEOUT`이다. 어느 쪽이든 앱의 판정은 막힘이 아니라 모름이고, 새 사건은 생기지 않는다. Pod를 되살리면 원래 판정으로 돌아온다.

### netassert와 프로브(`netassert`)

같은 매트릭스를 세 상태에서 둘 다 돌린다.

| 상태                     | netassert(예측)                                                                      | 앱의 판정(예측)               |
| ------------------------ | ------------------------------------------------------------------------------------ | ----------------------------- |
| 배포한 그대로            | 네 시험 모두 통과                                                                    | 허용한 둘은 열림, 나머지 막힘 |
| `ledger-ingress`에 `web` | `web-to-ledger`만 실패                                                               | `web-to-ledger`가 열림        |
| `ledger`의 Pod가 없음    | `web-to-ledger`는 통과(막힌 것으로 봄), 나머지 셋 가운데 `ledger`가 나오는 둘은 실패 | `ledger`로 오는 통신은 모름   |

- 도구는 프로브의 답(연결됨, 시간 초과, 거절)까지만 옮긴다. 앱의 판정은 `empty`와 `incident`의 기록에서 본다.
- netassert v2.1.8은 Kubernetes 1.25~1.35에서 시험했다고 적는다([README](https://github.com/controlplaneio/netassert/tree/v2.1.8)). 1.37은 그 밖이라 돌지 않을 수 있다. 돌지 않으면 그대로 적고 판정에는 쓰지 않는다([ADR-013](../../docs/adr/ADR-013-own-connectivity-probe.md)).
- 배포된 실행 파일은 스캐너 이미지를 `latest`로 받는다. [빌드 설정](https://github.com/controlplaneio/netassert/blob/v2.1.8/.goreleaser.yaml)이 이미지의 버전을 넣지 않아서다. 버전과 digest를 적어서 준다.
- 시험마다 기다리는 시간은 기본 15초이고 노드가 그 이미지를 받는 시간도 들어간다([코드](https://github.com/controlplaneio/netassert/blob/v2.1.8/internal/engine/run_tcp.go)). 도구가 매트릭스의 사본에 120초를 적어 준다. 원본에 적으면 앱이 모르는 항목이라며 시작하지 않는다.

### 사건(`incident`)

| 사건              | 만드는 방법                                                                                                   | 끝난 상태(예측)   | 받아들여진 쓰기(예측) |
| ----------------- | ------------------------------------------------------------------------------------------------------------- | ----------------- | --------------------- |
| `resolved`        | `ledger-ingress`에 `web`을 더한다                                                                             | `RESOLVED`        | 1                     |
| `killed`          | 같은 일을 하고, 정책을 쓴 뒤 결과를 커밋하기 전에 실행기를 SIGKILL로 끝낸다                                   | `RESOLVED`        | 1                     |
| `already-blocked` | 같은 일을 하고, 승인하기 전에 `web`의 라벨을 바꿔 정책은 느슨한 채 위반만 막는다                              | `RESOLVED`        | 1                     |
| `rolled-back`     | `ledger-ingress`를 `podSelector: {}`로 열고 `orders`의 라벨을 어긋나게 한다. 바르게 좁히면 필수 통신이 끊긴다 | `MANUAL_REQUIRED` | 2(적용과 되돌리기)    |

- `killed`: 죽인 지 약 30초(lease) 뒤에 다시 뜬 실행기가 이어받는다. 정책이 이미 바뀐 것을 보고 다시 쓰지 않는다(예측). 실행기가 하나뿐이라, 다시 뜨는 데 30초가 넘으면 그만큼 늦어진다.
- `already-blocked`: 앱은 막을 통신이 막혀 있으면 정책이 켜졌다고 적는다. 이 경우에는 쓰기 전부터 막혀 있었으므로, "켜진 것을 확인"이라는 기록이 정책이 켜진 증거가 아니다(예측). 감사 로그의 문구와 시각으로 실제로 그렇게 남는지 본다. 그렇다면 기록을 고칠지 따로 정한다. (시험한 뒤 앱을 고쳤다. 고친 앱은 이 사건에 `POLICY_ACTIVE`를 남기지 않고, 정책이 켜졌는지 확인하지 못했다고 해결 사유에 적어야 한다.)
- `rolled-back`: 끝난 정책은 고치기 전처럼 `podSelector: {}`다. 사유에 원인 확인이 필요하다고 적힌다(예측).
- 네 사건 모두 정책이 처음 바뀌기 전에 실행기의 dry-run이 감사 로그에 남는다(예측).
- 콘솔: 승인하기 전과 끝난 뒤의 사건 상세를 화면으로 남긴다. 지금까지는 DB에 넣은 시험용 사건으로만 봤다.

### DB 연결의 시간 제한(`timeouts`)

[TS-007](../../docs/troubleshooting/TS-007-db-cut-leaves-lock-and-stuck-worker.md)에서 넣은 두 제한이 kind의 연결에 걸려 있는지 본다. 통신은 끊지 않는다.

- 앱의 제한(`socketTimeout`): 네 역할이 쉬지 않고 읽는 테이블 셋(`job`, `incident`, `waf_log_read`)을 40초 넘게 잠가 답을 늦춘다. 네 역할(control-plane, 로그 수집기, 실행기 둘)이 30초에 `Read timed out`을 남기고, 잠금을 풀면 다시 묻는다(예측).
- DB의 제한(`idle_in_transaction_session_timeout`): 실행기가 트랜잭션을 연 채 얼어붙게 한다. 20초 뒤 DB가 그 연결을 닫는다(예측).
- 노드의 통신을 끊는 시험은 다시 하지 않는다. 노드가 셋인 클러스터와 다른 노드의 실행기가 필요하다. [장애 복구 시험](../run-kind-failover/README.md)에서 같은 두 값을 직접 넣고 이미 봤고, 여기서 볼 것은 그 값이 기본 설정으로도 걸리는지다.

## 한계

- 한 PC의 kind와 kindnet에서 보는 것이다. EKS의 네트워크 정책은 집행하는 프로그램이 달라 시간과 결함이 다를 수 있다.
- 사건은 하나에 한 번씩 돌렸다. 걸린 시간의 흩어짐은 알 수 없다.
- 시험용 서비스는 프로브라 실제 앱의 통신이 아니다.
