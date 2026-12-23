# Model Gateway

vLLM 앞에서 경로와 키를 확인하는 프록시다. vLLM과 같은 Pod에서 돈다. 실제 vLLM과 EKS에는 아직 붙여 보지 않았다. 가짜 서버로 시험했고, 개발계획 5단계의 EKS 1회차에서 확인한다.

- 설정은 [`model-gateway.conf`](../../deploy/overlays/aws/model-gateway.conf), Pod는 [`vllm.yaml`](../../deploy/overlays/aws/vllm.yaml), 출처 제한은 [`network-policies.yaml`](../../deploy/overlays/aws/network-policies.yaml)이다.
- nginx를 고른 이유와 경로를 비교하는 방법은 [ADR-006](../adr/ADR-006-model-gateway-raw-path.md)에 있다.

## 무엇을 여는가

| 포트        | 여는 요청                                     | 키    | 닿을 수 있는 곳(NetworkPolicy)                      |
| ----------- | --------------------------------------------- | ----- | --------------------------------------------------- |
| 8080 추론   | `POST /v1/chat/completions`, `GET /v1/models` | 확인  | `defenseloop`의 `app: agent`                        |
| 8081 메트릭 | `GET /metrics`                                | 안 봄 | `monitoring`의 `app.kubernetes.io/name: prometheus` |
| 8000 vLLM   | 루프백에만 열린다. 같은 Pod의 nginx만 닿는다  | —     | 없음                                                |

| 상황                           | 응답                                                                     |
| ------------------------------ | ------------------------------------------------------------------------ |
| 표에 없는 경로, 메서드, 표기   | 404, `X-Model-Gateway: denied` 헤더. 요청 줄이 잘못됐으면 400이나 405    |
| 여는 요청인데 키가 없거나 틀림 | 401                                                                      |
| 본문이 256KiB를 넘음           | 413(메트릭 포트는 1KiB). `Content-Length`가 크면 경로와 키보다 먼저 본다 |
| vLLM에 연결하지 못함           | 502                                                                      |
| 300초 동안 vLLM이 답하지 않음  | 504. 답을 보내던 중이면 200인 채로 끊긴다                                |

- 동시 요청 수와 요청 하나가 만드는 답의 수(`n`)는 제한하지 않는다. 기준으로 삼을 측정이 아직 없다. 실험 C에서 잰 뒤 정한다. `n`은 vLLM의 `VLLM_MAX_N_SEQUENCES`로 줄인다(v0.35.0의 기본값은 16,384).
- 프록시와 에이전트 사이는 TLS가 아니다. 기획서 9절은 TLS도 두기로 했으므로 EKS 1회차를 준비할 때 정한다.
- vLLM은 `serving` 네임스페이스에 따로 둔다. NetworkPolicy는 허용이 더해지기만 해서, 로컬의 `defenseloop`처럼 같은 네임스페이스끼리 여는 정책이 있으면 포트별 제한이 풀린다.

## 점검

- `just model-gateway-check`: 설정을 바꾼 뒤 돌린다. 저장소의 설정을 가짜 vLLM 앞에 띄워 점검이 통과하는지, 일부러 틀리게 바꾼 설정에서는 실패하는지 본다. Docker가 필요하다.
- `scripts/model-gateway-check.py`: 떠 있는 배포에 붙이는 릴리스 게이트다. 하나라도 어긋나면 종료 코드가 0이 아니다.

EKS에서는 이렇게 부른다. 두 번째 명령은 다른 터미널에서 실행한다.

```bash
kubectl -n serving port-forward deployment/vllm 18080:8080 18081:8081
```

```bash
kubectl -n serving exec deployment/vllm -c model-gateway -- sh -c 'cat /proc/net/tcp /proc/net/tcp6' |
  MODEL_GATEWAY_KEY=<키> python scripts/model-gateway-check.py --inference 127.0.0.1:18080 --metrics 127.0.0.1:18081
```

- 표준 입력으로 넣는 것은 Pod의 소켓 목록이다. 루프백이 아닌 주소에 8080과 8081 말고 다른 포트가 열려 있거나, vLLM이 루프백에 없으면 실패한다. 밖에서 8000번에 접속해 보는 방법은 쓰지 않는다. NetworkPolicy가 먼저 막으면 vLLM을 모든 주소에 바인딩한 실수가 보이지 않는다.
- 포트 포워드는 Pod 안의 루프백으로 들어가 NetworkPolicy를 거치지 않는다. NetworkPolicy가 실제로 막는지는 다른 Pod에서 따로 확인해야 한다.
- 점검은 `VLLM_PATHS`에 적힌 경로를 본다. vLLM 버전을 올리면 새로 생긴 경로를 더한다.
- 점검은 요청을 보낸 자리에서 받은 답만 안다. 다른 출처에만 열리는 설정이나 `HOSTS`에 없는 이름의 `server`는 보지 못한다. 저장소의 설정에 `location`이나 `server`가 늘었는지, 출처를 보는 지시어가 있는지는 `just model-gateway-check`가 설정의 글자로 확인한다.

## EKS 1회차 전에 정할 것

- **키를 넣는 방법**: 지금은 Secret `model-gateway-clients`를 마운트한다. 기술선택 근거 2-7절대로 ASCP로 바꾸면 Pod의 서비스 계정에 IAM 역할이 붙는데, vLLM 컨테이너가 그 권한을 쓰려면 Pod Identity Agent(169.254.170.23)에 닿아야 한다. `default-deny`가 나가는 길을 막고, 시크릿은 노드에서 도는 ASCP가 받아 오므로 영향이 없을 것으로 본다. vLLM 컨테이너에서 이 주소가 실제로 막히는지 EKS에서 확인한 뒤 바꾼다. 모델이 클라우드 권한에 닿지 않는다는 원칙(기획서 4절)이 걸려 있다.
- **키를 바꾸는 절차**: nginx는 키 파일을 시작할 때만 읽는다. Secret에서 키를 지워도 Pod를 다시 띄울 때까지 옛 키가 통과한다. GPU가 한 장이라 Pod를 다시 띄우면 모델을 읽는 동안 추론이 멈춘다.
- **모델 파일을 넣는 방법**: Pod는 밖으로 나가지 못하게 막았다. PVC `model-weights`를 미리 채워야 한다.
- **GPU 노드의 taint**: `vllm.yaml`에는 toleration이 없다. GPU 노드에 taint를 걸면 함께 넣어야 Pod가 뜬다.
- **자원 요청과 시작 시간**: `vllm.yaml`의 CPU, 메모리, startupProbe 값은 예측이다. 재고 고친다.
- **읽기 전용 루트**: vLLM 컨테이너에 쓰기 가능한 곳은 `/home/vllm`, `/tmp`, `/dev/shm`뿐이다. 실제 이미지가 다른 곳에 쓰는지는 띄워 봐야 안다.
- **vLLM이 여는 다른 포트**: vLLM은 GPU가 한 장이어도 PyTorch의 gloo 그룹을 만들고, 소스를 보면 gloo는 호스트 이름의 주소(Pod IP)에 포트를 연다. 그래서 `GLOO_SOCKET_IFNAME=lo`로 루프백에 열게 했다. 실제 vLLM으로는 확인하지 않았다. 그래도 밖으로 열린 포트가 있으면 위의 소켓 점검이 실패한다.
