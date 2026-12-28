# kind에서 역할별 CPU와 메모리 재기

EKS의 CPU 노드 크기를 고르려고 역할별 Pod가 쓰는 CPU와 메모리를 쟀다. 2026-12-28에 개인 PC의 kind에서 한 번 쟀다.

**`c5a.large` 2대로 정했다.** 한 대가 죽으면 남은 한 대에 Pod 15개와 메모리 requests 2,012MiB가 모인다(모니터링까지 떠 있으면 17개, 2,332MiB). 4GiB에 들어가고, 비교한 유형 가운데 노드 사이 암호화를 지원하면서 가장 싸다.

- 환경: kind 노드 하나(`v1.37.0`), 논리 CPU 16개, Docker에 준 메모리 7.65GiB
- 앱: 늘 띄워 두는 kind의 역할별 Pod. 2026-12-26에 떴고, 앱 컨테이너의 메모리 한도는 [EKS 매니페스트](../../deploy/overlays/aws/roles/kustomization.yaml)와 같다. 로그를 읽고 WAF를 바꾸는 대상은 다르다(아래 "재지 못한 것").
- 방법: [`measure.py`](measure.py)가 노드 안의 cgroup v2 값을 읽는다. 클러스터에는 아무것도 만들지 않는다.

## 잰 값

쉴 때 1분(5초 간격)과, 공격 요청 하나를 보내기 직전부터 5분 43초(3초 간격)를 쟀다. working set은 kubelet이 쓰는 값과 같은 계산(`memory.current` − `inactive_file`)이고, 최고는 컨테이너가 뜬 뒤의 `memory.peak`다.

| 역할                 | requests | working set | 최고   | CPU, 쉴 때 평균 | CPU, 사건 처리 중 가장 높은 3초 |
| -------------------- | -------- | ----------- | ------ | --------------- | ------------------------------- |
| control-plane        | 320MiB   | 292MiB      | 294MiB | 1.9m            | 385m                            |
| 로그 수집기          | 320MiB   | **332MiB**  | 341MiB | 5.9m            | 183m                            |
| WAF 실행기           | 320MiB   | 291MiB      | 321MiB | 2.6m            | 101m                            |
| 네트워크 정책 실행기 | 320MiB   | 306MiB      | 309MiB | 3.2m            | 36m                             |
| 에이전트             | 96MiB    | 50MiB       | 109MiB | 1.8m            | 118m                            |

- 앱과 `shop`의 CPU를 모두 더하면 쉴 때 평균 17m, 요청을 보낸 때부터 사건이 끝날 때까지(3분 17초) 평균 49m, 가장 높은 3초가 396m다. PostgreSQL은 EKS에서 RDS로 가므로 뺐다.
- 메모리의 최고에는 2026-12-26에 승인한 WAF 사건과 통신 사건을 적용하고 재검증한 때가 들어 있다. 두 실행기가 모두 일했다([`db.txt`](results/db.txt)).
- swap을 쓴 컨테이너도, 메모리가 모자라 죽은 컨테이너도 없다.
- working set은 kubelet의 `/stats/summary`와 대조했다([`kubelet.csv`](results/kubelet.csv)). 앱 컨테이너는 모두 1MiB 안에서 같았다.
- 로그 수집기가 requests보다 많이 쓰고 있어 384MiB로 올렸다. requests를 넘겨 쓰는 Pod는 노드의 메모리가 모자랄 때 먼저 쫓겨난다([Kubernetes 문서](https://kubernetes.io/docs/concepts/scheduling-eviction/node-pressure-eviction/)).

## 노드 한 대가 죽었을 때 (계산)

실행기 둘은 노드마다 하나씩만 뜨게 해서(anti-affinity) 남은 노드에도 하나씩만 있다.

| Pod                                             | 개수   | CPU requests | 메모리 requests |
| ----------------------------------------------- | ------ | ------------ | --------------- |
| control-plane, WAF 실행기, 네트워크 정책 실행기 | 3      | 300m         | 960MiB          |
| 로그 수집기                                     | 1      | 100m         | 384MiB          |
| 에이전트                                        | 1      | 50m          | 96MiB           |
| `shop`의 앱                                     | 3      | 30m          | 96MiB           |
| CoreDNS                                         | 2      | 200m         | 140MiB          |
| EBS CSI 드라이버(controller, node)              | 2      | 90m          | 336MiB          |
| VPC CNI, kube-proxy, Pod Identity Agent         | 3      | 150m         | 0               |
| 합계                                            | **15** | 920m         | **2,012MiB**    |
| Prometheus, Grafana(실험 C를 할 때만)           | 2      | 100m         | 320MiB          |
| 모니터링까지 합계                               | **17** | 1,020m       | **2,332MiB**    |

- CoreDNS는 kind의 값이다. EBS CSI 드라이버(`v1.70.0`)와 VPC CNI(`v1.23.4`)는 각 저장소의 매니페스트에 적힌 값이다. kube-proxy(100m)와 Pod Identity Agent(0)는 공개된 [EKS 1.36 노드의 출력](https://github.com/SecureCloudOps/eks-production-operations-lab/blob/main/evidence/oom-triage/before-nodes.txt)에서 봤고, 1.37의 값은 확인하지 못했다.
- CPU requests 1,020m은 kubelet이 70m를 떼어 둔 1,930m의 53%다.
- `just eks-psql`로 DB를 볼 때는 Pod 하나와 32MiB가 더 든다.

| 유형        | 메모리 | Pod 한도 | 쓸 수 있는 메모리 | requests 비율 | 노드 사이 암호화 | 2대, 48시간 |
| ----------- | ------ | -------- | ----------------- | ------------- | ---------------- | ----------- |
| `t3.medium` | 4GiB   | 17       | 3,554MiB          | 66%           | 안 됨            | 4.99 USD    |
| `c5a.large` | 4GiB   | 29       | 3,422MiB          | 68%           | 됨               | 8.26 USD    |
| `c6i.large` | 4GiB   | 29       | 3,422MiB          | 68%           | 됨               | 9.22 USD    |
| `t3.large`  | 8GiB   | 35       | 7,452MiB          | 31%           | 안 됨            | 9.98 USD    |
| `m6i.large` | 8GiB   | 29       | 7,518MiB          | 31%           | 됨               | 11.33 USD   |

- requests 비율은 모니터링까지 넣은 2,332MiB로 계산했다.
- `t3.medium`은 3.26 USD 싸지만 노드 사이 암호화를 지원하지 않아 뺐다. Pod도 17개까지만 받아, 모니터링까지 떠 있을 때 한 대가 죽으면 자리가 남지 않는다.
- 유형의 사양과 암호화 지원은 EC2 API, 단가는 Price List API로 2026-12-28에 조회한 서울 리전 값이다. CPU는 모두 2 vCPU다.
- Pod 한도는 `인터페이스 수 × (인터페이스마다 IP 수 − 1) + 2`다([AMI 소스](https://github.com/awslabs/amazon-eks-ami/blob/main/nodeadm/internal/kubelet/eni_max_pods.go)).
- 쓸 수 있는 메모리는 전체에서 kubelet이 떼어 두는 `11 × Pod 한도 + 255`MiB와 eviction 기준 100MiB를 뺀 값이다([AMI 소스](https://github.com/awslabs/amazon-eks-ami/blob/main/nodeadm/internal/kubelet/config.go)). 커널이 쓰는 몫은 빼지 않아 실제는 이보다 적다. 공개된 [`c5a.large` 노드의 출력](https://github.com/rajatgupta828/TwitterkafkaConnect/blob/master/dummy)에서는 3,177MiB였다(AL2, Kubernetes 1.24). 그 값이면 requests는 63%, 모니터링까지 넣으면 73%다.
- Spot은 쓰지 않는다. 노드를 일부러 죽여 보는 회차라 AWS가 회수한 것과 구분하기 어렵다. 조회한 날의 시세(`ap-northeast-2a`, 0.0288 USD/시간)로 48시간에 5.49 USD를 아낀다.

## 재지 못한 것

- 보낸 사건은 `MANUAL_REQUIRED`로 끝났다. 로컬 모델이 꺼져 있어 세 번 시도한 뒤 규칙 분석이 대신했고, 요청의 `Host`가 IP라 분류하지 않은 규칙(`920350`)에도 걸렸다. 그래서 모델이 답할 때와 정책을 적용할 때의 CPU는 없다([`db.txt`](results/db.txt)).
- EKS에서 쓸 연결. kind의 로그 수집기와 WAF 실행기는 Kubernetes API로 Coraza의 로그와 설정을 다루고, EKS에서는 CloudWatch Logs와 AWS WAF를 부른다. CloudWatch를 읽는 로그 수집기는 로그가 몰릴 때 312MiB였다([로그 폭주 시험](../run-kind-log-flood/README.md)).
- CPU가 둘뿐인 노드에서의 값. 잰 노드는 논리 CPU가 16개다. JVM은 CPU 수로 스레드 수를 정하므로 CPU와 메모리가 다를 수 있다(추측).
- 앱이 처음 뜰 때의 CPU
- EKS 애드온, Prometheus와 Grafana, 임베딩 서버의 실제 사용량
- 앱 넷이 모두 메모리 한도(512MiB)까지 쓰고 모니터링까지 떠 있으면 4GiB 한 대로 모자랄 수 있다. 그래서 노드를 죽이는 시험은 모니터링을 띄우기 전에 한다([회차 순서](../../infra/terraform/eks-stack/README.md)).

## 원자료

- [`results/idle.csv`](results/idle.csv), [`results/incident.csv`](results/incident.csv): 컨테이너마다 잰 값. `python measure.py <파일>`로 표를 다시 볼 수 있다.
- [`results/events.txt`](results/events.txt): 요청을 보낸 때(UTC)와 사건의 상태가 바뀐 때(10초마다 조회)
- [`results/db.txt`](results/db.txt): 그 사건의 감사 로그와 모델 호출, 2026-12-26에 두 실행기가 적용한 사건. DB를 읽기 전용으로 조회했다
