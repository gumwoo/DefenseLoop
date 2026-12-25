# kind에서 에이전트의 권한 차단 시험

기획서 13절 "권한 차단"을 kind에서 한 기록이다. 에이전트 Pod에서 인터넷, AWS API, WAF 실행기, Kubernetes API 서버로 연결해 보고, 네임스페이스 정책을 일부러 다 연 뒤 다시 한다.

**네임스페이스 정책만으로도 막혔고, 그것을 다 열어도 ClusterNetworkPolicy가 막았다.** 한 PC의 kind에서 본 것이고, EKS는 API 그룹과 집행기가 달라 다시 봐야 한다([근거 문서](../../docs/planning/DefenseLoop_기술선택_근거.md) 3-2).

- 환경: 2026-12-25, 개인 PC의 kind v0.33.0(노드 하나, `v1.37.0`), kindnet `v20260820-69b56db7`, [역할별 Pod](../../docs/design/process-roles.md#kind에-띄우기)
- 집행기: [kube-network-policies](https://github.com/kubernetes-sigs/kube-network-policies) v1.2.0(`npa-v1beta1`), CRD는 network-policy-api v0.3.1. 커밋과 digest는 [`kustomization.yaml`](kustomization.yaml)에 고정했다.

| 파일                                         | 하는 일                                                   |
| -------------------------------------------- | --------------------------------------------------------- |
| [`run.sh`](run.sh)                           | 조건을 바꿔 가며 재고, 끝나면 넣은 것을 모두 지운다       |
| [`agent-boundary.yaml`](agent-boundary.yaml) | 에이전트가 나갈 수 있는 곳을 정한 ClusterNetworkPolicy    |
| [`open-namespace.yaml`](open-namespace.yaml) | `defenseloop`의 모든 통신을 여는 시험용 네임스페이스 정책 |
| [`kustomization.yaml`](kustomization.yaml)   | ClusterNetworkPolicy의 CRD와 집행기                       |

## 결과

에이전트에서 연결한 결과다. 대상마다 세 번 열었고 세 번 다 같았다.

| 조건                                | 인터넷 | AWS API | WAF 실행기 | API 서버 | DB, 임베딩, 모델 서버 |
| ----------------------------------- | ------ | ------- | ---------- | -------- | --------------------- |
| 지금 네임스페이스 정책              | 막힘   | 막힘    | 막힘       | 막힘     | 열림                  |
| 정책을 다 엶                        | 열림   | 열림    | 열림       | 열림     | 열림                  |
| 다 열고 집행기만 띄움               | 열림   | 열림    | 열림       | 열림     | 열림                  |
| 다 열고 ClusterNetworkPolicy를 넣음 | 막힘   | 막힘    | 막힘       | 막힘     | 열림                  |
| 지금 네임스페이스 정책에 함께 넣음  | 막힘   | 막힘    | 막힘       | 막힘     | 열림                  |
| 시험용 정책을 모두 지움             | 막힘   | 막힘    | 막힘       | 막힘     | 열림                  |

- 막힌 것은 정책 때문이다. 조건마다 한 번씩, 에이전트의 정책이 걸리지 않는 곳에서도 같은 주소로 연결했고 모두 열렸다. 인터넷과 AWS API는 Coraza에서, API 서버는 WAF 실행기에서, WAF 실행기는 kind 노드에서 열었다.
- 네임스페이스 정책을 다 연 조건에서 막힌 연결 12건은 모두 집행기의 로그([`enforcer.log`](results/enforcer.log))에 `evaluator="ClusterNetworkPolicyAdmin"`으로 남았다.
- 지금 네임스페이스 정책에 함께 넣은 조건에서는 이 로그가 없다. 집행기에 닿기 전에 kindnet이 네임스페이스 정책으로 막은 것으로 보인다(짐작). 그래서 표의 그 줄은 ClusterNetworkPolicy가 막았다는 증거가 아니고, 함께 넣어도 필요한 통신이 막히지 않는다는 것만 보여 준다.
- control-plane에서 에이전트로 가는 연결은 모든 조건에서 열려 있었다.

## 방법

- 3초 안에 연결되지 않는 것만 막힌 것으로 센다. 거절이나 다른 실패는 따로 적는다. 그런 결과는 없었다.
- TCP 연결을 열고 바로 닫는다. 아무것도 보내지 않는다. AWS API는 서울 리전의 WAF API(`wafv2.ap-northeast-2.amazonaws.com:443`)이고, 자격 증명을 쓰지 않는다. AWS API의 이름은 시작할 때 에이전트 Pod에서 한 번만 푼다.
- 정책을 바꾸고 5초 뒤에 잰다. 기대한 값이 나올 때까지 기다리지 않는다.
- 이 PC의 11434와 11435에서는 Ollama가 듣고 있었다. 연결되는지만 봤고 묻지는 않았다.
- 다시 하려면 이 PC의 11434와 11435에 듣는 것을 띄우고 돌린다.

```sh
bash experiments/run-kind-isolation/run.sh <결과 폴더>
```

원자료는 [`results/`](results)에 있다. 스크립트를 고치며 네 번 돌렸고 마지막 것만 남겼다. 앞의 세 번도 에이전트에서 연결한 결과는 같았다. WAF 실행기로 가는 연결을 노드에서도 열어 본 것은 마지막뿐이다.

- `probes.jsonl`, `summary.txt`: 연결 하나씩의 결과와, 기대와 견준 것
- `conditions.txt`, `enforcer.log`: 조건마다 재기 시작한 시각과 집행기의 로그
- `installed-before.txt`, `installed-after.txt`: 시험 전후의 정책, CRD, 권한, nftables 테이블 목록. 같다
- `versions.txt`, `enforcer-image.txt`, `agent-boundary.applied.txt`: 쓴 버전과 넣은 정책

## 집행기를 지울 때

DaemonSet을 지워도 노드에 이 집행기의 nftables 테이블 둘이 남는다([`leftover-tables.txt`](results/leftover-tables.txt)). 받는 프로그램이 없으면 통과시키는 규칙(`queue flags bypass`)이라 막지는 않는다. 첫 실행 뒤 이 둘이 남은 채로 다시 쟀을 때도 결과가 같았다. `run.sh`는 이 둘도 지운다.

## 한계

- 에이전트에서 나가는 통신만 봤다. 실행기는 지금 있는 WAF 실행기만 봤다. 다른 역할은 [`just local-roles-check`](../../docs/design/process-roles.md#kind에-띄우기)가 네임스페이스 정책만으로 본다.
- Admin tier의 Deny가 네임스페이스 정책을 이기는 것만 봤다. Accept가 네임스페이스 정책의 차단을 이기는지는 이 구성으로 볼 수 없다. kindnet이 네임스페이스 정책을 따로 집행해서, 집행기가 통과시킨 것도 kindnet이 막을 수 있다(코드를 읽고 짐작한 것이고 시험하지 않았다). S3에서 Accept를 쓰려면 먼저 이것을 풀어야 한다.
- 노드 자격 증명 주소(IMDS, `169.254.169.254`)는 kind에 없어서 연결이 안 되는 것과 막힌 것을 가릴 수 없다. EKS에서 본다.
- TCP만 봤다. DNS는 열려 있어 질의에 값을 실어 내보내는 것은 막지 못한다([한계](../../docs/design/process-roles.md#한계)).
- 이 집행기는 정책이 없는 Pod의 새 연결까지 거쳐 가게 하고(코드와 위의 nftables 규칙을 읽은 것이다), 열려 있는 연결도 정책으로 다시 따진다. 마지막 실행에서 노드가 Juice Shop(3000)에 연 연결 하나를 네임스페이스 정책으로 거절한 로그가 남았다. kubelet의 상태 검사로 보인다(추정). Juice Shop은 재시작하지 않았고 시험 뒤에 준비 상태였다. 느려지는 정도는 재지 않았다. 평소의 kind에는 넣지 않았다.
