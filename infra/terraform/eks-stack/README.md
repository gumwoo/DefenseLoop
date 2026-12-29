# eks-stack

개발계획 9단계의 EKS 회차에서 쓰는 클러스터다. 48시간(GPU 32시간) 안에 만들고 지운다. VPC와 RDS는 [`mgmt-base`](../mgmt-base/README.md)에, 공격받는 앱과 AWS WAF는 [`mini-stack`](../mini-stack/README.md)에 있다. 클러스터 안에 올리는 것은 [`deploy/overlays/aws`](../../../deploy/overlays/aws/kustomization.yaml)에 있다.

아직 AWS에 만든 적은 없다. 2026-12-28에 `plan`과 매니페스트 렌더링까지만 봤다. 띄워야 알 수 있는 것은 [아래](#띄워야-알-수-있는-것)에 모았다.

## 구성

- EKS 1.37(표준 지원, [버전 문서](https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html)). API 서버는 VPC 안과, `admin_cidrs`에 적은 이 PC의 공인 IP에서만 열린다.
- CPU 노드 2대(`c5a.large`)와 GPU 노드 0~1대. CPU 노드의 크기는 [kind에서 재고](../../../experiments/run-kind-usage/README.md) 골랐다. 모두 관리형 노드 그룹이고 프라이빗 서브넷에 있다. GPU 노드는 AL2023 NVIDIA AMI를 쓰고 taint `nvidia.com/gpu`가 있어 GPU 노드에 두기로 한 Pod만 뜬다.
- 노드의 IMDS는 IMDSv2만 받고 hop limit이 1이다. Pod는 노드의 자격 증명을 받지 못한다. 이 제한이 듣지 않는 `hostNetwork` Pod는 네임스페이스의 Pod Security(`restricted`)가 거절한다.
- 애드온: VPC CNI(네트워크 정책 켬), kube-proxy, CoreDNS, Pod Identity Agent, EBS CSI 드라이버. 버전은 `addon_versions`에 고정했다.
- AWS 권한(Pod Identity). 서비스 계정마다 역할 하나다.

| 역할                            | 서비스 계정                         | 할 수 있는 일                                                                                                                                |
| ------------------------------- | ----------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `defenseloop-pod-log-collector` | `defenseloop/log-collector`         | 미니 스택의 WAF 로그 그룹 하나 읽기                                                                                                          |
| `defenseloop-pod-waf-executor`  | `defenseloop/waf-executor`          | 미니 스택의 Web ACL 하나 읽기와 바꾸기, 같은 로그 그룹 읽기. 관리형 규칙 그룹 쪽 권한이 더 필요한 이유는 `mini-stack/waf_executor.tf`에 있다 |
| `defenseloop-pod-vpc-cni`       | `kube-system/aws-node`              | AWS 관리형 정책. 노드에 네트워크 인터페이스 붙이기                                                                                           |
| `defenseloop-pod-ebs-csi`       | `kube-system/ebs-csi-controller-sa` | AWS 관리형 정책. EBS 볼륨 만들기와 지우기                                                                                                    |

control-plane, 네트워크 정책 실행기, 에이전트, 모델과 임베딩 서버에는 AWS 권한이 없다.

## 사람이 넣을 값

| 값                        | 어디에                                                                                   | 언제                                                                    |
| ------------------------- | ---------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| AWS 계정 ID               | 세 스택의 `terraform.tfvars`                                                             | 처음                                                                    |
| 이 PC의 공인 IP           | `eks-stack/terraform.tfvars`의 `admin_cidrs`                                             | 처음. 바뀌면 plan을 다시 만든다                                         |
| 이미지 digest 둘          | `deploy/overlays/aws/roles/kustomization.yaml`                                           | `just images-push`가 적는다. 커밋한다                                   |
| 콘솔 계정의 비밀번호 해시 | `.env`                                                                                   | [콘솔 로그인](../../../docs/design/console-login.md)대로 만든 것을 쓴다 |
| 어댑터 이름               | `deploy/overlays/aws/lora/kustomization.yaml`, `roles/kustomization.yaml`의 `MODEL_NAME` | 릴리스 게이트를 통과한 뒤                                               |

DB 비밀번호와 게이트웨이 키, WAF 로그의 계정 번호를 해시하는 키는 사람이 넣지 않는다. `just eks-roles`가 처음 한 번 만들고, 소유 계정의 것은 Secrets Manager에서 읽는다.

## 만들기

`just` 명령은 저장소 루트의 Git Bash에서 돌린다. 적용은 사람이 그 스택의 디렉터리에서 `AWS_PROFILE=defenseloop`로 한다. 권한과 네트워크를 먼저 보고 GPU는 그 뒤에 켠다.

회차를 시작하기 전에 할 수 있는 것:

1. `just images`로 이미지를 만든다. `write:packages` 권한이 있는 토큰으로 `docker login ghcr.io`를 하고([문서](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)) `just images-push`를 돌린다.
2. 처음 올린 패키지는 비공개다([문서](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)). GitHub의 패키지 설정에서 `defenseloop/control-plane`과 `defenseloop/agent`를 공개로 바꾼다. 클러스터에는 이미지를 받는 자격 증명을 두지 않는다.
3. `just manifests-check`
4. `kubectl version --client`이 1.36 이상인지 본다. `kubectl`은 API 서버와 마이너 버전 하나 차이까지만 지원된다([문서](https://kubernetes.io/releases/version-skew-policy/#kubectl)). 2026-12-28에 이 PC의 것은 1.34.1이었다.

회차:

1. [`mini-stack`](../mini-stack/README.md)을 만든다. 모든 규칙이 관측인 상태에서 그쪽 "회차 진행"의 1~3번을 먼저 끝낸다. 1번이 남긴 기록과 3번이 만든 규칙 목록을 `just eks-roles`가 WAF 실행기에 넣는다. ALB가 끊어 로그가 없는 요청도 그때 뺀다. "차단 실행"을 하려면 여기서 하고 관측으로 되돌린 뒤 다음으로 간다. Web ACL이 새로 만들어져 ID가 바뀌기 때문이다. EKS를 띄운 뒤에 Web ACL을 새로 만들었으면 `just aws-plan eks-stack`을 적용하고 `just eks-roles`를 다시 돌린다.
2. [`mgmt-base`](../mgmt-base/README.md)를 만든다.
3. `just aws-plan eks-stack`. 처음이면 추가 25이고 GPU 노드는 0대다. 적용한다.
4. `just eks-base`: kubectl 컨텍스트 `defenseloop-eks`를 만들고 네임스페이스와 통신 경계(ClusterNetworkPolicy)를 넣는다.
5. `just eks-roles`: 역할별 Pod와 `shop`을 띄운다. 정해 둔 규칙으로 분석하므로 GPU가 없어도 사건이 끝까지 간다. WAF 실행기는 로그 수집기가 WAF 로그를 읽는 것을 본 뒤 맨 뒤에 띄운다. 다시 돌리면 Pod가 모두 새로 뜨고, 적용하거나 되돌리는 중인 작업은 시도(최대 3번)를 하나 쓴다. 그런 사건이 없을 때 돌린다.
6. `just eks-console`을 다른 터미널에서 돌리고 <http://127.0.0.2:8080>에 로그인한다. 아래 "먼저 볼 것"을 확인한다.
7. GPU를 켠다. `TF_VAR_gpu_node_count=1 just aws-plan eks-stack`. 리소스는 노드 그룹 하나의 `desired_size`만 바뀌어야 한다. 적용한다.
8. `just eks-models`: 모델 파일 10.35GB를 볼륨에 받는다.
9. 어댑터를 쓰면 `just eks-adapter <이름> <폴더>`로 넣고, 같은 이름을 `lora/kustomization.yaml`에 적고 루트 `kustomization.yaml`의 `components`를 켠다. 이름은 릴리스 게이트가 쓴 것 그대로다. 끝 12자리가 가중치의 sha256과 다르면 올리기 전에 멈추고, vLLM도 뜨지 않는다.
10. `just eks-serving` → `just eks-knowledge-index` → `just eks-roles agent`. 이제 에이전트가 vLLM으로 분석한다. 기본 모델과 어댑터는 함께 떠 있고, `MODEL_NAME`을 바꿔 `just eks-roles agent`를 다시 돌리면 바뀐다. 바꾸기 전에 `kubectl --context defenseloop-eks -n serving port-forward service/model-gateway 8090:8080`을 열고, `MODEL_URL=http://127.0.0.1:8090/v1`과 `MODEL_API_KEY`(Secret `model-gateway-key`)를 넣어 `just model-ready <이름>`으로 이름을 확인한다([전환과 롤백](../../../docs/design/model-release.md#전환과-롤백)).
11. 정책을 적용하는 중에 Pod와 CPU 노드를 죽여 본다. 모니터링까지 한 대에 몰리면 메모리가 모자랄 수 있어 그 전에 한다([계산](../../../experiments/run-kind-usage/README.md)). 노드를 죽이는 방법은 아직 정하지 않았다. 노드 그룹이 새 노드를 먼저 띄우면 한 대에 모두 모이지 않을 수 있다(예측).
12. 실험 C를 할 때 `just eks-monitoring`과 `just eks-grafana`.

GPU를 끌 때는 먼저 `just eks-roles`로 규칙 분석으로 돌아간다. 그대로 끄면 새 사건의 분석이 모델에 닿지 못한다. 그다음 변수 없이 `just aws-plan eks-stack`을 돌려 적용한다. 기본값이 0이라 변수를 빠뜨려도 꺼지는 쪽이다. 켜 둔 채로 다른 값을 바꾸는 plan을 만들 때는 변수를 함께 준다. 모델 볼륨은 남아서 다시 켜도 받지 않는다.

`g5.xlarge`로 바꿀 때는 `TF_VAR_gpu_instance_type=g5.xlarge`를 함께 준다. GPU 노드 그룹을 지우고 새로 만든다. 가용 영역(`gpu_availability_zone`)을 바꿀 때는 `just eks-volumes-down`을 먼저 돌린다. EBS 볼륨은 다른 영역의 노드에 붙지 않는다.

### 먼저 볼 것

GPU를 켜기 전에 본다. 여기서 막히면 GPU 요금이 나가지 않을 때 고친다.

- `aws-node`, `eks-pod-identity-agent`, `ebs-csi` Pod가 모두 떴다. EBS 드라이버는 hop limit 1에서 뜨게 `hostNetwork`를 켰다([문서](https://docs.aws.amazon.com/eks/latest/userguide/ebs-csi.html)).
- WAF 실행기 둘이 서로 다른 노드에 있다. 두 실행기와 로그 수집기의 로그에 자격 증명 오류가 없다.
- 미니 스택 EC2를 거쳐 공격 하나를 보내면 사건이 생기고, 승인하면 재검증까지 끝난다. Pod Identity, 로그 읽기, VPC 피어링, ALB 규칙을 한 번에 지난다.
- `just eks-psql`이 열린다. [끝내기](#되돌리는-중에-멈추기)에서 쓴다.
- 역할별로 막혀야 할 곳이 막힌다. kind에서 본 것과 같은 대상을 본다([역할별로 나눠 띄우기](../../../docs/design/process-roles.md)). 표준 모드라 Pod가 뜬 직후에는 정책이 아직 걸리지 않았을 수 있다. 잠시 뒤에 본다.
- 네임스페이스 정책을 일부러 열어도 에이전트가 인터넷에 나가지 못하고, 그동안 DB와 DNS는 된다. `cluster/cluster-network-policies.yaml`의 `priority`가 설계대로 듣는지 보는 것이다.

## 끝내기

개발계획 4절의 종료 절차를 이 스택의 명령으로 옮긴 것이다. 순서를 바꾸면 요금이 나오는 것이 남는다.

1. WAF 대응이 되돌리는 중일 때 WAF 실행기 둘을 끝내고 사건 상태와 작업의 시도 번호를 적는다. 순서는 아래 [되돌리는 중에 멈추기](#되돌리는-중에-멈추기)에 있다.
2. `just eks-volumes-down`. GPU 노드가 떠 있을 때 돌린다. EBS 볼륨은 클러스터 안의 드라이버가 지우므로, 클러스터를 먼저 지우면 볼륨이 AWS에 남는다.
3. 이 디렉터리에서 `terraform destroy`. `mgmt-base`를 따로 두어 RDS는 남는다.
4. `just aws-plan eks-stack`으로 GPU 없이 다시 만들고, plan을 한 번 더 돌려 바뀔 것이 없는지(권한이 모두 붙었는지) 본다. 그 뒤에 `just eks-base`와 `just eks-roles`를 돌린다. `just eks-roles`는 새 비밀번호를 만들어 DB 계정에 다시 넣고, 비웠던 규칙 목록을 원래대로 돌리고, WAF 실행기를 맨 뒤에 띄운다. 남은 되돌리기를 이어받아 `ROLLED_BACK`이 되고 Web ACL의 규칙이 다시 Count인지 본다. 원본 정책, 승인 기록, 감사 로그는 콘솔과 `just eks-psql`로 본다.
5. 앱을 내린다: `kubectl --context defenseloop-eks delete -k deploy/overlays/aws/roles`. [`mgmt-base`의 순서](../mgmt-base/README.md#스냅샷에서-복구하기)대로 최종 스냅샷을 남기고 그 스냅샷으로 새 DB를 띄워 같은 기록이 있는지 본다.
6. `eks-stack`, `mgmt-base`, `mini-stack` 순으로 `terraform destroy`하고 RDS 스냅샷을 사람이 지운다. `mgmt-base`가 미니 스택의 경로와 ALB 규칙을 갖고 있어 미니 스택을 마지막에 지운다.
7. `just aws-leftover-check`

### 되돌리는 중에 멈추기

되돌리기는 금방 끝나 눈으로 보고 멈출 수 없다. 미니 스택 1회차에서는 `VERIFYING`이 된 지 34초 만에 `ROLLED_BACK`이 됐다([기록](../../../experiments/probe-aws-waf-approval-loop/results/rollback.txt)). 그래서 DB의 테이블을 잠가 세운다. kind에서 해 본 방법이다([설명](../../../experiments/run-kind-failover/README.md#실행기를-정해-둔-지점에-세우는-방법)).

1. 되돌릴 일을 만든다. 정상 요청에 걸린 규칙 목록이 맞으면 되돌리기가 생기지 않는다. `policies/aws-managed-normal-request-rules.json`을 저장소 밖에 복사해 `rules`를 `{}`로 바꾸고, `just eks-roles rules .env C:/<비운 목록 파일>`로 넣는다.
2. 다른 터미널에서 `just eks-psql`을 열어 둔다.
3. 공격 하나를 보낸다. 요청 세트 v0의 `attack-0027`과 메서드와 주소가 같고, 그 요청은 1회차에서 `UNIXShellCommandsVariables_QUERYSTRING`에만 걸렸다. 정상 요청 2건도 걸린 규칙이라 차단으로 바꾸면 재검증이 실패한다. 이번 회차의 목록에 이 규칙이 없으면 목록에 있는 규칙에만 걸리는 다른 공격을 고른다. 이 요청을 앞에서 보낸 적이 있고 그 사건이 "수동 조치 필요"로 남아 있으면 새 사건이 생기지 않고 거기에 묶인다. 이 회차에서는 여기서만 쓴다.

   ```sh
   uv run --project services/agent python scripts/with-mini-stack.py curl -s -o /dev/null -w "%{http_code}\n" -A "Mozilla/5.0" -H "Host: juice-shop.lab" "http://127.0.0.1:18091/rest/products/search?q=%3B%20cat%20%2Fetc%2Fpasswd"
   ```

4. 콘솔에서 사건을 승인한다. 앞에서 다른 대응을 적용했으면 "승인 대기"로 한 번 돌아오므로 다시 승인한다. "적용 확인 중"이 되면 바로 psql에서 잠근다. 승인하기 전에 잠그면 적용부터 막힌다.

   ```sql
   BEGIN; LOCK TABLE policy_write_intent IN SHARE MODE;
   ```

5. 사건이 `ROLLING_BACK`에서 멈추면 결과를 적는다. psql을 닫으면 잠금이 풀리므로 열어 둔다.

   ```sql
   SELECT i.id, i.state, j.kind, j.state AS job, j.attempt, j.max_attempts, j.lease_expires_at FROM incident i JOIN job j ON j.incident_id = i.id WHERE i.state IN ('VERIFYING', 'ROLLING_BACK');
   ```

6. 잠근 채로 WAF 실행기를 0개로 줄이고, Pod가 없어질 때까지 기다린다. Pod만 지우면 Deployment가 다시 띄운다.

   ```sh
   kubectl --context defenseloop-eks -n defenseloop scale deployment/waf-executor --replicas=0
   kubectl --context defenseloop-eks -n defenseloop wait --for=delete pod -l app=waf-executor --timeout=120s
   ```

7. psql에서 `ROLLBACK;`으로 잠금을 풀고 5번의 조회를 한 번 더 한다. 사건은 그대로 `ROLLING_BACK`이어야 한다. `\q`로 나간다.

`mgmt-base`를 지울 때 보안 그룹이나 서브넷을 쓰는 네트워크 인터페이스가 남았다는 오류가 나면, 노드가 없어진 뒤 VPC CNI가 만든 인터페이스가 남은 것일 수 있다. 콘솔에서 상태가 `available`인 것을 확인하고 지운다.

## 비용

계산값이다(실측 아님). 2026-12-28에 AWS Price List API로 조회한 서울 리전 단가다.

| 48시간, GPU 32시간                                | 단가(USD)          | 금액(USD, 계산값) |
| ------------------------------------------------- | ------------------ | ----------------- |
| EKS 제어면                                        | 0.10/시간          | 4.80              |
| CPU 노드 `c5a.large` 2대                          | 0.086 × 2/시간     | 8.26              |
| NAT Gateway와 공인 IPv4                           | 0.059 + 0.005/시간 | 3.07              |
| RDS `db.t4g.small`                                | 0.051/시간         | 2.45              |
| GPU `g6.xlarge` 24시간, `g5.xlarge` 8시간         | 0.9896, 1.237/시간 | 33.65             |
| EBS(CPU 노드 30GB × 2, GPU 노드 100GB, 모델 20GB) | 0.0912/GB-월       | 0.88              |
| Secrets Manager 시크릿 1개                        | 0.40/월            | 0.03              |
| 미니 스택                                         | 0.0620/시간        | 2.98              |
| 합계                                              |                    | 56.10             |

- 합계는 반올림하기 전 값으로 더했다. GPU 노드의 디스크 100GB는 32시간으로 계산했다.
- CPU 노드를 `m6i.large`로 바꾸면 합계가 59.18이다.
- NAT Gateway는 지나간 데이터 1GB에 0.059 USD를 더 받는다. vLLM 이미지(압축 10.00GB)와 모델 파일(10.35GB)을 한 번씩 받으면 1.20 USD다. GPU 노드를 새로 만들 때마다 vLLM 이미지를 다시 받는다.
- 뺀 것: RDS 디스크와 스냅샷, 미니 스택 EC2의 디스크, 로그, 가용 영역 사이 전송, 로드밸런서 사용량(LCU), WAF 요청 수.
- GPU를 끄면 시간당 약 0.45 USD, `g6.xlarge`를 켜면 약 1.44 USD가 나간다(계산, EBS와 시크릿 제외). 48시간과 GPU 32시간은 상한이다. GPU는 쓸 때만 켜고, 끝나면 일찍 지운다.

## 띄워야 알 수 있는 것

- ClusterNetworkPolicy의 CRD를 네트워크 정책 컨트롤러가 저절로 넣는지. 없으면 `just eks-base`가 실패한다. 그때는 컨트롤러 저장소의 [CRD 파일](https://github.com/aws/amazon-network-policy-controller-k8s/blob/main/config/crd/bases/networking.k8s.aws_clusternetworkpolicies.yaml)을 넣고 다시 돌린다.
- ClusterNetworkPolicy의 `priority`와 action이 설계대로 듣는지. 소스와 시험 코드로만 확인했다.
- Pod Identity 에이전트(169.254.170.23)와 IMDS로 가는 연결에 네트워크 정책이 듣는지.
- API 서버로 가는 연결을 정책이 Service 주소(172.20.0.1)와 실제 주소 가운데 어느 쪽으로 보는지. 둘 다 열어 두었다.
- 피어링을 건너온 연결에서 미니 스택 ALB가 노드의 보안 그룹을 알아보는지.
- RDS의 소유 계정으로 확장을 만들고 역할 계정의 비밀번호를 바꿀 수 있는지. 관리자 권한이 없는 계정으로 로컬 PostgreSQL 17에서 해 보니 비밀번호는 바뀌었다. 확장은 관리자가 미리 만들어 두고 봤다.
- 관리형 비밀번호를 쓰는 PostgreSQL이 스냅샷에서 그대로 복구되는지.
- 서울에 GPU 용량이 있는지. 없으면 가용 영역을 바꾼다.
- vLLM이 뜨는 시간과 실제 메모리. 임베딩 서버(CPU로 계산)의 메모리와, 근거 문서를 색인하는 시간. 에이전트는 글 16개를 한 번에 보내고 120초를 기다린다. 가장 큰 요청은 14,773자이고, 한 번이라도 넘으면 색인이 처음부터 다시다. 매니페스트의 자원 값은 예측이다.
- 임베딩 서버, DCGM exporter, Prometheus, Grafana가 읽기 전용 루트와 일반 사용자로 뜨는지. 이미지를 받아 보지 않았다.
- LoRA 어댑터를 기본 모델과 함께 올렸을 때의 메모리와, `MODEL_NAME`으로 바꾸는 것.
- 클러스터를 지우고 다시 만드는 데 걸리는 시간. 48시간 안에 든다.
- VPC CNI `v1.23.4`가 문제없이 뜨는지. EKS 1.37의 기본 버전은 `v1.23.3`인데, 같은 이름으로 다시 만든 Pod의 네트워크가 실패하는 문제가 `v1.23.4`에서 고쳐졌다([이슈](https://github.com/aws/amazon-vpc-cni-k8s/issues/3990)). `just eks-adapter`가 그런 Pod를 쓴다.
