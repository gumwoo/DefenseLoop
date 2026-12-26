# 네트워크 정책 대응

허용하지 않은 통신이 열린 사건에서, 목적지의 들어오는 NetworkPolicy를 매트릭스가 허용한 출발지만 남게 고치고 매트릭스 전체를 다시 시험하는 규칙이다. 사건을 만드는 규칙은 [연결 시험으로 사건 만들기](network-incident.md)에 있다.

- 정책을 쓰는 순서, 이어받기, 사건 전이는 WAF와 같은 [적용 워커](response-worker.md)가 한다. 나눈 이유는 [ADR-012](../adr/ADR-012-response-target.md)에 있다. 이 문서는 네트워크 정책에서 다른 것만 적는다.
- 구현
  - `response`: [`NetworkPolicyTarget`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/NetworkPolicyTarget.java)(무엇을 바꾸고 언제 시험할지), [`NetworkReverification`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/NetworkReverification.java)(전후를 견준 판정)
  - `execution`: [`NetworkPolicyAdapter`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/execution/NetworkPolicyAdapter.java)(Kubernetes API로 읽고 쓰기)
  - 테이블과 DB 권한: [`V17__network_policy_response.sql`](../../services/control-plane/src/main/resources/db/migration/V17__network_policy_response.sql)
  - Kubernetes 권한: [`deploy/base/network-policy-executor`](../../deploy/base/network-policy-executor/permissions.yaml)
- 역할을 나눠 띄우면 네트워크 정책 실행기(`network-policy-executor`)에서만 돈다([역할별로 나눠 띄우기](process-roles.md)).
- 시험용 kind에서 사건 네 가지를 끝까지 돌려 봤다([결과](../../experiments/run-kind-network-policy/README.md#결과)). 자동 테스트의 Kubernetes API와 프로브는 대역이다.

## 흐름

작업 이름은 WAF의 이름 앞에 `NETWORK_`를 붙인 것이다. 대상 자산이 `K8S_NAMESPACE`면 [`ResponseJobs`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/ResponseJobs.java)가 이 이름으로 넣는다.

| 작업                          | 하는 일                                                                                                                                                  | 기다리는 한도                     |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------- |
| `NETWORK_PLAN`                | 정책을 읽어 남길 출발지를 정하고, 저장하지 않고 한 번 적용해 본다(dry-run). 거절되면 승인받으러 보내지 않고 사람에게 넘긴다                              | 없음                              |
| `NETWORK_APPLY`               | 자산을 잠그고 바꾸기 전 정책을 저장한다. 정할 때와 정책이나 매트릭스가 다르면 다시 정한다                                                                | 없음                              |
| `NETWORK_BASELINE`            | 매트릭스 전체를 시험한다. 이 목적지로 오는 통신에 모름이 있으면 다시 한다. 한도가 지나면 적용하지 않고 사람에게 넘긴다                                   | 정책을 저장한 때부터 5분          |
| `NETWORK_CHANGE_POLICY`       | 정책과 매트릭스가 그대로인지 다시 보고, 무엇을 쓰려는지 남긴 뒤 들어오는 규칙(`spec.ingress`)만 바꾼다                                                   | 없음                              |
| `NETWORK_CONFIRM_PROPAGATION` | 이 목적지의 막혀 있어야 할 통신이 모두 막혔거나, 열려 있던 필수 통신이 끊겼으면 재검증으로 간다. 한도가 지나도 되돌리지 않고 재검증과 같은 표로 판정한다 | 쓴 정책을 DB에 기록한 때부터 5분  |
| `NETWORK_REVERIFY`            | 매트릭스 전체를 다시 시험하고, 정책을 다시 읽어 아래 표로 판정한다                                                                                       | 쓴 정책을 DB에 기록한 때부터 10분 |
| `NETWORK_ROLLBACK`            | 지금 정책이 우리가 쓴 것과 같을 때만 바꾸기 전 규칙으로 되돌린다. 끝나면 `MANUAL_REQUIRED`다                                                             | 없음                              |

- 다시 할 때는 5초(`confirm-interval`) 뒤에 한다. 매트릭스를 한 번 시험하는 데 9초쯤 걸리므로(막힌 통신이 세 번을 다 기다리는 시간으로 계산) 실제 간격은 14초쯤이다.
- 정책이 켜졌는지 볼 때도 매트릭스 전체를 시험한다. 볼 것은 이 목적지로 오는 통신뿐이지만, 모두 동시에 시험하므로 줄여도 걸리는 시간은 거의 같다. 이 결과는 저장하지 않는다.
- 기준과 재검증의 결과는 늘 `connectivity_run`에 남기고, 그때 켜져 있던 정책(`policy_revision_id`)을 함께 적는다. 시험이 다 끝난 뒤 한 번에 저장한다. 도중에 죽으면 다음 시도가 처음부터 시험한다.

## 무엇을 바꾸는가

모델은 템플릿(`network-policy-restore-v1`)까지만 고를 수 있다. 지금 이 사건을 분석하는 것은 [규칙](rule-analysis.md#연결-시험으로-만든-사건)이고 모델에게는 보내지 않는다. 바꿀 내용은 분석 결과를 읽지 않고 정한다.

- 목적지는 탐지가 적어 둔 것(`network_incident`)을, 남길 출발지와 포트는 [매트릭스](../../policies/network-matrix.yaml)를 쓴다. 매트릭스가 허용한 출발지가 없으면 정하지 않는다.
- 고치는 정책은 `<목적지>-ingress` 하나다. 만들거나 지우지 않는다.
- 규칙은 매트릭스에서 새로 만든다. 허용한 출발지마다 `network-role` 라벨 하나로 고르고 포트 하나를 연다. 틀린 줄만 지우지 않는 것은, 어느 줄이 어떻게 틀렸는지 가리지 않아도 되기 때문이다.
- 정한 값은 `network_policy_change`에 남고 승인한 뒤 바뀌지 않는다. 정할 때의 정책과 매트릭스의 해시도 함께 남긴다. 적용할 때 둘 가운데 하나라도 다르면 쓰지 않고 다시 정해 다시 승인받는다.
- 승인 화면은 이 값으로 정책, 목적지, 포트와 출발지마다 바뀌는 것을 보여 준다([콘솔](console.md#화면)).

### 다루는 모양

아래와 다르면 고치지 않고 사람에게 넘긴다.

- 정책이 지키는 대상이 `app: <목적지>` 하나이고, 들어오는 방향만 다룬다. 대상이 다르면 이 정책을 고칠 때 다른 서비스의 통신이 바뀐다.
- 규칙이 하나 이상이고, 규칙마다 출발지가 비어 있지 않고, 출발지에는 `podSelector`만 있다. `from`이 없으면 모두 연다는 뜻이다([Kubernetes 문서](https://kubernetes.io/docs/concepts/services-networking/network-policies/)).
- 포트는 매트릭스에 적힌 TCP 포트 하나다.

정책이 이미 허용한 출발지만 열고 있는데 위반이 열려 있을 때도 넘긴다. 정책은 서로 더해지므로 다른 정책이 연 것일 수 있다. 실행기는 정책 목록을 볼 권한이 없어 어느 것인지 모른다.

### 스냅샷과 충돌

- 스냅샷은 이름, `uid`, 라벨, `spec`이고 해시도 이것으로 낸다.
- 쓸 때 `resourceVersion`을 함께 보낸다. 그사이 다른 쪽이 바꿨으면 API 서버가 409로 거절한다.
- 409가 아닌 4xx는 거절로 보고 HTTP 상태 번호만 사유에 남긴다. 5xx나 연결이 끊긴 것은 결과를 모르는 것이라, 다음 시도가 지금 정책과 대조한다([작업 복구](job-recovery.md#의도-기록과-대조)). 쓰다가 받은 401과 429도 다음 시도에 맡긴다. 토큰이 바뀌는 사이거나 API 서버가 바빠서 거절한 것([Kubernetes 문서](https://kubernetes.io/docs/concepts/cluster-administration/flow-control/))일 수 있어, 필수 통신을 되돌리다 한 번 만에 그만두지 않게 했다. 바꿀 내용을 정할 때와 처음 쓰기 전에 정책을 읽지 못했을 때는 바로 사람에게 넘긴다. 아직 아무것도 바꾸지 않았기 때문이다.
- 클러스터를 다시 만들면 DB의 기록과 맞추지 않는다. 새 클러스터의 정책은 초기 구성이 기준이다. 내용이 같아도 `uid`가 달라 다른 정책으로 본다. 정책을 쓴 뒤의 사건은 "다른 쪽이 바꿈"으로 사람에게 간다. 쓰기 전의 사건은 다시 정하러 가고, 새 정책이 매트릭스와 같으면 거기서 사람에게 간다.

## 켜졌는지는 연결해 보고 안다

NetworkPolicy가 적용됐는지 알려 주는 API가 없다([Kubernetes 문서](https://kubernetes.io/docs/concepts/services-networking/network-policies/)). WAF에서는 정책이 켜지지 않으면 되돌리지만 여기서는 되돌리지 않는다. 되돌리면 위반이 그대로 열려 있게 된다.

- 쓰기 전에 열려 있던 위반이 막히고 나머지 위반도 모두 막혀 있으면 켜진 것으로 보고 `POLICY_ACTIVE`를 남긴다.
- 쓰기 전부터 막혀 있었으면 지금 막혀 있어도 정책이 켜졌다는 증거가 아니다. `POLICY_ACTIVE`를 남기지 않고 재검증으로 간다. 통과하면 해결로 끝내고, 켜졌는지는 확인하지 못했다고 사유에 적는다. 다시 열리면 [새 사건](network-incident.md#6-이미-사건이-있으면)이 된다.
- 필수 통신이 끊겼으면 막을 것이 다 막히기를 기다리지 않고 재검증으로 간다. 위반이 아직 열려 있으면 `POLICY_ACTIVE`를 남기지 않는다.
- `POLICY_ACTIVE`는 이 단계에서만 남긴다. 5분이 지나 바로 재검증으로 갔거나, 끊겼던 필수 통신이 재검증 때 다시 열렸으면, 위반이 막힌 것을 재검증에서 처음 볼 수 있다. 이때는 `POLICY_ACTIVE` 없이 해결로 끝난다.

전에는 앞의 세 경우를 모두 켜진 것을 확인했다고 적었다([TS-008](../troubleshooting/TS-008-policy-active-without-evidence.md)). 걸린 시간을 적는 방법은 WAF와 같다([적용 워커](response-worker.md#반영-확인)).

## 재검증 판정

위에서부터 먼저 맞는 줄을 쓴다.

| 전후를 견준 결과                                                                      | 판정                                                                                                                               |
| ------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| 다시 읽은 정책이 우리가 쓴 것과 다름                                                  | 정책을 두고 사람에게                                                                                                               |
| 기준과 재검증의 매트릭스가 다름                                                       | 정책을 두고 사람에게                                                                                                               |
| 이 목적지로 오는 필수 통신이 열림에서 막힘으로 바뀜                                   | 되돌림                                                                                                                             |
| 재검증에 모름이 있음                                                                  | 다시. 한도가 지나면 정책을 두고 사람에게                                                                                           |
| 위반이 아직 열려 있음, 이 목적지의 필수 통신이 전부터 막혀 있음, 다른 목적지가 나빠짐 | 정책을 두고 사람에게                                                                                                               |
| 그 밖                                                                                 | 해결. 전부터 막혀 있어 켜졌는지 확인하지 못한 것, 다른 목적지에 전부터 있던 문제, 기준이 모름이라 견주지 못한 통신은 사유에 적는다 |

- 정책을 다시 읽지 못했으면 되돌림이 아닌 판정은 미루고 다시 시험한다. 한도가 지나면 정책을 두고 사람에게 넘긴다.
- **되돌리는 경우는 하나뿐이다.** 되돌리면 막은 위반이 다시 열릴 수 있다. 이 목적지의 정책을 고친 것은 이 목적지로 들어오는 통신만 막을 수 있으므로, 다른 목적지가 나빠진 것은 되돌려도 풀리지 않는다.
- 되돌린 사건은 `ROLLED_BACK`이 아니라 `MANUAL_REQUIRED`로 간다. 되돌린 정책은 고치기 전처럼 느슨해 끝난 일이 아니다. 되돌린 것만 보고 끝난 줄 알지 않게, 필수 통신이 끊긴 원인을 봐야 하고 허용되지 않은 통신이 열려 있을 수 있다고 사유에 적는다. 되돌린 뒤에는 시험하지 않으므로 열렸다고 단정하지 않는다.
- 고칠 때 필수 통신이 끊기는 것은 정책의 라벨과 Pod의 라벨이 어긋났을 때다. 정책이 우연히 넓게 열려 있어 되던 통신이, 바르게 좁히면 막힌다.

## 실행기가 뚫려도 할 수 없는 일

| 층        | 막는 것                                                                                                                                                                                                                            |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RBAC      | `shop`의 `orders-ingress`, `ledger-ingress` 둘만 읽고(`get`) 고친다(`patch`). 목록 보기, 만들기, 지우기, 다른 리소스는 없다                                                                                                        |
| 승인 정책 | 이 서비스 계정의 요청만 본다. 허용 라벨이 있는 네임스페이스여야 하고 들어오는 규칙 말고는 바꿀 수 없다. 규칙은 하나 이상, 출발지는 같은 네임스페이스의 Pod로만, 포트는 바꾸기 전과 같은 하나여야 한다. 출발지가 빈 규칙은 거절한다 |
| DB        | `NETWORK_`로 시작하는 작업만 읽고 넣고 고친다. 근거와 WAF 로그는 읽지 못한다([DB 계정](process-roles.md#db-계정))                                                                                                                  |

- 승인 정책은 [ValidatingAdmissionPolicy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)다. RBAC은 어느 정책을 고칠지만 정하고 무엇으로 고칠지는 정하지 못한다.
- `podSelector: {}`(네임스페이스 안의 모두)는 막지 않는다. 바꾸기 전 정책이 그 모양이었으면 막을 때 되돌리기도 거절된다. 그래서 뚫린 실행기는 `ledger`를 `shop` 안에는 열 수 있고 밖으로는 열 수 없다.
- 이 매니페스트는 `shop`의 kustomization에 넣지 않았다. 거기에는 `namespace: shop`이 적혀 있는데, 이 PC의 kubectl에 든 kustomize(v5.7.1)는 Kubernetes 1.21의 리소스 목록으로 네임스페이스에 속하는지를 가려서 그 뒤에 생긴 승인 정책에도 네임스페이스를 붙인다([소스](https://github.com/kubernetes-sigs/kustomize/blob/kustomize/v5.7.1/kyaml/openapi/openapi.go)로 본 것이고 돌려 보지는 않았다).

## 설정

| 설정                                                       | 기본값 | 뜻                                                                                                                      |
| ---------------------------------------------------------- | ------ | ----------------------------------------------------------------------------------------------------------------------- |
| `defenseloop.network-policy.asset-id`                      | 없음   | 정책을 고칠 네임스페이스의 자산 ID. 없으면 이 대응을 하지 않는다. `defenseloop.connectivity.asset-id`와 같아야 시작한다 |
| `defenseloop.network-policy.kubernetes-url`, `.ssl-bundle` | 없음   | API 서버의 주소와 CA가 든 SSL 번들                                                                                      |
| `defenseloop.network-policy.token`, `.token-file`          | 없음   | 실행기 서비스 계정의 토큰. 둘 중 하나만 준다                                                                            |
| `defenseloop.network-policy.namespace`                     | 없음   | 정책이 있는 네임스페이스                                                                                                |
| `defenseloop.connectivity.*`                               | 없음   | 프로브 주소([연결 시험의 설정](network-incident.md#설정)). 이 실행기도 직접 시험한다                                    |
| `defenseloop.response.max-retest-wait`                     | 10분   | 쓴 정책을 DB에 기록한 뒤 이 시간이 지나도 재검증에 모름이 남으면 사람에게 넘긴다                                        |

켜지기를 기다리는 5분은 WAF와 같은 설정(`max-propagation-wait`)이다. 두 시간 모두 재서 고른 것이 아니라 정한 값이다.

## 확인한 것

- `NetworkPolicyAdapterTest`: 다루는 모양과 다루지 않는 모양, 보내는 요청, 충돌과 거절, 되돌리기. API 서버는 대역이다.
- `NetworkReverificationTest`: 위 판정표.
- `NetworkPolicyResponseTest`: 정하기부터 되돌리기까지를 실행기의 DB 권한만으로 돌린다. 쓴 결과를 모를 때의 이어받기, 한도, 매트릭스나 정책이 바뀌었을 때, 클러스터를 다시 만들었을 때를 본다.
- `ResponseWorkerTest`, `DatabaseRolesTest`: 대상 자산의 종류로 작업이 나뉘는지, 실행기가 다른 실행기의 작업을 보거나 넣지 못하는지.
- `RoleFlowTest`: 로그 수집기, control-plane, 실행기를 따로 띄워 통신이 열린 때부터 승인, 복구, 되돌리기까지 돌린다.
- `ApprovalFlowTest`, `RoleFlowTest`: 승인 화면이 읽는 바꾸기 전후의 출발지(`networkChange`). 화면이 그 값을 제거, 추가, 그대로 둠으로 바꾸는 것은 자동 시험이 없다. control-plane에 시험용 사건을 넣고 눈으로 봤다.
- `ShopManifestTest`: 고칠 수 있는 정책이 매트릭스의 목적지와 같은지, 권한을 받는 계정과 승인 정책이 보는 계정이 같은지.
- kind(2026-12-26, 개인 PC, [원자료](../../experiments/run-kind-network-policy/README.md#결과)): 승인 정책은 시험한 요청 가운데 거절해야 할 것을 dry-run에서도 모두 거절했다. `ownerReferences`와 `finalizers`를 바꾸는 요청은 시험하지 않았다. 정책을 쓴 뒤 20번 모두 61ms 안에 막혔다(50ms마다 연결해서 쟀다). 사건은 하나씩 돌려 정상 처리, 실행기를 죽인 뒤 이어받기, 되돌리기까지 봤고 정책은 필요한 만큼만 썼다.

## 한계

- 이미 이어져 있던 연결은 정책을 바꿔도 끊기지 않을 수 있다. 구현마다 다르다([Kubernetes 문서](https://kubernetes.io/docs/concepts/services-networking/network-policies/)). 시험은 새 연결만 본다.
- 잘못 고치면 되돌릴 때까지 필수 통신이 끊긴다. 켜졌는지 확인하고 재검증하느라 매트릭스를 두 번 시험하므로 20초 남짓은 걸린다. kind에서 한 번 재니 적용부터 되돌리기까지 23.1초였다([결과](../../experiments/run-kind-network-policy/README.md#결과)).
- 정책은 그대로인데 Pod의 라벨이 바뀌어 통신이 끊긴 것도 우리 변경 탓으로 보고 되돌린다. 기준을 잰 뒤에 라벨이 바뀌어 위반이 막힌 것도 정책이 켜진 것으로 본다.
- 다른 정책이 연 위반, 정책이 없는 서비스, 매트릭스에 없는 포트는 고치지 못한다.
- 역할 없이 띄우면 이 워커와 WAF 워커가 스케줄러 스레드 하나를 함께 쓴다. 매트릭스를 시험하는 동안 다른 주기 작업이 기다린다.

## 아직 하지 않은 것

- EKS에서 하는 시험. 네트워크 정책을 집행하는 프로그램이 kind와 다르다.
