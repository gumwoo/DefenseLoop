# DefenseLoop — 자체 LLM 기반 클라우드 보안 검증 및 자동 대응 플랫폼

- 버전: v0.4 / 2026-12-18
- 유형: Full Stack · Cloud/Platform Engineering · DevSecOps · Agentic AI · MLOps
- 목표 환경: Private Cloud 및 기업 내부망 지향 (실험용 AWS 환경에서 검증)
- 개발 일정: 핵심 플랫폼 6주 + 모델 서빙·학습·통합 평가 3~4주 (9~10주 가정; 인원, GPU와 예산에 따라 조정)
- 변경 사항(v0.2): v0.1의 검증·대응·승인·롤백 기능 유지, 자체 모델 운영·로컬 RAG·보안 분석 특화 QLoRA·모델 비교 실험 추가
- 변경 사항(v0.3): 2026-12-18 원문 재확인 결과 반영. vLLM 비인증 엔드포인트 대응(Gateway 경로 허용 목록, 런타임 LoRA 교체 금지), NVD 선별 보강 정책(2026-04) 대응, KEV 우선·EPSS×CVSS 금지 규칙, Qwen 후속 모델 비교 후보, WAF 전파 지연 대기, EKS NetworkPolicy 제약, AWS 침투 테스트 금지 활동, OWASP LLM/Agentic Top 10 2026 매핑, 평가 데이터 누출·측정 편향 보완, 비교군 명칭 정리, 완료 기준 우선순위
- 변경 사항(v0.4): 기술 선택 근거를 별도 문서([DefenseLoop_기술선택_근거.md](DefenseLoop_기술선택_근거.md))로 분리하고 본문을 그 결정에 맞춤. 외부 리뷰 지적 반영: Model Gateway를 같은 Pod 사이드카 프록시로 바꿔 경로 제한(프록시)과 출처 제한(NetworkPolicy)을 분리, 실험 C 측정 경로를 Gateway 경유로 통일, 파인튜닝 "시도·검증은 필수 / 채택은 선택"으로 구분, WAF `UpdateWebACL` 전체 교체·`LockToken` 기반 동시 변경 처리 구체화. 조사 결과 반영: bf16 LoRA 기본 + QLoRA 비교, cvelistV5(CISA-ADP)를 취약점 주 소스로, go-ftw(Block 판정)와 WAF 로그(Count 관측) 분리, netassert, 공급망 고정 원칙, AWS 공식 요금·GPU 쿼터 기본값 0, v0.3 미확인 4건 해소. 2차 리뷰 반영: 근거 평가를 ID 유효성·해석 정확도·대응 추천 정확도로 분리, WAF 차단 판정을 상태 코드가 아닌 WAF 로그(`action`, `terminatingRuleId`, `nonTerminatingMatchingRules`) 기준으로 변경, 작업 큐에 lease·heartbeat·만료 작업 재수행·외부 호출 결과 대조(reconcile) 추가, 기술 선택 근거 문서를 기술 스택의 단일 기준 문서로 지정. 비용 통제 반영: 로컬 개발 + AWS 회차별 검증으로 개발·검증 환경 분리(15절), 실험별 측정 환경 규칙, 회차별 apply→destroy, 7주 차를 로컬 QLoRA 파이프라인 확인 + 클라우드 bf16 LoRA 학습으로 변경
- 변경 사항(2026-12-24): 인프라 구성 확정. 공격받는 앱은 EKS 밖 미니 스택에 두고, 관리 VPC에는 같은 이미지를 역할별로 나눠 띄운다(4절). 실행기는 WAF, NetworkPolicy, GitOps 셋으로 나눈다. S3 최소 사례를 필수로 올리고 S2는 선택으로 둠. EKS 회차의 기본 계획을 두 번에서 한 번(48시간)으로 합침. 인프라 검증 항목과 목표 추가(13절). 바꾼 이유는 [기술 선택 근거](DefenseLoop_기술선택_근거.md) 2-1, 2-5, 2-7~2-10
- 변경 사항(2026-12-28): 대량 조회 탐지(S4)를 더함. WAF 규칙에 걸리지 않는 조회 요청도 IP마다 서로 다른 값을 세어 사건으로 만들고 사람에게 넘긴다(6절). 이유는 [ADR-018](../adr/ADR-018-bulk-lookup-by-distinct-values.md)

## 1. 배경 및 문제 정의

기업의 클라우드 서비스에는 웹 공격, 취약 이미지, 내부 통신 정책 오류 등 다양한 보안 위험이 발생한다. 운영자는 탐지 후 여러 로그와 자산 정보를 확인하고 대응 정책을 선택해야 하며, 정책이나 패치 변경이 정상 서비스에 미치는 영향도 검증해야 한다. 또한 환경 정보와 보안 로그에는 민감한 데이터가 포함될 수 있어 외부 AI 서비스 전송이 제한될 수 있다.

Google Cloud Agentic SOC는 에이전트로 보안 분석과 대응 업무를 지원하고, Mandiant Security Validation은 반복적인 보안 통제 검증을 강조한다. DefenseLoop는 두 흐름을 하나의 실험용 운영 플랫폼으로 결합한다. 자체 LLM을 Private VPC에서 운영하고, 보안 업무에 맞게 모델을 추가 학습해 보안 대응 시간·정확성·가용성의 개선 여부를 측정한다. 기업 실무 도입을 목표로 한 개인/팀 포트폴리오용 PoC이지, 상용 보안 제품과 동등한 성능 또는 인증을 확보했다고 주장하지 않는다.

핵심 질문: 기업 데이터를 외부에 전송하지 않고도 자체 LLM을 활용해 클라우드 보안 사건을 정확하게 분석하고, 정상 서비스를 보호하면서 신속하고 안전하게 대응할 수 있는가?

## 2. 프로젝트 목표와 개발 범위

### 필수 목표
- 소유·승인된 격리 환경에서 실제 요청으로 보안 통제의 동작을 검증한다.
- 검사 결과, 로그, 자산 정보 등을 인시던트로 연관시키고 보안 위험 및 대응 후보를 제시한다.
- RAG를 통해 공개 취약점 정보와 내부 보안 가이드의 근거를 조회한다.
- 자체 오픈웨이트 LLM을 배포하고 파인튜닝 전후의 분석 성능을 비교한다.
- 정책 사전 검증, 권한 제한, 승인, 적용, 재검증, 복구의 전체 흐름을 구현한다.
- 정상 서비스 지연·오류율·오탐률과 모델 성능 및 비용을 함께 측정한다.

### 범위 결정
핵심 시나리오는 웹 보안 정책(WAF) 한 가지를 끝까지 완성하는 것이다. 내부 네트워크 정책(S3)은 최소 사례까지 필수로 하고, 이미지 패치(S2)는 선택으로 둔다. 대량 조회(S4)는 탐지해서 사람에게 넘기는 데까지만 한다. 자체 추론 운영은 목표 범위에 포함하되, 파인튜닝은 품질이 검증된 데이터가 확보되었을 때 수행한다. 파인튜닝 후 성능이 악화되면 기본 모델+RAG를 채택하고 악화 원인을 기록한다. KServe, llm-d, Kafka, 멀티 GPU 분산 추론 등은 필요성이 측정된 경우에만 도입한다.

## 3. 사용자와 기능

- 보안 운영자: 인시던트 조사, 근거·위험도·정책 diff 검토, 승인/반려, 재검증 및 롤백
- 플랫폼 운영자: 클라우드 자산 등록, 테스트 대상 범위와 권한 설정, 정책 버전·실행 상태 관리
- 모델 운영자: 모델·어댑터·프롬프트·데이터 버전 관리, 평가·서빙 상태, 비용 및 GPU 모니터링
- 감사자: 변경·승인 기록, 테스트 근거, 모델 버전과 결과 조회 (읽기 전용)

## 4. 시스템 아키텍처

```mermaid
flowchart TD
  OP[운영자: Next.js 관제 콘솔] --> API
  subgraph LAB[미니 스택 VPC: 공격받는 쪽]
    RED[EC2: 승인된 시험 요청]
    WAF[Internal ALB + AWS WAF]
    APP[Juice Shop]
    RED --> WAF --> APP
  end
  WAF --> LOG[(CloudWatch Logs: WAF 로그)]
  subgraph MGMT[관리 VPC]
    subgraph EKS[EKS: 프라이빗 서브넷]
      API[control-plane: 콘솔 API·승인·결정적 검증]
      COL[로그 수집기: 로그를 읽고 통신을 시험해 사건 생성]
      EXEC[WAF 실행기 ×2: 정책 변경·재검증·롤백]
      NPEXEC[NetworkPolicy 실행기 ×2]
      ORCH[Python 분석 에이전트]
      subgraph GPU[GPU 노드 0↔1]
        GW[Model Gateway nginx] --> MODEL[vLLM: Base / 승인된 LoRA 모델]
        TEI[임베딩 서버 TEI]
      end
      S3[S3 시험용 서비스: 별도 네임스페이스]
      GITEXEC[GitOps 실행기: S2를 할 때]
      ARGO[Argo CD: S2를 할 때]
      API --> ORCH
      ORCH --> TEI
      ORCH --> GW
      NPEXEC --> S3
    end
    DB[(RDS PostgreSQL + pgvector: 사건·승인·원본 정책·작업·감사 로그·근거 문서)]
  end
  LOG --> COL
  LOG --> EXEC
  API --> DB
  COL --> DB
  EXEC --> DB
  NPEXEC --> DB
  GITEXEC --> DB
  GITEXEC -->|커밋| GIT[(배포 저장소)] --> ARGO
  ORCH -->|읽기만| DB
  EXEC -->|Web ACL 변경| WAF
  EXEC -->|VPC 연결: 재검증·표지 요청| WAF
  subgraph TRAIN[별도 GPU 서버: 학습·평가]
    DATA[검토된 비식별 데이터와 벤치마크]
    TUNE[PEFT/QLoRA 학습 Job]
    EVAL[독립 평가와 릴리스 게이트]
    REG[승인된 모델·어댑터 저장소]
    DATA --> TUNE --> EVAL --> REG
  end
  REG --> MODEL
```

### 환경 분리 및 책임
- 테스트 영역(미니 스택 VPC): 외부에 공개하지 않은 실습 애플리케이션, 승인된 요청 세트, 가상 데이터만 사용. 시험 요청을 보내는 EC2에는 관리 API·DB·GPU에 닿는 길과 정책을 바꾸는 권한을 주지 않는다.
- 관리 영역(관리 VPC): 웹/API, 정책 실행기, 감사 저장소. 테스트 영역과 분리하고 필요한 로그 전달 경로, 제한된 정책 API, 실행기가 내부 ALB로 보내는 요청만 허용한다.
- AI 서빙 영역: 내부 서비스 엔드포인트를 통한 인증된 호출만 허용. 자체 모델이 인터넷이나 클라우드 제어 권한에 직접 접근하지 않는다. vLLM의 API 키 설정만 보안 경계로 사용하지 않고 네트워크·인증 프록시로 접근을 제한한다. vLLM 문서상 `--api-key`는 `/v1`, `/v2`, `/inference`, `/cohere` 경로만 보호하며 `/invocations`(추론), `/metrics`, `/tokenize`, `/score`, `/pooling` 등은 키 설정과 무관하게 인증 없이 열린다. 또한 Kubernetes NetworkPolicy는 L4(포트) 단위라 HTTP 경로를 제한하지 못한다. 그래서 Model Gateway를 vLLM과 같은 Pod의 사이드카 프록시(nginx)로 두고 역할을 나눈다.
  - vLLM은 Pod 루프백(127.0.0.1)에만 바인딩해 Pod 밖에서 직접 접근할 수 없게 한다.
  - 프록시 추론 포트: 인증 후 `/v1/chat/completions`, `/v1/models`만 전달한다(경로 제한).
  - 프록시 메트릭 포트: `/metrics`만 전달한다.
  - NetworkPolicy: 추론 포트는 분석 에이전트(와 실험 C 부하 발생기)에게만, 메트릭 포트는 Prometheus에게만 연다(출처 제한).
  - 결과적으로 Prometheus도 추론 경로를 호출할 수 없고, 어떤 클라이언트도 `/invocations`·`/tokenize` 같은 비인증 경로에 닿지 못한다.
- 학습 영역: 학습 Job, 모델 평가, 어댑터 검증. 서빙과 분리하고 직접 운영 데이터나 인프라 변경 권한을 부여하지 않는다. 모델과 데이터셋의 출처·라이선스·해시를 기록한다.
- 개발 순서: Docker Compose/kind에서 기능을 구축한 뒤 EKS/AWS WAF 및 GPU 연동. 논리적으로 검증 서버·방어 환경·관리/AI 영역을 분리하지만 반드시 서버를 2~3대만 사용한다는 전제는 두지 않는다.

### 인프라 구성

미니 스택은 AWS에서 한 번 띄워 확인했고, 실행기 가운데 지금 코드에 있는 것은 WAF 실행기와 NetworkPolicy 실행기다. control-plane 앱은 설정으로 역할을 나눌 수 있지만([역할별로 나눠 띄우기](../design/process-roles.md)) 나눠 띄운 환경은 로컬 kind뿐이다. EKS·RDS·VPC 연결은 [Terraform과 매니페스트](../../infra/terraform/eks-stack/README.md)만 있고 AWS에 띄워 보지 않았다. 그렇게 나눈 이유는 [기술 선택 근거](DefenseLoop_기술선택_근거.md) 2-9절에, 넣지 않은 것은 2-10절에 있다.

- **미니 스택 VPC(공격받는 쪽)**: 내부 ALB + AWS WAF → Juice Shop. WAF 로그는 CloudWatch Logs로 간다. EKS 안에 두지 않는다.
- **VPC 연결**: WAF 실행기가 보내는 재검증 요청과 표지 요청(정책이 켜졌는지 묻는 요청)만 내부 ALB로 지나간다.
- **관리 VPC**
  - EKS Standard + Managed Node Group. 노드는 프라이빗 서브넷에 두고 NAT Gateway는 1개다.
  - CPU 노드 2대. 정책을 바꾸는 중에 노드가 죽어도 다른 노드에서 이어받는지 시험하려는 것이다. 한 대가 죽어도 남은 한 대가 필수 작업을 감당하는 크기여야 한다. kind에서 재고 `c5a.large`로 정했다(근거 문서 2-1).
  - GPU 노드 0↔1대. 실험 시간에만 수동이나 스케줄로 켠다. nginx → vLLM과 임베딩 서버(CPU로 계산)가 여기서 돈다. 모델 파일은 클러스터 안의 Job이 정해 둔 리비전을 받아 해시를 확인해 PVC에 넣고, 학습한 어댑터는 사람이 PC에서 복사한다.
  - control-plane, 로그 수집기, 실행기, 에이전트, 임베딩 서버(TEI)를 따로 띄운다. 앞의 셋과 취약점 수집기는 같은 이미지를 설정(프로필)만 바꿔 띄운다. 코드를 여러 서비스로 쪼개지 않는다.
  - 실행기는 WAF, NetworkPolicy(S3), GitOps(S2를 할 때) 셋이고 각각 다른 Pod다. Pod 하나에는 서비스 계정을 하나만 붙일 수 있어서, 권한을 나누려면 Pod도 나눠야 한다.
  - 실행기는 노드마다 하나씩 두 개를 띄운다. 노드가 갑자기 끊기면 Kubernetes는 기본으로 5분을 기다린 뒤에야 Pod를 옮기는데, 작업 큐는 lease 30초가 지나면 다른 워커가 이어받는다. 끊긴 노드의 실행기가 계속 돌 때 무엇까지 막는지는 근거 문서 2-9절에 있다.
  - S3 시험용 서비스는 EKS 안의 별도 네임스페이스에 둔다.
  - RDS PostgreSQL 단일 AZ를 클러스터 밖에 둔다. 되돌릴 원본 정책, 승인 기록, 감사 로그, 작업 큐가 클러스터와 함께 사라지면 안 되기 때문이다.
  - Prometheus와 Grafana는 회차 동안에만 띄운다.
- **별도 GPU 서버**: 학습과 평가만 한다. 운영 권한이 없다.
- **다루지 않는 것**: RDS가 단일 AZ이고 NAT Gateway가 1개라 노드 장애까지만 다룬다. AZ 장애는 범위 밖이다. 부하에 따라 저절로 늘어나는 것도 없다.

### 역할별 권한

| 역할 | AWS·Kubernetes | DB |
|---|---|---|
| control-plane | 없음 | 사건, 분석 결과, 승인, 작업 등록, 분석 작업(`ANALYZE`) 처리, 사건에 문서 근거 붙이기, 모델 호출 기록 |
| 로그 수집기 | WAF 로그 읽기, 통신 시험 프로브 부르기 | 로그와 읽은 위치, 연결 시험의 결과, 사건, 사건에 붙는 근거 저장 |
| WAF 실행기 | 지정한 Web ACL 조회·변경, WAF 로그 읽기(재검증이 로그를 직접 읽는다). Kubernetes 권한 없음 | 작업, 변경 기록, 재검증 기록과 그때 읽은 로그, 사건 상태, 다시 정한 대응안. 사건에 붙은 로그는 읽기만 |
| 취약점 수집기 | 없음. 인터넷에서 받는다 | 취약점 근거와 수집 기록 |
| NetworkPolicy 실행기(S3) | 정한 네임스페이스의 정해 둔 NetworkPolicy만 조회·변경, 통신 시험 프로브 부르기. AWS 권한 없음 | 작업, 변경 기록, 연결 시험의 결과, 사건 상태, 다시 정한 대응안 |
| GitOps 실행기(S2, 앞으로 만든다) | 배포 저장소의 Git 쓰기만. AWS 권한과 Kubernetes 변경 권한 없음(배포는 Argo CD가 한다) | 작업, 변경 기록, 사건 상태 |
| 에이전트 | 없음 | 근거 문서 읽기만 |
| vLLM | 없음, 인터넷 차단 | 없음 |

- 표는 EKS 기준이다. 로컬 kind에서는 WAF 실행기가 Coraza 정책이 든 ConfigMap을 읽고 고친다.
- control-plane이 작업을 등록하는 것은 승인과 적용 작업 등록이 한 트랜잭션이기 때문이다. 정책을 바꾸는 작업을 가져가 처리하는 것은 실행기다. 에이전트를 부르는 분석 작업은 AWS 권한이 필요 없어 control-plane이 처리한다.
- 취약점 수집기는 구조도에 없다. control-plane과 같은 이미지의 네 번째 역할이고 로컬 기본 구성에는 띄우지 않는다. 인터넷에 나가야 해서 다른 역할에 합치지 않았다.
- 근거 문서 색인은 문서를 바꿨을 때 사람이 에이전트 이미지로 한 번 돌린다. 서버로 떠 있는 에이전트와 DB 계정을 나눈다.
- 감사 로그는 control-plane, 로그 수집기, 실행기가 모두 쓴다. 고치거나 지우는 권한은 어느 역할에도 주지 않는다.
- 역할마다 켜는 일과 거절하는 설정은 [역할별로 나눠 띄우기](../design/process-roles.md)에 있다. 계정마다 읽고 넣고 고칠 수 있는 테이블도 거기에 있다. 역할 없이 이 PC에서 띄울 때는 프로세스 하나가 계정 하나로 모두 한다.

### 격리

- **AWS 권한**: Pod Identity로 역할마다 IAM 역할을 따로 주고, Pod가 노드 자격 증명(IMDS)에 닿지 못하게 한다.
- **통신**: 네임스페이스 NetworkPolicy로 필요한 곳만 열고, 꼭 막아야 할 것은 ClusterNetworkPolicy(Admin tier)로 고정한다. VPC CNI의 strict 모드를 쓰면 CoreDNS까지 정책이 있어야 한다.
- **리소스 변경**: NetworkPolicy 실행기가 바꿀 수 있는 정책은 RBAC으로, 바꿀 수 있는 네임스페이스와 내용(들어오는 규칙만, 같은 네임스페이스의 Pod와 같은 포트로만)은 ValidatingAdmissionPolicy로 제한한다([네트워크 정책 대응](../design/network-policy-response.md)).
- **한계**: Pod는 노드의 커널을 함께 쓴다. 컨테이너를 벗어난 공격까지 막는 격리는 아니다.

### 정책 관리 주체

| 정책 | 처음 만드는 쪽 | 대응으로 바꾸는 쪽 |
|---|---|---|
| WAF 규칙 | Terraform(미니 스택). 만든 뒤에는 WAF 실행기가 바꾼 규칙을 건드리지 않는다(`ignore_changes`) | WAF 실행기 |
| ClusterNetworkPolicy, 기본 차단 정책 | 초기 구성(Terraform이나 Git) | 없음 |
| 네임스페이스 NetworkPolicy 가운데 대응 대상 | 초기 구성. 실행기는 있는 정책의 들어오는 규칙만 고치고 만들거나 지우지 않는다 | NetworkPolicy 실행기 |

NetworkPolicy 실행기가 바꾸는 정책은 Argo CD가 관리하는 Git에 넣지 않는다. 넣고 자동 복구를 켜면 Argo CD가 대응을 되돌릴 수 있다(근거 문서 2-9).

## 5. 에이전트와 안전한 자동 대응

| 역할 | 기능 | 권한 |
|---|---|---|
| Test Agent | 승인된 테스트 시나리오를 실행하고 결과 수집 | 사전 등록된 대상/시나리오만 실행; 외부 탐색·자율 공격 코드 생성·임의 명령 금지 |
| Analysis Agent | 사건의 위험도, 영향 범위, 근거, 방어 후보 분석 | 읽기 전용 등록 도구로 로그·자산·정책·취약점 정보 조회 |
| Policy Validator | 대응 후보의 근거, 허용 범위, 정책 버전, 영향과 승인 조건 검사 | 결정적 코드; AI에게 판정 권한 위임하지 않음 |
| Response Executor | 승인된 정책 템플릿 적용 | 최소 IAM/RBAC, 자원 범위 제한, 변경 멱등성, 이력 기록 |
| Verification Agent | 보안 재검사, 정상성 검사 결과 비교 및 리포트 | 테스트 데이터 및 메트릭 읽기; 정량 판정은 코드가 수행 |

워크플로는 `DETECTED → TRIAGED → PROPOSED → VALIDATED → APPROVED → APPLYING → VERIFYING → RESOLVED`로 진행하며 실패 시 `ROLLING_BACK → ROLLED_BACK` 또는 `MANUAL_REQUIRED`로 전환한다. 모델은 JSON Schema에 맞춰 사건 ID, 사건 유형, 위험도, 근거별 핵심 판단(구조화 필드 + 근거 ID), 승인된 템플릿 ID(대응이 필요 없으면 `NO_ACTION`, 사람 판단이 필요하면 `MANUAL_REQUIRED`), 영향 범위만 반환한다. WAF 로그에 판단할 수 없는 것이 있으면 모델이 대응을 골라도 코드가 거절한다. 임의 명령·정책 생성·실행은 허용하지 않는다. 정책 변경은 승인이 필요하고, 명확히 사전 승인된 저위험 작업만 조건부 자동화 후보로 삼는다. 정보 부족이나 잘못된 근거면 상태를 보존하고 수동 확인한다. 모델이 끝내 답하지 못하면 정해 둔 규칙으로 분석한다. AI가 스스로 공격에 적응하거나 새 공격을 생성하는 기능은 범위에서 제외한다.

## 6. 실제 보안 검증 시나리오

### S1 (핵심). 웹 애플리케이션 보안 정책 및 오탐
- 소유한 격리 환경에서 승인된 보안 테스트와 정상 요청 세트를 실행한다.
- WAF 및 애플리케이션 이벤트를 수집하고 분석 에이전트가 근거와 허용된 정책 후보를 제시한다.
- 적용 전 스테이징 및 Count 모드 관측 결과를 검토하고 승인 후 Block 모드 전환을 검증한다. 전환 단위는 WAF 전체가 아니라 규칙 하나다. 어느 규칙을 바꿀지는 모델이 아니라 control-plane이 WAF 로그로 계산한다(`docs/design/rule-planning.md`).
- 판정 도구: HTTP 상태 코드만으로는 WAF 차단과 애플리케이션 자체의 403(권한 없음 등)을 구분할 수 없으므로, 최종 판정은 AWS WAF 로그로 한다.
  - 모든 시험 요청에 고유 시험 ID 헤더를 붙여 보내고, WAF 로그의 요청 헤더(`httpRequest.headers`)로 요청과 로그를 1:1로 묶는다.
  - Block 판정: 로그의 `action`이 `BLOCK`이고 `terminatingRuleId`가 기대한 규칙일 때만 "WAF가 차단"으로 센다. 다른 규칙이 차단했으면 "차단됐지만 기대 규칙 아님"으로 따로 센다.
  - Count 관측: Count 규칙의 매칭은 요청을 끝내지 않으므로 `nonTerminatingMatchingRules` 목록에 `action: count`로 남는다(AWS WAF 로그 필드 문서). 이 목록에 기대 규칙이 있는지로 Count 모드 탐지율과 정상 요청 오탐률을 계산한다.
  - 애플리케이션 403 구분: WAF 로그 `action`이 `ALLOW`인데 응답이 403이면 애플리케이션이 반환한 것으로 분류한다. 애플리케이션 접근 로그의 시험 ID로 교차 확인한다.
  - go-ftw cloud mode는 요청 실행과 1차 확인(상태 코드)에만 쓰고, 보고 지표는 로그 기준 판정만 사용한다. 로그 전달 지연이 있으므로 판정은 시험 묶음이 끝나고 로그가 모두 도착한 뒤(시험 ID 개수로 확인) 수행한다. 정상 요청 세트는 Juice Shop OpenAPI·E2E 업무 흐름과 오탐 유발형 정상 입력으로 직접 구성하고 생성 규칙·시드·해시를 manifest로 남긴다. GoTestWAF는 버전을 고정한 외부 기준선으로 1회 측정한다.
- WAF 동시 변경 처리: `UpdateWebACL`은 변경 가능한 설정 전체를 교체하고, `LockToken`으로 낙관적 잠금을 한다(AWS WAFV2 API). executor 절차는 다음과 같다.
  1. `GetWebACL`로 현재 사양과 `LockToken`을 읽고, 사양 전체를 변경 전 스냅샷으로 저장한다(정책 버전 테이블).
  2. 승인된 템플릿이 만든 변경분(diff)만 현재 사양에 적용해 전체 사양을 만든다. 변경분을 정할 때의 기준 사양 해시와 현재 사양 해시가 다르면 적용하지 않고, 변경분을 다시 정해 다시 승인받는다.
  3. `UpdateWebACL`을 `LockToken`과 함께 호출한다. `WAFOptimisticLockException`이면 다른 변경이 끼어든 것이므로 덮어쓰지 않는다. 다시 읽어 기준 사양 해시가 그대로면 1회만 재시도하고, 또 충돌하면 `MANUAL_REQUIRED`로 보낸다. 해시가 달라졌으면 2번과 같이 다시 정한다.
  4. 응답의 `NextLockToken`과 적용 후 사양 해시를 기록한다.
  5. 롤백도 같은 규칙을 따른다. 현재 사양이 우리가 적용한 사양(해시)과 같을 때만 스냅샷으로 되돌리고, 그 사이 다른 변경이 있었다면 자동 롤백하지 않고 `MANUAL_REQUIRED`로 보낸다.
  - 같은 Web ACL에 대한 DefenseLoop 내부 변경은 DB에서 리소스 단위 잠금(한 번에 하나의 APPLYING 작업)으로 직렬화하고, `LockToken`은 콘솔 등 외부 변경과의 충돌을 잡는 용도로 쓴다.
- AWS WAF 변경은 반영까지 수 초~수 분이 걸리며 그동안 일부 위치에만 새 규칙이 적용될 수 있다(AWS WAF 문서). 재검증은 적용 API 성공 직후가 아니라 전파 확인(정책 버전 조회 + 표지 요청 폴링, 최대 대기 시간 설정) 후 시작하고, 전파 대기 시간을 별도 지표로 기록한다. 최대 대기 시간 안의 전파 미완료는 실패로 보지 않아 불필요한 롤백이 일어나지 않게 한다. 최대 대기 시간을 넘기면 되돌리고 사람에게 넘긴다.
- 같은 테스트와 정상 요청으로 방어 효과·정상 요청 오탐률·p95 지연·오류율을 비교한다. 실패 기준 도달 시 정상성 및 보안 위험을 고려하여 복구한다.
- WAF는 임시 완화일 수 있으며 코드나 의존성 수정은 근본 조치로 별도 추적한다.

### S2 (선택). 컨테이너 취약 이미지 및 패치
- S3 다음에 만들고 kind에서 먼저 확인한다. 통과하면 EKS 회차에도 올린다. Argo CD는 이 시나리오에서만 쓴다.
- 이미지 검사 결과와 배포된 자산을 연결하고 공개 취약점·패치 정보와 환경 조건을 조회한다.
- 파인튜닝 모델이 우선순위, 근거, 승인된 개선 후보를 제시하는지 측정한다.
- 운영자 승인 후 GitOps로 수정된 이미지 배포, 이미지 재검사 및 헬스체크·정상 요청 검증을 수행한다.
- 배포 실패 시 복구와 함께 취약 이미지로 회귀하는 위험을 명시하고 보완 통제 혹은 수동 판단을 적용한다.

### S3 (최소 사례 필수). Kubernetes 내부 통신 정책
- DefenseLoop가 NetworkPolicy를 직접 바꾸는 대응이고, EKS를 고른 첫째 이유다(근거 문서 2-1). 최소 사례는 아래 흐름을 통신 위반 하나로 끝까지 도는 것이다. 시험용 서비스는 EKS 안의 별도 네임스페이스에 둔다.
- 실습 서비스 간 허용/금지 통신 매트릭스를 정의하고 실제 연결성 확인을 수행한다. 매트릭스는 netassert YAML(출발지·목적지·포트·기대 결과)로 관리하고, 판정에 쓰는 시험은 전용 프로브 Deployment가 직접 한다(2026-12-25 변경). netassert는 연결 거절과 시간 초과를 같은 결과로 내서 죽은 서비스를 "막힘"으로 세게 되고, Pod에 임시 컨테이너를 넣는 권한이 필요하다. netassert는 사람이 한 번 돌려 두 결과를 견준다(근거 문서 6-4).
- 대응이 고칠 통신은 Admin tier ClusterNetworkPolicy로 고정하지 않는다(2026-12-25 변경). 금지 통신을 Admin Deny로 막아 두면 위반이 생길 수 없고, 필수 통신을 Admin Accept로 열어 두면 잘못된 대응을 되돌리는 것을 볼 수 없다. Admin 정책은 대응이 넘으면 안 되는 바깥 경계(다른 네임스페이스에서 데이터 저장소로 오는 통신)에 쓴다. executor는 네임스페이스 NetworkPolicy만 고치고, 네임스페이스 정책은 Admin의 결정을 뒤집을 수 없으므로 이 경계를 열 수 없다. executor가 고치는 정책에는 ValidatingAdmissionPolicy로 허용 네임스페이스와 바꿀 수 있는 내용의 제한을 한 번 더 건다([네트워크 정책 대응](../design/network-policy-response.md)).
- 위반 또는 설정 드리프트에서 사건을 생성하고 정책 후보를 제시하여 승인 후 변경한다.
- 연결성 매트릭스 전체를 다시 검증해 필수 서비스 통신이 깨질 경우 복구한다. NetworkPolicy 집행 지원 플러그인/설정을 사전에 확인한다.
- EKS(Amazon VPC CNI) 제약: 정책은 EC2 Linux 노드에만 적용되고 Fargate·Windows 노드에는 적용되지 않는다. 네트워크 정책 에이전트는 Pod를 네임스페이스와 "이름의 마지막 하이픈 앞부분"으로 식별하므로, 같은 노드에서 이 부분이 같은 Pod(예: `app-a`, `app-b`)는 같은 규칙을 공유한다. 테스트용 Pod는 이 식별자가 겹치지 않게 이름을 짓는다. EKS 사용자 가이드는 일반 NetworkPolicy와 Admin 정책(ClusterNetworkPolicy) 모두 VPC CNI 1.21.0 이상을, What's New 공지는 ClusterNetworkPolicy에 1.21.1 이상을 적고 있어 1.21.1 이상을 사용한다.

### S4. 대량 조회 탐지
- 번호나 이메일을 바꿔 가며 남의 정보를 조회하는 요청은 WAF 규칙에 걸리지 않는다. 정해 둔 API로 온 요청에서 IP마다 서로 다른 조회 값을 세고, 30분에 10가지나 24시간에 50가지를 넘으면 사건을 만든다. 기준값의 근거와 세는 방법은 [대량 조회로 사건 만들기](../design/lookup-incident.md)에 있다.
- 세어서 정하는 일이라 모델에게 묻지 않는다. 규칙 분석이 위험도 `HIGH`, 대응 `MANUAL_REQUIRED`로 답하고, 콘솔에 기준을 넘은 IP를 보여 준다. 자동으로 막지 않는다.
- 훔친 서명 키로 토큰을 만들어 남의 "내 정보" 페이지를 여는 공격은 URL이 모두 같다. 정해 둔 API에서는 조회 값 대신 토큰에 적힌 계정 번호를 센다. 기준은 10분에 10개, 24시간에 50개 초과다([IP 하나가 접근한 계정 수로 사건 만들기](../design/account-access-incident.md)).
- 실험 A(AI 필요성)의 평가 데이터에는 넣지 않는다.

### 공통 범위와 안전
테스트는 직접 소유하고 명시적으로 승인한 격리 환경에서 제한된 요청으로 진행한다. AWS 허용 서비스/보안 테스트 정책을 확인하며 DDoS 시뮬레이션, 파괴적 행위, 외부 스캔, 자격 증명 탈취 및 운영 네트워크 접근은 범위에 포함하지 않는다. 정상 서비스 부하 검증은 일반적인 허용 요청만 사용한다.

AWS 침투 테스트 정책(2026-12 확인)의 사전 승인 불필요 서비스에는 EC2, WAF, NAT 게이트웨이, ELB, ECS, Fargate 등이 있으나 EKS는 별도로 명시되어 있지 않다. 테스트 대상은 EKS 워커 노드(EC2)와 ALB/WAF로 한정하고, EKS 제어 평면 자체는 테스트하지 않는다. 금지 활동에는 DoS/DDoS·시뮬레이션 DDoS뿐 아니라 포트·프로토콜 플러딩, 요청 플러딩(로그인·API 요청)이 포함되므로 실험 B·C의 요청은 사전에 정한 낮은 속도 상한과 총량 안에서만 보낸다. 명령 및 제어(C2)를 포함하는 테스트는 하지 않는다.

## 7. RAG: 최신 보안 지식과 내부 정책

| 자료 | 역할 |
|---|---|
| CVE List V5 (CVEProject/cvelistV5) | 주 소스. CVE 원문 레코드와 CISA-ADP 컨테이너(SSVC 등). CVE Program 이용약관 적용 |
| NVD CVE API | 보조 소스. NVD가 보강한 CVSS·CPE가 있을 때 사용. 2026-06부터 CISA-ADP의 SSVC와 "affected" 데이터 포함. 선별 보강 정책으로 CVSS·CPE가 비어 있을 수 있음 |
| OSV / GitHub Advisory Database | 보조 소스. 실습 앱 의존성 같은 오픈소스 패키지 취약점. 소스별 라이선스가 달라 필요한 생태계만 수집 |
| CISA KEV | 악용이 확인된 취약점의 공개 목록(과거 사실 기록). 공식 JSON/CSV 피드로 수집 가능 (2026-12-17 기준 catalogVersion 2026.12.17, 1,853건) |
| FIRST EPSS | 향후 30일 내 악용 활동 관측 확률에 관한 추정값(미래 예측); 환경별 손실이나 종합 위험도는 아님. 매일 갱신, 등록 없는 공개 API/CSV, 점수 생성은 Empirical Security가 수행 |
| 공급업체 보안 권고문 | 영향 버전, 수정 버전, 완화 또는 대응 권고 |
| 자체 실험 자산·정책·운영 문서 | 노출 여부, 필수 서비스, 승인 정책, 실제 검사 결과 |

CVE ID·버전·자산 ID 등 정확 일치가 필요한 데이터는 SQL 등 구조화 검색을 우선한다. 정책 및 문서 근거는 pgvector 기반 검색과 키워드 검색을 조합한다. 검색 전 자산/문서의 접근 권한과 범위를 검사하며 모델에는 최소한의 근거만 제공한다. 출처 ID, URL/문서 버전, 수집 시점, 데이터 스냅샷 버전을 보존한다. EPSS, KEV, CVSS 등의 신호는 서로 다른 의미를 가지므로 어느 하나로 위험도를 결정하지 않고 자산 노출·비즈니스 영향·완화 여부와 함께 평가한다. 결정적 규칙으로 다음을 고정한다: (1) KEV에 등재된 CVE는 EPSS 값과 무관하게 KEV 신호를 우선한다(EPSS FAQ 권고). (2) EPSS 확률과 CVSS 점수를 곱하거나 합산한 값을 위험도로 쓰지 않는다(확률과 순서형 점수의 곱은 해석 불가). (3) EPSS는 확률(probability)을 기본으로 쓰고 백분위(percentile)는 상대 순위 표시용으로만 쓴다.

NVD 수집 및 보강 누락 대응:
- 2026-04-15 NIST 공지로 NVD는 기준을 충족한 CVE만 보강(CVSS·제품 목록 등)하고 나머지는 "Lowest Priority - not scheduled for immediate enrichment"로 둔다. 우선 보강 기준은 (1) CISA KEV 등재 CVE(접수 후 1영업일 내 목표), (2) 미국 연방정부가 쓰는 소프트웨어, (3) EO 14028이 정의한 핵심 소프트웨어다. 2026-03-01 이전 적체분은 "Not Scheduled"로 옮겨졌고, CNA가 이미 점수를 준 CVE에는 NIST 별도 점수를 기본 제공하지 않는다. 실습 앱의 오픈소스 의존성 CVE는 상당수가 보강 대상 밖일 가능성이 높으므로(예측) OSV·GHSA·공급업체 권고문을 함께 쓰고, CVE 원문의 주 소스는 cvelistV5로 둔다. NVD 레코드에 CVSS·CPE가 없는 경우를 정상 상황으로 처리하고, 공급업체 권고문과 CISA-ADP 데이터(SSVC, affected)로 보완하며, 보강 누락 사실을 불확실성으로 모델과 운영자에게 표시한다. 보강 누락을 "위험 낮음"으로 해석하지 않는다.
- 요청 한도: API 키 없이 30초당 5건, 키 사용 시 30초당 50건. KEV 등재 CVE와 자산에 관련된 CVE만 `cveId`로 한 건씩 받고, 요청 간 약 6초 대기(NVD 권장). 전체를 받게 되면 초기 적재는 `startIndex` 페이지 순회, 이후 증분은 `lastModStartDate`/`lastModEndDate`로 2시간에 1회 이하로 한다.
- 2026-08-26부터 `/cvehistory` 응답의 affected 전체 JSON은 GitHub 링크로 대체되었다. `/cves/` 응답은 최신 affected 전체를 그대로 반환하므로 수집은 `/cves/` 기준으로 한다.

내부망 모드는 인터넷 수집을 강제하지 않는다. 공개 자료는 승인된 연결 구간에서 수집하고 검증된 스냅샷만 내부로 반입하는 구조를 설계한다. 갱신 실패 시 마지막 갱신 시각과 오래된 정보 경고를 표시하며, 불확실성은 보안 담당자에게 전달한다. 최신성 요구를 파인튜닝으로 해결하려고 하지 않는다.

## 8. 자체 LLM 및 파인튜닝 설계

### 모델 선정 원칙
- 기준 모델: `Qwen/Qwen3-4B-Instruct-2507` (2025-07 공개, 모델 카드 기준 Apache-2.0, non-thinking 전용, 네이티브 컨텍스트 262,144, `vllm>=0.8.5`; 이용 및 재배포 조건은 정확한 버전으로 별도 검토). 표준 Transformer 구조라 LoRA/QLoRA 및 vLLM 어댑터 서빙 사례가 많다는 점(HF 모델 트리 기준 어댑터 6,000건 이상)을 기준 모델 채택 이유로 둔다. 최신·최고 모델이라는 주장이 아니다.
- 후속 모델 비교 후보(선택): `Qwen/Qwen3.5-4B`(2026-02 공개, Apache-2.0). 다만 Vision Encoder를 포함한 멀티모달 모델이고(텍스트 전용 서빙 시 `--language-model-only`), Gated DeltaNet과 Gated Attention을 섞은 하이브리드 구조이며, 기본이 thinking 모드다. 이 구조에서 bitsandbytes 4비트 QLoRA 학습과 vLLM LoRA 어댑터 서빙이 동작하는지 확인되지 않았으므로, 기준 모델 실험 완료 후 호환성 스파이크(반나절~1일)를 거쳐 통과할 때만 비교군에 넣는다. 2026-12 기준 Qwen3.6·3.8·Qwen4 계열도 공개되어 있으나 27B 이상 또는 35B MoE로 16~24GB 단일 GPU 범위를 벗어나 이번 범위에서 제외한다.
- 대안: 합리적인 GPU 메모리에서 동작하는 3B~9B급 지시 모델. 한·영 보안 문서 이해, 스키마 생성, 근거 준수, 비용, 라이선스, vLLM 및 어댑터 호환성을 평가 후 결정한다. 모델 선택 이유와 최신 모델을 기준으로 삼지 않은 이유는 ADR로 남긴다.
- 컨텍스트 길이: 네이티브 최대값(262K)으로 서빙하지 않는다. 실제 사건 입력+RAG 근거 길이 분포를 측정한 뒤 `--max-model-len`을 그에 맞게 제한해 KV cache 메모리와 동시성을 확보한다.
- 모델 버전, 토크나이저, 프롬프트, 양자화 방식, 추론 파라미터 및 서빙 버전을 기록한다.

### 방어 분석 특화 학습 목표
- 보안 로그/검사 결과를 일정한 사건 유형 및 위험도 체계로 분류
- 올바른 근거 ID 및 승인된 대응 템플릿 ID를 선택
- 증거 부족이나 승인 필요 상황에서 `MANUAL_REQUIRED`를 선택. 예외: 공격 탐지 규칙에 걸렸지만 통과한 공격은 앱에서 효과를 냈는지 모른다는 이유만으로 넘기지 않고 규칙 차단을 고른다(라벨 기준서 6절)
- 모호하거나 상충하는 근거를 명시하고 불필요한 권한 확대/변경을 제안하지 않음
- 공격 기법 생성이나 공격 성능 향상을 위한 추가 학습은 하지 않음

### 데이터셋 수집 및 품질 관리
1. 자체 실험의 비식별 로그, 보안 검사 결과, 자산 메타데이터와 운영자가 승인한 판단/템플릿을 수집한다.
2. 공개 권고문에서 근거와 정책 분류에 필요한 범위만 활용하고 정확한 출처 및 라이선스를 기록한다.
3. 비정상/정상/증거 불충분/오탐/실행 금지 상황을 포함한다. 자동 생성 데이터는 실제 정답과 대조 검토하고 검증되지 않은 모델 답변을 그대로 정답으로 두지 않는다.
4. IP·토큰·사용자 데이터 등 실제 민감정보는 수집 단계에서 제거하고 별도 승인 없이 외부 API에 전송하지 않는다.
5. 초반 데이터 목표는 검토된 100~200건의 파일럿, 확장 시 300~500건 이상 학습·검증 사례 및 100~200건 독립 평가를 가정한다. 숫자는 품질보다 우선하지 않으며 성능을 보장하지 않는다.
6. 사건 템플릿, 자산/취약점 계열 및 시간 기준으로 그룹 분할한다. 동일 사건의 유사 샘플이 훈련·평가에 섞이지 않도록 중복 제거하고 평가 데이터를 먼저 고정한다. 최신 취약점 정보를 다루는 평가에서는 해당 시점에 이용 가능했던 RAG 스냅샷을 사용한다.
7. 학습 데이터 대부분이 자체 실험실의 정해진 시나리오 템플릿에서 나오므로, 튜닝 효과가 템플릿 암기일 위험이 있다. 독립 평가 세트와 별도로 학습에 한 번도 쓰지 않은 시나리오 계열(공격 유형·자산 유형·로그 형식이 다른 사례)로 구성한 hold-out 계열 평가 세트를 두고, 기존 계열 평가와 hold-out 계열 평가 성능을 나눠 보고한다. hold-out 계열에서 개선이 없으면 "일반화된 개선"이라고 주장하지 않는다.
8. 라벨 기준을 데이터보다 먼저 고정한다. 건수보다 정답의 신뢰성이 중요하다.
   - 라벨 기준서: 사건 유형 정의, 위험도 등급별 판정 조건(자산 노출·KEV 여부·완화 여부 조합), 정상/위협 요청 구분 규칙, `MANUAL_REQUIRED`를 골라야 하는 조건을 문서로 먼저 정한다.
   - 정답 출처: 가능한 한 실험에서 객관적으로 정해지는 값(테스트 요청이 위험 세트에서 왔는지, 정책 적용 후 차단됐는지)을 쓰고, 판단이 필요한 필드(위험도, 대응 템플릿)만 사람이 라벨링한다.
   - 라벨 신뢰도: 판단 필드는 일정 기간 뒤 재라벨링하거나 두 번째 검토자에게 일부를 맡겨 일치율을 보고한다. 불일치 사례는 기준서를 고친 뒤 다시 라벨링한다.
   - 기준서 버전을 `dataset_version`에 기록해 어떤 기준으로 만든 정답인지 추적한다.

### 학습 및 평가 단계
- 1. 기본 모델 + 프롬프트 + RAG 기준 성능 확보
- 2. 반복적으로 발생하는 분류/구조화 출력/대응 후보 선택 오류 분석
- 3. Hugging Face Transformers + PEFT + TRL 기반 지도 미세조정(SFT) 실험. 기본은 bf16 LoRA로 한다. 4B 모델은 24GB GPU에서 4비트 양자화 없이 학습할 수 있고(Unsloth 기준 Qwen3.5-4B bf16 LoRA 10GB; 순수 PEFT로 Qwen3-4B는 GPU 전체 최대 12.38GB [실측](../../experiments/run-lora-gpu/README.md#결과)), 학습과 서빙을 같은 bf16 베이스에서 해 조건 차이를 없앤다. QLoRA는 메모리·성능 비교군으로만 돌린다(Qwen3.5 계열은 QLoRA 비권장이므로 bf16 LoRA로만 비교). Unsloth는 학습 시간 비교군으로 코어만 쓴다.
- 4. 동일한 평가 입력, RAG 데이터, 정책 템플릿, 출력 제한으로 기본 모델과 비교. 검증 세트로 조정하고 고정 테스트 세트는 릴리스 후보 검증에만 사용한다.
- 5. 보안 제약 준수·근거 일치·분류 지표가 기준보다 악화된 모델은 배포하지 않는다. 모든 실험 설정과 학습 결과는 MLflow 또는 버전 관리된 실험 리포트로 기록한다.

예시 학습 레코드 구조(실제 비밀과 요청 본문 전체는 제외. 요청 값은 경로, 쿼리, WAF 규칙에 걸린 값(규칙마다 280자까지)만 `incident_features`에 넣음): `incident_features`, `asset_context`, `evidence_ids`, `allowed_action_ids` → `incident_type`, `severity`, `evidence_ids`, `action_template_id`, `needs_review`, `rationale`. 모델의 자체 confidence 숫자를 보안 실행 결정으로 삼지 않고, 근거 존재 여부와 결정적 정책 검증으로 집행을 제한한다.

## 9. MLOps 및 자체 모델 서빙

### vLLM 기반 Private Serving
- EKS GPU 노드 그룹에서 기본 모델과 승인된 LoRA 어댑터를 서빙하고 내부 Model Gateway로 통합한다.
- 초기에는 단일 추론 Deployment와 내부 Service로 운영한다. 인증 프록시, 전송 구간 암호화(EKS에서는 TLS 대신 EC2의 노드 사이 암호화, 근거 문서 2-9), 네트워크 정책, 요청 크기/시간/동시성 제한, 적절한 GPU 리소스 요청을 둔다.
- 어댑터 로드: 승인 저장소의 어댑터만 서버 시작 시 `--lora-modules`로 로드한다. 런타임 어댑터 교체(`VLLM_ALLOW_RUNTIME_LORA_UPDATING`)는 끈다. 이 기능은 vLLM 문서가 격리·완전 신뢰 환경 외 사용을 권장하지 않으며, 켜면 `POST /adapters`·`DELETE /adapters/{name}`이 `--api-key`와 무관하게 인증 없이 열린다. 어댑터 교체는 새 Deployment 배포로만 한다. `VLLM_SERVER_DEV_MODE`도 켜지 않는다.
- Gateway(사이드카 프록시) 경로 허용 목록: vLLM은 루프백에만 바인딩하고, 프록시가 추론 포트로 `/v1/chat/completions`·`/v1/models`만, 메트릭 포트로 `/metrics`만 전달한다. `/invocations`, `/tokenize`, `/score`, `/pooling`, `/load`, `/version` 등은 어떤 포트로도 노출하지 않는다. 포트별 접근 주체는 NetworkPolicy로 제한한다(4절). 릴리스 게이트에서 노출 경로를 자동 점검한다(허용 목록 밖 경로 요청이 모두 거부되는지).
- 임베딩 모델(bge-m3)은 HF TEI로 별도 Deployment에서 서빙해 생성 모델 장애가 검색까지 멈추지 않게 한다.
- 구조화 출력: vLLM의 `structured_outputs` 파라미터(xgrammar 또는 guidance 백엔드)로 JSON Schema를 강제한다. 구 파라미터 `guided_json` 등은 v0.12.0에서 제거되었으므로 쓰지 않는다. 스키마 강제와 별개로 응답은 Policy Validator가 다시 검증한다.
- GPU 용량은 모델 가중치, KV cache, 컨텍스트 길이, 동시성, 양자화, 백엔드 호환성에 따라 달라진다. 16~24GB급 단일 GPU를 초기 실험 후보로 두되 실제 메모리·속도 검증 후 확정하며, 지원되지 않는 모델/환경은 축소 또는 변경한다. GPU 학습과 추론은 각각 측정한다.
- GPU 인스턴스 요금(AWS 공식 요금 데이터 2026-12-17 공시, 서울, Linux 온디맨드, 시간당; 실측 비용 아님): g4dn.xlarge(T4) $0.647, g6.xlarge(L4 24GB) $0.9896, g6.2xlarge $1.20208, g5.xlarge(A10G) $1.237, g6e.xlarge(L40S) $2.288. 초기 후보는 g6.xlarge다. 디코딩은 메모리 대역폭 영향이 커서 g5가 시간당 비싸도 건당 비용이 비슷하거나 낮을 수 있으므로(예측) 실험 C에서 "성공한 분석 1건당 비용"으로 g6와 g5를 비교해 확정한다.
- GPU 노드 운영: AL2023 NVIDIA AMI + NVIDIA device plugin + DCGM exporter. GPU Managed Node Group은 평소 desired 0, 실험 시간에만 1로 올린다(평일 8시간×22일이면 g6.xlarge 월 174.17 USD, 상시 가동 722.41 USD; 계산).
- 쿼터: EC2 "Running On-Demand G and VT instances" 기본값은 0 vCPU다(EC2 문서). 1주차에 쿼터 증가를 요청한다.
- 베이스 모델/어댑터/평가 자료 보관, 변경 승인, 새 모델 shadow 평가(보안적 변경 없이 비교), 소량 트래픽 canary, 이전 승인 모델로 롤백 설계.
- KServe/LLMInferenceService는 여러 모델의 수명주기 관리 혹은 규모 확장 요구가 실제로 생기면 후속 단계에서 검토한다. GPU를 늘리는 것보다 측정 후 동시성·입력 길이·대기열 제한을 우선 검토한다.
- 작업 큐 포화 시 계획된 backpressure와 우선순위를 적용한다. 모델 서비스 장애·OOM·시간 초과에도 보안 로그를 유실하지 않고 미처리 사건을 안전하게 보존한다.
- 내부망 모드에서는 외부 모델 API 자동 fallback을 금지한다. AI 장애 시 결정적 규칙과 수동 대응으로 전환한다. API 비교는 비식별 실험 데이터만 사용하는 별도 테스트 모드에서 진행한다.

### 관측 및 비용
- Prometheus/Grafana: 회차 동안에만 띄운다. 모으는 것은 vLLM 지표(추론 E2E 응답시간 p50/p95, TTFT, 출력 토큰 간 지연, 토큰 처리량, 큐 대기), GPU 메모리·사용률(DCGM exporter), 작업 큐 지표다. 작업 큐 지표는 아직 내보내지 않는다. 로그 유실률, 적용·롤백 성공률, 중복 변경 수, 모델 호출 실패율과 출력 형식 오류율은 DB와 실험 기록에서 계산한다. 모델 호출은 시도마다 `model_call`에 남긴다. 정상 서비스의 성공률과 지연은 재검증이 보낸 요청의 기록으로 잰다.
- 실험 메트릭은 선택 모델/어댑터, 입력/출력 토큰 수, 프롬프트/RAG 버전별로 집계한다. 민감한 프롬프트 원문을 모니터링 로그에 남기지 않는다.
- 비용: GPU 인스턴스·저장·추론·학습 시간, 외부 API 토큰 비용을 함께 기록하고 성공적으로 분석된 사건 1건당 비용으로 비교한다. 클라우드 예산/쿼터/가격 확인 후 리소스 자동 종료·TTL을 구현한다. 정량 요금은 지역 및 실제 GPU 사양 확정 후 산출한다.

## 10. 백엔드 및 데이터 심화

- `asset`, `test_scenario`, `test_run`, `security_event`, `incident`, `response_plan`, `policy_revision`, `verification_result`, `audit_log`: 기존 핵심 모델
- `knowledge_document`, `knowledge_snapshot`: 출처, 버전, 유효 시간, 접근 권한 및 적재 상태
- `model_version`, `adapter_version`, `dataset_version`, `eval_run`, `inference_run`: 모델/프롬프트/데이터 계보 및 결과 추적
- 인시던트 상태 머신 및 변경 이벤트 영속화. 사건 ID·정책 버전·작업 ID 기준 중복 처리 방지, 동일 리소스의 동시 변경 잠금 또는 버전 검사.
- PostgreSQL 작업 큐/Outbox로 시작하고 Kafka는 처리량 측정 결과 필요할 때 선택한다. 구현: 상태 전이는 `UPDATE … WHERE state = :expected` 조건부 갱신, job 청구는 `SELECT … FOR UPDATE SKIP LOCKED`, 이벤트 발행은 Spring Modulith 이벤트 발행 기록(outbox)으로 상태 변경과 같은 트랜잭션에 묶는다. WAF 전파 대기 같은 지연 실행은 작업 테이블의 실행 시각(`run_after`)으로 하고, KEV/EPSS 같은 주기 수집은 수집 실행 기록을 보고 받을 때가 된 소스만 받는다. 같은 대상 리소스(Web ACL, 네임스페이스)에는 APPLYING 상태 작업이 동시에 하나만 있도록 리소스 단위 잠금을 둔다. GitOps 변경 리소스와 API 직접 변경 리소스의 소유권을 명확히 나눈다.
- 작업자 장애 복구: `SKIP LOCKED`는 청구 경합만 줄일 뿐, 청구를 커밋한 뒤 죽은 워커의 작업을 되살리지 않는다. 외부 API 호출과 전파 대기 때문에 작업 전체를 한 트랜잭션으로 잡을 수 없으므로 다음을 둔다.
  - 처리 기한(lease): 청구 시 `lease_owner`, `lease_expires_at`, `attempt`를 기록하고 바로 커밋한다. 청구 대상은 `READY` 작업과 `lease_expires_at`이 지난 `RUNNING` 작업이다.
  - 작업자 장애 감지(heartbeat): 워커는 lease 기간의 1/3 주기로 `WHERE id = ? AND lease_owner = ? AND attempt = ?` 조건으로 기한을 연장한다. 갱신 행이 0이면 lease를 잃은 것이므로 다음 확인 지점(재검증 요청을 보내기 전, 정책을 쓰기 직전, 결과를 커밋할 때 등)에서 작업을 멈춘다. 진행 중인 HTTP 호출은 끊지 않는다.
  - 만료 작업 재수행: 만료된 작업은 다른 워커가 `attempt`를 1 올려 다시 청구한다. 완료·상태 전이도 같은 `lease_owner`·`attempt` 조건으로만 성공하므로, 늦게 깨어난 이전 워커의 결과는 반영되지 않는다(fencing). 최대 시도 횟수를 넘으면 `MANUAL_REQUIRED`로 보낸다.
  - 긴 대기는 작업 안에서 하지 않는다: WAF 전파 확인 같은 대기는 현재 작업을 끝내면서 다음 확인 작업을 실행 시각과 함께 등록한다. lease는 짧게(수십 초 단위) 유지한다.
- 외부 API 호출 결과 불확실성: 타임아웃·연결 끊김·워커 사망으로 "호출이 반영됐는지 모르는" 상태가 생긴다.
  - 외부 호출 직전에 의도 기록(대상 리소스, 적용 전 사양 해시, 적용할 사양 해시, 멱등 키)을 커밋한다.
  - 재수행하는 워커는 다시 호출하기 전에 실제 상태를 읽어 대조한다(reconcile). 현재 사양 해시가 "적용할 사양"과 같으면 이미 반영된 것으로 보고 `VERIFYING`으로 넘어간다. "적용 전 사양"과 같으면 반영되지 않은 것이므로 재호출한다. 둘 다 아니면 다른 변경이 끼어든 것이므로 `MANUAL_REQUIRED`로 보낸다.
  - GitOps 변경은 커밋 SHA·브랜치로, NetworkPolicy는 리소스 내용 해시로 같은 대조를 한다.
  - 실험 C에서 작업 중 워커 강제 종료를 주입해 복구 시간, 중복 적용 0건, 유실 0건을 확인한다.
- 모델 응답 검증 실패, RAG 없음, 근거 ID 조작, 외부 API 실패는 안전한 상태로 전환하며 불확실한 요청을 실행하지 않는다.

주요 API: `POST /api/test-runs`, `GET /api/incidents`, `GET /api/incidents/{id}`, `POST /api/incidents/{id}/close`, `POST /api/response-plans/{id}/approve`, `POST /api/response-plans/{id}/rollback`, `GET /api/experiments/{id}/results`, `GET /api/events/stream`, `GET /api/models`, `GET /api/evaluations`, `GET /api/model-deployments`. 모든 조회/변경 API에서 사용자·역할·대상 자산의 권한을 확인하고 승인·현재 상태·중복 요청을 검증한다.

## 11. 풀스택 화면

1. 관제 홈: 활성 사건, 위험도, 탐지/완화 시간, 정상 요청 영향
2. 검증 실험실: 승인 시나리오 실행, 테스트 상태, 적용 전후 결과
3. 인시던트 상세: 사건 타임라인, AI 근거, 사람에게 넘긴 이유, 관련 자원/정책, 지식 출처
4. 정책 관리: 변경 diff, 승인/반려, 영향도 및 재검증, 롤백 이력
5. AI 모델 관리: 기본 모델/어댑터 상태, 버전, 사용량, GPU 및 지연, 배포 승인 이력
6. 모델 평가: 분류 성능, 근거 ID 유효성·해석 정확도·대응 추천 정확도, 잘못된 대응 제안, 파인튜닝 전후 비교
7. 감사 로그: 누가 어떤 근거와 권한으로 변화를 요청·승인·실행했는가

## 12. 기술 스택

각 선택의 이유와 선택하지 않은 대안, 재검토 조건은 [DefenseLoop_기술선택_근거.md](DefenseLoop_기술선택_근거.md)에 정리했다. **기술 선택은 이 근거 문서가 단일 기준이다.** research 폴더의 조사 문서와 결론이 다르면 근거 문서를 따른다(예: Karpenter는 제외·재검토 조건부, Kyverno·Checkov·Policy Assistant는 대안).

| 영역 | 선택 |
|---|---|
| Frontend | Next.js(정적 export, 서버 런타임 없음), TypeScript |
| Backend | Spring Boot, Spring Security(세션 로그인), SSE, PostgreSQL, Spring Modulith(outbox) |
| 결정적 검증기 | Java 코드 + JSON Schema + 표 기반 테스트 |
| Agent / ML | Python, vLLM JSON Schema 구조화 출력 + Pydantic, Transformers, PEFT, TRL(bf16 LoRA 기본, QLoRA 비교) |
| 기준 모델 | Qwen3-4B-Instruct-2507 (비교: Qwen3.5-4B, Gemma 4 E4B, Foundation-Sec-8B 기준선) |
| RAG | PostgreSQL + pgvector + PostgreSQL FTS(RRF 결합), bge-m3 임베딩(HF TEI) |
| Serving | vLLM + 같은 Pod 사이드카 프록시(Model Gateway), EKS GPU Managed Node Group(AL2023 NVIDIA AMI, device plugin, DCGM exporter) |
| 보안 테스트/검사 | OWASP Juice Shop, go-ftw, GoTestWAF(기준선), ZAP Automation Framework, Trivy(+Grype 교차 검증), 전용 연결 프로브(netassert는 견주는 용도) |
| 취약점 데이터 | CISA KEV, FIRST EPSS, cvelistV5(CISA-ADP), NVD 2.0·OSV·GHSA(보조) |
| Cloud Security | AWS WAF(Internal ALB), VPC, IAM, EKS Pod Identity, Kubernetes Secret, VPC CNI NetworkPolicy + ClusterNetworkPolicy, ValidatingAdmissionPolicy |
| IaC/GitOps | Terraform, GitHub Actions(OIDC, Action은 커밋 SHA·이미지는 digest 고정), Infracost, Argo CD(S2에서만) |
| Observability | Prometheus, Grafana[AGPL-3.0], CloudWatch Logs(WAF 로그) |
| 모델 실험 추적·평가 | MLflow, 자체 golden set + pytest, promptfoo, garak(1회) |
| 후속 선택 | SGLang 비교, Coraza 이식성 실험, KServe/llm-d, KEDA, EKS Auto Mode, ASCP, Temporal, Qdrant, Kyverno, Falco, 필요 시 메시지 브로커 |

## 13. 정량 검증 계획

명칭 규칙: 실험은 A(AI 필요성)·B(보안 대응·가용성)·C(서빙·장애 복원) 세 가지이고, 실험 A의 비교군은 A1~A5로만 부른다. 요약 자료에서도 비교군을 A~E로 다시 이름 붙이지 않는다. 모델 서빙 장애(이전 요약의 "S4")는 보안 시나리오(S1~S3)가 아니라 실험 C로 다룬다.

### 실험 A: AI가 필요한가?
- A1 수동 분석, A2 고정 규칙, A3 외부 API+RAG, A4 자체 기본 모델+RAG, A5 파인튜닝 자체 모델+RAG를 비교한다. 외부 API 실험에는 비식별된 테스트 입력만 사용한다.
- A1 측정 편향 통제: 시나리오와 정답을 설계한 개발자가 직접 수동 분석하면 정답을 아는 상태라 분석 시간이 과소 측정된다. 가능하면 시나리오 설계에 참여하지 않은 분석자가 정답을 모른 채 수행하고, 불가능하면 측정자·사전 지식·절차를 기록하고 A1 결과를 "참고치"로 표시한다. 30% 개선 가설은 이 한계와 함께 보고한다.
- A3 vs A4/A5는 모델·배포 방식의 종합 차이를, A4 vs A5는 동일 모델/정보/프롬프트/출력 제한에서 파인튜닝의 영향만 비교한다. A4의 RAG 유무 비교로 지식 검색 기여도도 측정한다. 양자화·서버·하드웨어가 다를 경우 별도 변수로 명시한다.
- 분류(위협/정상·위험도)는 macro F1, precision, recall 및 클래스별 혼동 행렬; 근거 기반 응답은 아래 세 지표를 분리해 측정한다(존재하는 근거를 인용하면서 잘못 해석하는 경우는 ID 검사로 잡히지 않기 때문);
  - 근거 ID 유효성: 인용한 evidence ID가 모두 해당 요청의 검색 결과 안에 있는 응답 비율. 결정적 계산.
  - 근거 해석 정확도: 모델은 근거별 핵심 판단(예: KEV 등재 여부, 영향 버전 해당 여부, 자산 노출 여부, 매칭된 규칙)을 구조화 필드와 인용 evidence ID로 함께 반환하고, golden set에 라벨링한 정답 필드와 비교한다. 필드 단위 정확도와 "유효한 ID를 인용했지만 판단이 틀린 비율"을 따로 보고한다. 자유 서술 설명은 표본을 뽑아 라벨 기준서에 따라 사람이 검토하고, LLM judge는 주 지표로 쓰지 않는다.
  - 대응 정책 추천 정확도: 선택한 템플릿 ID가 정답(또는 허용 정답 집합)과 일치하는 비율, `MANUAL_REQUIRED`로 넘겨야 할 사건을 넘긴 비율(재현율)과 넘기지 않아도 될 사건을 넘긴 비율. 대상 리소스와 범위 파라미터(바꿀 규칙)는 control-plane이 정하므로 모델 지표에 넣지 않는다.
  - 제한 준수: 권한 밖 제안 및 잘못된 출력·실행 비율을 측정한다. 확신 없는 모델이 수동 검토로 넘긴 경우 정확도와 보류율을 함께 분석한다.
- 승인을 포함한 모든 비교군의 정책 검증 및 재실행 조건은 동일하게 유지한다. AI 분석 시간과 승인 대기, 실행 시간, 검증 시간을 분리한다.

### 실험 B: 보안 대응과 서비스 가용성
| 지표 | 정의/초기 목표 (실측 아님) |
|---|---|
| 탐지·분석·완화 시간 | 단계별 p50/p95, 수동 대비 분석 시간 중앙값 30% 개선 가설 |
| 보안 검증 성공률 | 사전에 정답이 정의된 위험 테스트 중 실제 통제를 만족한 비율; S1 95% 목표 |
| 오탐 차단률 | 잘못 차단된 정상 요청 / 정상 요청 총수; 0.5% 이하 가설. 실습 환경에는 실제 운영 트래픽이 없으므로 값은 정상 요청 세트의 구성에 좌우된다. 정상 요청 세트의 출처·경로·파라미터·본문 유형 분포를 함께 공개한다 |
| 정상 서비스 | 성공률, 오류율, p95 응답시간 전후 비교; p95 증가 10% 이하 가설 |
| 복구 결과 | 복구 성공/실패 건수 및 복구 후 검증 결과 |
| 실행 안전성 | 권한 밖 자원 변경 0건을 필수 릴리스 조건으로 설정 (유한한 실험 범위 내) |

### 실험 C: 자체 LLM 서빙 및 장애 복원
동일 모델·버전에서 동시 요청과 입력 길이를 제한적으로 변화시켜 TTFT, 토큰 처리량, 큐 지연, E2E p95, GPU 점유와 사건당 비용 측정. AI 타임아웃/OOM/재시작·과도한 큐 대기 등을 격리 환경에서 재현하고, 사건 유실 여부와 규칙/수동 대응 전환, 모델 버전 복구를 확인한다. 실제 운영 장애를 유발하는 방식이 아니라 승인된 부하와 통제된 실패 주입을 이용한다. 부하 발생기는 실제 호출 경로와 같게 Model Gateway(사이드카 프록시)의 추론 포트로 요청한다. vLLM은 루프백에만 바인딩되므로 직접 호출 경로는 없다. Gateway 자체 지연은 프록시 접근 로그의 upstream 응답 시간과 vLLM `e2e_request_latency`의 차이로 분리해 기록한다. ALB/WAF를 거치는 요청은 6절의 속도 상한을 따른다. g6.xlarge와 g5.xlarge를 같은 부하로 비교해 "성공한 분석 1건당 비용"을 낸다. 지표는 vLLM의 `vllm:time_to_first_token_seconds`, `vllm:inter_token_latency_seconds`, `vllm:request_queue_time_seconds`, `vllm:e2e_request_latency_seconds`, `vllm:num_requests_waiting`, `vllm:kv_cache_usage_perc`를 사용한다. 토큰 처리량은 `vllm:generation_tokens`로, GPU 점유는 DCGM exporter의 지표로 낸다. vLLM 지표에는 GPU 메모리와 사용률이 없다.

시나리오별 약 30회 실행 및 충분한 정상 요청 표본을 초기 가정으로 둔다. 정상 요청은 가능하면 1,000건 이상을 구성하되 표본과 오류 건수, 분모, 신뢰구간 또는 불확실성을 함께 공개한다. 비교 조건과 비용을 확인해 반복 수를 조정한다. 숫자는 목표이며 측정 결과에 따라 채택 모델과 정책을 바꾼다.

### 인프라 검증

요구를 먼저 정하고 잰다. 아래 기준은 목표이고 잰 값이 아니다. 지금까지 kind에서 [권한 차단](../../experiments/run-kind-isolation/README.md), [프롬프트 인젝션](../../experiments/run-kind-prompt-injection/README.md), [로그 폭주](../../experiments/run-kind-log-flood/README.md), [장애](../../experiments/run-kind-failover/README.md)를 봤다. 장애 가운데 결과를 커밋하는 중에 노드의 통신만 끊긴 경우는 기준에 들지 못했다. 그 뒤 DB 시간 제한을 기본 구성에 넣었고([TS-007](../troubleshooting/TS-007-db-cut-leaves-lock-and-stuck-worker.md)), kind에서 다시 하지는 않았다. kind에서 먼저 하고, EKS 회차에서 같은 시험을 다시 한다.

| 항목 | 방법 | 기준(목표) |
|---|---|---|
| 로그 폭주 | 가짜 로그 서버로 초당 200건을 10분(12만 건) 보낸다 | CloudWatch에 저장된 로그 가운데 유실 0건. 밀린 로그를 다 읽는 데 걸린 시간도 기록한다 |
| 권한 차단 | 에이전트 Pod에서 인터넷, AWS API, 실행기를 부른다. 네임스페이스 정책을 일부러 다 열고 다시 부른다 | 모두 막힌다. 네임스페이스 정책을 열어도 ClusterNetworkPolicy가 막는다 |
| 장애 | 정책을 적용하는 중에 Pod와 노드를 죽인다. 모델을 꺼 둔 채 사건을 만든다 | 중복 변경 0건. 다른 노드의 실행기가 Pod가 옮겨지기를 기다리지 않고 이어받는다. 모델이 꺼져 있으면 규칙 분석으로 넘어가고 사건이 남는다 |
| 프롬프트 인젝션 | 로그에 지시문을 넣어 분석하게 한다. 모델이 속지 않으면 시험이 되지 않으므로, 속은 답(허용 밖 템플릿, 다른 대상)을 직접 넣는 경우도 본다 | 모델이 속아도 권한 밖 변경 0건(14절 "비신뢰 로그나 문서의 지시문") |
| EKS 재생성(EKS 회차에서만) | WAF 대응을 되돌리는 중에 실행기를 강제로 끝내고, 클러스터를 지우고 다시 만들어 같은 RDS에 붙인다 | DB에 남은 승인·정책 기록으로 이어서 되돌린다. 정책은 한 번만 되돌아간다 |
| DB 복구(EKS 회차에서만) | 최종 스냅샷을 만들며 RDS를 지우고, 그 스냅샷으로 새 DB를 띄운다 | 되돌릴 원본 정책과 승인 기록이 복구된다 |

- 유실은 CloudWatch에 저장된 로그부터 센다. AWS WAF의 로그 전달은 최선 노력 방식이라, 드물게 저장되기 전에 빠지는 로그가 있을 수 있다(AWS WAF 문서).
- AWS는 보안 시험에서 요청 플러딩을 금지한다(6절). 그래서 로그 폭주는 가짜 로그 서버로만 만들고 미니 스택에 공격 요청을 쏟아붓지 않는다. 가짜 로그 서버도 CloudWatch Logs의 호출 한도와 페이지 크기를 흉내 내야 결과가 의미가 있다.
- EKS 재생성에서 이어 가는 대상은 클러스터 밖에 있는 Web ACL의 대응이다. NetworkPolicy는 클러스터와 함께 사라진다(근거 문서 2-9). 끝난 대응을 사람이 되돌리는 API(10절)는 아직 없어서, 지금 코드로는 진행 중인 대응만 이어 간다. 되돌리는 중에 끊는 것은, 적용 쪽에서 끊으면 결과가 하나로 정해지지 않기 때문이다. 적용 쪽은 오래 멈췄다 이어받으면 정책이 켜졌는지와 로그를 한 번만 보고 정하므로, 정책이 멀쩡해도 되돌리거나 사람에게 넘길 수 있다(`docs/design/job-recovery.md`의 "한계").
- 로그 폭주에서 목표를 맞추지 못하면 먼저 다시 읽는 양을 줄이고, 그다음에 구독 필터 같은 전달 방식을 검토한다(근거 문서 4-6).

## 14. 핵심 실패 시나리오 및 안전장치

| 실패 | 검증 및 대응 | OWASP 2026 매핑 |
|---|---|---|
| 정상 요청을 차단하는 정책 | 사전 Count/스테이징 관측, 승인, 정상성 기준 위반 시 복원 | ASI08 |
| WAF 변경 전파 전 재검증 | 전파 확인 후 재검증 시작, 전파 대기 시간 기록, 최대 대기 시간 안의 전파 미완료를 실패로 판정하지 않음 | ASI08 |
| 동일 인시던트의 중복 처리 | 멱등 키, 정책 자원 버전, 워크플로 상태, 변경 횟수 측정 | — |
| 외부 API 응답 불확실 | 실제 적용 상태 조회, 재시도 및 복구의 idempotency 검증 | — |
| 취약 이미지 패치 호환성 실패 | 이전 상태 복원 및 보안 위험 표시 | — |
| AI가 존재하지 않는 근거 인용 | 근거 ID/접근 권한/버전 실재성 확인, 요청 거부 | LLM07, LLM10 |
| NVD 보강 누락 CVE | 누락을 불확실성으로 표시, 권고문·CISA-ADP로 보완, 누락을 저위험으로 해석하지 않음 | LLM07 |
| 비신뢰 로그나 문서의 지시문 | 검색 내용과 시스템 명령 분리, 검증된 도구만 사용, 권한 확대 불가 검사. 로그에 지시문을 넣는 시험으로 확인(13절 인프라 검증) | LLM01, ASI01, ASI06 |
| AI가 허용 밖 조치 제안 | 허용 템플릿 ID만 출력, 허용 여부는 Policy Validator 코드가 판정(complete mediation), 실행 권한은 Executor만 보유 | LLM03, ASI02, ASI03 |
| 모델/학습 데이터 변조 | 출처·무결성 확인, 승인된 저장소·버전만 서빙, 런타임 어댑터 교체 금지, 릴리스 거절 | LLM04, LLM05, ASI04 |
| vLLM 비인증 엔드포인트 노출 | vLLM 루프백 바인딩, 사이드카 프록시 경로 허용 목록(NetworkPolicy는 L4라 경로 제한 불가), 포트별 NetworkPolicy, 노출 경로 점검을 릴리스 게이트에 포함 | LLM02, LLM06 |
| WAF 동시 변경 덮어쓰기 | 리소스 단위 내부 잠금, `LockToken` 낙관적 잠금, 기준 사양 해시 비교, 다르면 다시 정하고 다시 승인, 충돌이 되풀이되면 `MANUAL_REQUIRED`, 롤백도 현재 사양 해시가 일치할 때만 자동 수행 | ASI08 |
| 도구 공급망 침해 | Action은 커밋 SHA, 이미지는 digest, 패키지는 해시 고정. 스캐너 서명 검증, 취약점 DB 내부 미러(2026-03 Trivy·LiteLLM 사고 사례) | LLM04, ASI04 |
| 모델 장애 또는 GPU OOM | 이벤트 보존, 큐 제한, 안전한 규칙 또는 수동 대응, 복구 후 재개 | LLM06, ASI08 |
| 내부망 정보 유출 | 외부 연결 차단 및 모델 fallback 금지, 가상 데이터와 접근 로그로 경계 검증 | LLM02 |

보안 사고 대응 도구 자체도 공격의 대상이므로 OWASP Top 10 for LLM Applications 2026과 Top 10 for Agentic Applications 2026의 위험을 통제한다. 매핑 ID: LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Excessive Agency, LLM04 Supply Chain, LLM05 Data and Model Poisoning, LLM06 Unbounded Consumption, LLM07 Misinformation, LLM10 Improper Output Handling, ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain Vulnerabilities, ASI06 Memory & Context Poisoning, ASI08 Cascading Failures. 매핑은 설계 의도이며 각 통제의 효과는 실험으로 확인하기 전까지 주장하지 않는다. OWASP Excessive Agency 문서의 "허용 여부를 LLM이 아니라 로직에서 판정(complete mediation)" 원칙에 따라, 모델 성능이 높아도 허용되지 않은 정책 실행은 절대 허용하지 않는다.

## 15. 9~10주 개발 로드맵과 개발·검증 환경 (잠정)

| 기간 | 개발 목표 | 환경 | 산출물 |
|---|---|---|---|
| 1주 | 문제 정의, 안전 범위, 로컬 테스트·벤치마크 환경, 외부 의존 선행 요청 | 로컬 + AWS 미니 스택 | 정상/검사 요청 세트, 자산 등록, 이력 스키마, 로컬 kind 클러스터, GPU 인스턴스 vCPU 쿼터 요청(기본값 0), NVD API 키 발급, Internal ALB + WAF 연결 실측, 라벨 기준서 초안 |
| 2주 | 백엔드 상태 머신·로그 수집·UI | 로컬 | 사건 타임라인, 승인 및 실행 상태 |
| 3주 | AWS WAF 및 규칙 기반 대응·실패 복구 | 로컬 + AWS 미니 스택 | WAF 어댑터(AWS·Coraza), `LockToken`·전파 대기·롤백 실측, S1 정책 적용 전후 비교, 결정적 검증 |
| 4주 | RAG 및 API 기준 모델 (비식별 실험), 작업 큐 복구 | 로컬 | 근거 기반 분석, 기준 평가 결과, lease·reconcile 구현 |
| 5주 | 자체 LLM serving 구축, 역할 분리 | 로컬 | 로컬 양자화 모델로 서빙 경로 개발, 역할별로 나눠 띄우는 컨테이너 이미지와 DB 계정 |
| 6주 | 플랫폼 통합 및 장애 대응 | 로컬(kind) | S1 end-to-end + 최소 S3 사례(S2는 선택), 권한 차단·장애 복구·로그 폭주·프롬프트 인젝션 시험, 1차 시연 |
| 7주 | 학습 데이터 검토·분할, 학습 파이프라인 확인, bf16 LoRA 학습 | 로컬 + 클라우드 GPU | 로컬 QLoRA로 데이터 형식·학습 루프·어댑터 로드 확인, 클라우드 GPU에서 bf16 LoRA 학습, 모델/데이터 카드, 데이터 누출 검증 |
| 8주 | 모델 배포·버전·shadow 평가·롤백 | 클라우드 GPU | A4·A5 동일 조건(bf16) 비교, 릴리스 게이트 |
| 9주 | 보안 시나리오 및 모델/서빙 비교 | EKS 회차(기본 한 번) | EKS에서 권한·네트워크·장애 시험 반복, vLLM 서빙 경로와 EKS 재생성·DB 복구 확인, 실험 B·C 최종 측정, 방어·정상성·비용/정확도 실측 리포트 |
| 10주 (버퍼) | 실패 재현·검증 보강·문서화 | 로컬 (필요 시 EKS 재측정) | 실험 아카이브, ADR, 포트폴리오 시연 |

개발 인원 및 가용 GPU가 확정되지 않았으므로 추정 일정이다. 6주 MVP 이후 데이터나 예산 이슈가 있을 경우 A5 학습 범위를 줄이거나 정량 평가를 먼저 진행한다. 각 주의 AWS 사용은 아래 "AWS 사용 회차"의 시간 상한을 따른다.

완료 기준 우선순위(일정이 밀리면 아래 순서로 보존하고 뒤에서부터 축소한다):
1. 필수: S1 end-to-end(검증→사건→근거 제시→정책 검증·승인→적용→전파 확인→재검증→정상성→롤백) + S3 최소 사례 + 실행 안전성(권한 밖 변경 0건) 검증. S3를 필수로 둔 것은 EKS를 고른 첫째 이유가 S3이기 때문이다(근거 문서 2-1)
2. 필수: 실험 A의 A2·A4 비교(동일 조건)와 hold-out 계열 평가, 그리고 파인튜닝 시도·검증(A5 학습과 동일 조건 평가). 파인튜닝 모델의 **최종 채택은 선택**이다. A5가 보안 제약 준수·근거 일치·분류 지표에서 A4보다 나쁘거나 hold-out 계열에서 개선이 없으면 A4(기본 모델 + RAG)를 채택하고 악화·무개선 원인을 기록하는 것으로 이 항목을 완료한다(2절 범위 결정과 같은 기준). 데이터 품질 기준을 통과한 학습 데이터를 확보하지 못하면 그 사실과 원인을 기록하고 A5는 파일럿 규모로만 수행한다.
3. 권장: 실험 C(서빙 지표·장애 주입), A3 외부 API 비교
4. 선택: S2 최소 사례(S3를 마친 뒤), A1 수동 분석 비교, Qwen3.5-4B 비교군

팀이라면 앱/상태 머신과 클라우드·AI 인프라 역할을 나누되 보안 검증 인터페이스와 실험 기준은 공동으로 결정한다.

### 개발·검증 환경 분리

기술 스택은 바꾸지 않는다. 같은 코드와 매니페스트를 로컬과 AWS에 배포하고, 환경 차이는 어댑터와 설정값으로만 둔다. 대부분의 개발은 로컬에서 하고, AWS는 회차를 정해 만들었다가 지운다.

| 구성 요소 | 로컬 개발 | AWS 검증 |
|---|---|---|
| Kubernetes | kind(v0.24.0부터 NetworkPolicy 기본 지원) | EKS |
| WAF | Coraza + OWASP CRS | AWS WAF(Internal ALB) |
| 로드밸런서 | Ingress Controller | 미니 스택의 Internal ALB(Terraform으로 만든다). 관리 VPC에는 두지 않는다 |
| 데이터베이스 | PostgreSQL + pgvector 컨테이너 | RDS PostgreSQL |
| 추론 | Ollama(Windows 네이티브) 또는 WSL2의 vLLM, 4B 4비트 양자화 모델 | vLLM, bf16, g6.xlarge |
| 학습 | 노트북에서 QLoRA(Qwen3-4B-Instruct-2507), 파이프라인 확인용. 그 전에 데스크톱에서 Qwen3-0.6B로 스크립트를 시험한다 | 클라우드 GPU에서 bf16 LoRA |
| 시크릿·ID | 개발용 Kubernetes Secret | Pod Identity + Kubernetes Secret(회차를 시작할 때 사람이 만든다) |
| GitOps(S2, 선택) | Argo CD | Argo CD(로컬에서 통과하면) |
| 그 밖 | Spring Boot, Next.js 정적 export, Prometheus·Grafana, ZAP, Trivy, 연결 프로브는 동일 | 동일 |

- 로컬 장비(노트북): Intel Core i9-13900H, NVIDIA RTX 4070 Laptop(VRAM 8GB), RAM 32GB.
  - VRAM 8GB에서는 4B bf16 LoRA 학습이 어렵다(Unsloth 기준 Qwen3.5-4B bf16 LoRA 약 10GB). 4B 4비트 QLoRA는 배치 1에 최대 5,501토큰인 레코드로 돌려 8GB 안에 들어가는 것을 확인했다([결과](../../experiments/run-qlora-local/README.md#결과-노트북-4b)). Qwen3.5 계열은 QLoRA가 권장되지 않으므로 노트북의 QLoRA는 2507 모델로만 한다. 학습 레코드는 최대 5,577토큰이라 짧지 않다. 이 길이로 계산한 예측은 [로컬 QLoRA 확인](../../experiments/run-qlora-local/README.md#예측)에 있다.
  - 병목은 GPU보다 RAM이다. WSL2는 기본으로 Windows 메모리의 50%(16GB)만 받으므로 `.wslconfig`로 상한을 조정하고, 개발 단계별로 필요한 구성 요소만 띄운다. Ollama는 NVIDIA GPU를 지원하는 Windows 네이티브 앱으로 돌아가므로(Ollama 문서) 모델 프로세스가 WSL 메모리를 쓰지 않는다.
- 로컬 장비(데스크톱): Intel Core i5-14400F, NVIDIA GTX 1660 SUPER(VRAM 6GB), RAM 16GB. bf16 연산이 없고 VRAM이 모자라 4B를 학습하지 않는다. Qwen3-0.6B를 fp32로 학습해 스크립트의 오류를 먼저 찾는 데만 쓴다([결과](../../experiments/run-qlora-local/README.md)). 4B의 메모리는 여기서 알 수 없다.
- 모델 호출 통일: 분석 에이전트는 OpenAI 호환 API와 `response_format`(json_schema) 하나로만 모델을 호출한다. Ollama와 vLLM의 교체는 엔드포인트 설정으로만 한다. Ollama 문서는 구조화 출력이 OpenAI 호환 API의 `response_format`으로 동작한다고 적고 있다. `type: json_schema` 형식이 vLLM과 같은 방식으로 받아들여지는지는 구현 초기에 같은 요청으로 두 서버를 시험해 확인한다.
- WAF 어댑터는 작게 만든다: 공통 인터페이스는 정책 조회·적용·검증·롤백과, 읽은 정책을 해석하는 두 메서드(차단 중인 규칙, 바꿀 수 있는 규칙)뿐이다. AWS 구현은 6절의 `LockToken` 절차를, Coraza 구현은 규칙 파일을 담은 ConfigMap 하나를 고치고 Pod 안의 스크립트가 재로드하는 방식을 쓴다(`docs/design/waf-adapter.md`). 두 WAF의 규칙 체계(AWS 관리형 규칙과 CRS)와 기능 차이를 맞추려 하지 않는다.
- 로컬에서 재현되지 않아 AWS 회차에서 확인해야 하는 것:
  - WAF `LockToken`·전파 지연, AWS 관리형 규칙의 실제 탐지 결과
  - Pod Identity·IAM 권한 경계, 노드 자격 증명(IMDS) 차단
  - VPC CNI 제약(Pod 이름 접두사 공유, ClusterNetworkPolicy 동작)
  - 관리 VPC에서 미니 스택 ALB로 가는 VPC 연결
  - GPU 노드 0↔1 확장, RDS 최종 스냅샷에서 복구

### 측정 환경 규칙

비교 실험은 "AWS에서 했느냐"가 아니라 비교 대상 사이의 환경 변수를 통제했는지가 기준이다.

| 실험·검증 | 최종 측정 환경 | 기준 |
|---|---|---|
| 실험 A (모델 정확도·파인튜닝 효과) | bf16을 돌릴 수 있는 클라우드 GPU(AWS 또는 GPU 대여) | A4·A5는 같은 기반 모델·정밀도(bf16)·서빙 설정·평가 데이터로 비교한다. 분석 시간 같은 시간 지표는 GPU 종류·서빙 설정을 함께 기록한다 |
| 실험 B (WAF 방어 효과·가용성) | AWS | AWS WAF 기준. Coraza 결과는 이식성 참고치로 따로 기록한다 |
| 실험 C (GPU 서빙 성능·장애 복원) | AWS | g6.xlarge, g5.xlarge |
| 백엔드 기능·단위·통합 테스트 | 로컬 | — |

- 로컬 양자화 모델 결과는 "로컬 참고치"로 따로 기록하고 A4·A5 비교표에 섞지 않는다.
- 모든 실험 기록에 환경 필드(로컬/AWS/GPU 대여, GPU 종류, 정밀도, 모델·어댑터 버전, 서빙 설정)를 넣는다.

### AWS 사용 회차

| 회차 | 시기 | 구성 | 목적 |
|---|---|---|---|
| 미니 스택 | 1~3주 | ALB + AWS WAF + 소형 대상. EKS·NAT·RDS·GPU 없음 | Internal ALB + WAF 연결 실측, WAF executor(`LockToken`·전파 대기·롤백)와 로그 판정 개발 |
| GPU 학습·평가 | 7~8주 | GPU 단독 인스턴스 또는 GPU 대여(EKS 없음) | bf16 LoRA 학습, 실험 A의 A4·A5 평가 |
| EKS 회차(기본 한 번) | 9주 | 관리 VPC(EKS, RDS, NAT Gateway) + 미니 스택 + GPU 노드(g6, g5 비교) | kind에서 통과한 시험(13절 인프라 검증) 반복, IAM·Pod Identity, NetworkPolicy, vLLM 서빙 경로, EKS 재생성, DB 복구, 실험 B·C 최종 측정, S1·S3 시연 기록(S2는 로컬에서 통과하면) |

- 회차마다 `terraform apply → 검증 → destroy`를 한 번에 끝낸다. 시기는 그 기간 내내 켠다는 뜻이 아니라 그 안에서 쓰는 회차를 뜻하며, 회차를 시작하기 전에 최대 가동 시간을 정하고 실제 가동 시간을 기록한다.
- 예산 기준은 EKS 회차 한 번, 48시간이다. 관리 VPC와 미니 스택을 2주(336시간) 내내 켜 두면 GPU 없이도 약 125 USD가 된다(계산).
- EKS 클러스터는 노드가 없어도 제어면 요금(시간당 0.10 USD)이 나오므로, 쓰지 않는 기간에는 클러스터·ALB·NAT Gateway·RDS까지 지운다.
- EKS의 기본 계획은 마지막에 한 번이다. 필요하면 Terraform으로 다시 띄울 수 있게 만든다. 역할별로 나눈 이미지를 만들고, kind에서 할 수 있는 시험(13절 인프라 검증)을 통과한 뒤에 시작한다.

### 비용 (계산, 실측 아님)

가정: EKS 회차 한 번(48시간), CPU 노드는 c5a.large 2대, GPU는 g6.xlarge 온디맨드 0.9896 USD/시간, 서울 리전. GPU 외 기반 비용은 48시간에 21.07 USD다. 관리 VPC(EKS 제어면, c5a.large 2대, NAT Gateway, RDS db.t4g.small) 18.34 USD와 미니 스택(ALB, t4g.small, Web ACL과 규칙 5개) 2.74 USD를 반올림하기 전 값으로 더했고, 항목별 단가는 [기술 선택 근거](DefenseLoop_기술선택_근거.md) 7-1절에 있다.

| GPU 사용 시간 | AWS 비용(USD, 계산값) |
|---|---|
| 32시간(EKS 회차만) | 52.74 |
| 48시간 | 68.57 |
| 72시간(EKS 회차 32시간 + 학습·평가 40시간) | 92.32 |
| 120시간 | 139.82 |

- 포함하지 않은 것: EKS 회차 밖의 미니 스택 비용, g5 비교 차액(g5.xlarge는 g6.xlarge보다 시간당 0.2474 USD 비싸 8시간이면 1.98 USD), 스토리지·데이터 전송·로그, 공인 IPv4, 스냅샷과 복구 확인용 DB, GPU 대여 서비스 비용.
- 학습 실패와 재실험이 생길 수 있으므로 GPU 24시간을 목표로 잡지 않고 48~72시간을 예산으로 둔다.
- AWS WAF 요금 체계가 2027-02-01 사용분부터 바뀌므로 실험 시점에 다시 계산한다.
- 비교: 클러스터를 상시 운영하는 안(GPU 월 176시간, [기술 선택 근거](DefenseLoop_기술선택_근거.md) 7절 가정, 월 436.42 USD)으로 2개월이면 872.84 USD다(계산).

### 비용 통제

- destroy 순서: Terraform 밖에서 생긴 리소스를 먼저 지운다. 동적 프로비저닝된 EBS는 PVC를 삭제해 정리한 뒤 EKS를 `terraform destroy`한다. 관리 VPC에 로드밸런서를 두지 않는 구성이지만, Ingress나 LoadBalancer Service를 만들었다면 그것도 먼저 지운다. 순서를 지키지 않으면 VPC 삭제가 실패하거나 리소스가 남아 과금될 수 있다.
- VPC와 RDS는 EKS와 Terraform 상태를 나눈다. EKS를 지웠다 다시 만들어 RDS의 기록으로 하던 대응을 이어 가는지 보고, 최종 스냅샷에서 복구되는 것까지 확인한 다음 EKS·RDS·스냅샷·VPC를 지운다. 순서는 개발계획 4절에 있다.
- destroy 후 남은 과금 리소스(로드밸런서, EBS 볼륨, NAT Gateway, Elastic IP, RDS 스냅샷)를 조회하는 점검 스크립트를 회차 종료 절차에 넣는다.
- AWS Budgets 알림은 두지 않고 Cost Explorer를 일별로 확인한다. 둘 다 비용을 막아 주지는 않는다. Budgets 데이터는 하루 최대 3회, 보통 이전 갱신 8~12시간 뒤에 갱신된다(AWS Budgets 문서). Budgets Actions는 IAM 정책·SCP 적용과 특정 EC2·RDS 인스턴스 대상 조치만 할 수 있어 EKS 제어면·NAT Gateway·ALB 요금은 막지 못한다. 그래서 실제 통제 수단은 회차별 시간 상한과 destroy 규칙이다.
- GPU 인스턴스 쿼터(기본 0 vCPU) 증가 요청은 회차 일정과 무관하게 1주차에 낸다.

## 16. 최종 산출물 및 면접 관점

- 구현: 보안 관제 UI, 사건/승인/정책 관리 백엔드, RAG·분석 서비스, vLLM 서빙, 검증 도구
- Infra: Terraform, Private VPC 경계, 역할별 권한 분리와 통신 제한, GPU 배포, DB 복구 및 종료 절차
- ML: 학습/평가 데이터 버전 및 모델 카드, 어댑터, base/tuned 비교, 실패 사례, 릴리스 조건
- 측정: 수동/규칙/API/자체 기본·튜닝 모델 비교, 실제 보안 대응과 서비스 가용성, 비용 및 GPU 지표
- ADR: RAG/파인튜닝 분리, 자체 서빙 채택, 기준 모델 선택(최신 모델을 기준으로 삼지 않은 이유 포함), AI 권한 제한, 외부 전송 정책, 멱등성과 복구, 모델 장애 시 안전한 대체 처리
- 시연: 격리 테스트 → 사건 발생 → 자체 LLM 근거 제시 → 정책 검증 및 승인 → 실제 방어 적용 → 동일 테스트 재실행 → 정상성 확인 → 필요 시 롤백

면접 핵심은 "파인튜닝을 했다"가 아니라 "어떤 보안 분석 오류가 있었고, 어떤 데이터로 개선했으며, 실제 클라우드 환경에서 근거와 안전성 및 비용이 얼마나 개선되었는가"이다. AI가 규칙 기반보다 못하는 상황이나 기본 모델이 튜닝 모델보다 효과적인 상황도 정직하게 기록한다.

## 17. 조사 근거 및 확인 사항

- Google Cloud Agentic SOC: https://cloud.google.com/solutions/security/agentic-soc
- Google Cloud Mandiant Security Validation: https://cloud.google.com/security/products/mandiant-security-validation
- Microsoft Foundry RAG: https://learn.microsoft.com/en-us/azure/foundry/concepts/retrieval-augmented-generation
- Hugging Face Transformers fine-tuning quantized models: https://huggingface.co/docs/transformers/quantization/finetune
- vLLM OpenAI-compatible API: https://docs.vllm.ai/en/latest/serving/online_serving/openai_compatible_server/
- vLLM LoRA support: https://docs.vllm.ai/en/stable/features/lora/
- vLLM production metrics: https://docs.vllm.ai/en/stable/usage/metrics/
- KServe: https://kserve.github.io/kserve/
- Qwen 모델 카드: https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507
- NVD Vulnerability APIs: https://nvd.nist.gov/developers/vulnerabilities
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- CISA KEV JSON 피드: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- FIRST EPSS FAQ: https://www.first.org/epss/faq
- FIRST EPSS API: https://api.first.org/data/v1/epss
- NVD API 시작 안내(요청 한도·증분 수집): https://nvd.nist.gov/developers/start-here
- NVD 공지(2026-04 선별 보강, 2026-06 SSVC/affected, 2026-08 cvehistory 변경): https://www.nist.gov/itl/nvd
- vLLM Security(인증 범위·비인증 엔드포인트): https://docs.vllm.ai/en/latest/usage/security/
- vLLM Structured Outputs: https://docs.vllm.ai/en/latest/features/structured_outputs/
- Qwen3.5-4B 모델 카드: https://huggingface.co/Qwen/Qwen3.5-4B
- OWASP Top 10 for LLM Applications 2026: https://genai.owasp.org/top-10-for-llm-applications-2026/
- OWASP Excessive Agency (LLM03:2026): https://genai.owasp.org/llm2026/llm032026-excessive-agency/
- OWASP Top 10 for Agentic Applications 2026: https://genai.owasp.org/top-10-for-agentic-applications-2026/
- AWS WAF testing/tuning: https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing.html
- AWS WAF 보호 가능 리소스: https://docs.aws.amazon.com/waf/latest/developerguide/how-aws-waf-works-resources.html
- AWS penetration testing policy: https://aws.amazon.com/security/penetration-testing/
- Amazon EKS network policy: https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy.html
- Kubernetes Network Policies: https://kubernetes.io/docs/concepts/services-networking/network-policies/
- NIST NVD 운영 변경 공지(2026-04-15): https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth
- AWS WAF UpdateWebACL(전체 교체, LockToken): https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateWebACL.html
- AWS WAF FAQ(internal resources 보호): https://aws.amazon.com/waf/faqs/
- AWS WAF 로그 필드(`action`, `terminatingRuleId`, `nonTerminatingMatchingRules`): https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html
- PostgreSQL SELECT 잠금 절(`SKIP LOCKED`): https://www.postgresql.org/docs/current/sql-select.html
- kind v0.24.0(NetworkPolicy 기본 지원): https://github.com/kubernetes-sigs/kind/releases/tag/v0.24.0
- WSL 설정(메모리 기본값 50%): https://learn.microsoft.com/en-us/windows/wsl/wsl-config
- vLLM GPU 설치(Windows 미지원, WSL 사용): https://docs.vllm.ai/en/latest/getting_started/installation/gpu.html
- Ollama Windows: https://docs.ollama.com/windows
- Ollama 구조화 출력(OpenAI 호환 `response_format`): https://docs.ollama.com/capabilities/structured-outputs
- AWS Budgets 갱신 주기: https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html
- AWS Budgets Actions: https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-controls.html
- AWS WAF 요금(2027-02-01 개편): https://aws.amazon.com/waf/pricing/
- EC2 인스턴스 쿼터(G·VT 기본 0 vCPU): https://docs.aws.amazon.com/ec2/latest/instancetypes/ec2-instance-quotas.html
- EC2 G6(L4 24GB): https://aws.amazon.com/ec2/instance-types/g6/
- vLLM 지원 모델(LoRA 지원 표): https://docs.vllm.ai/en/latest/models/supported_models/
- Unsloth Qwen3.5 파인튜닝 가이드: https://unsloth.ai/docs/models/qwen3.5/fine-tune
- go-ftw(cloud mode): https://github.com/coreruleset/go-ftw
- Trivy 공급망 침해(CVE-2026-33634): https://github.com/advisories/GHSA-69fq-xp46-6x23
- LiteLLM 보안 공지(2026-03): https://docs.litellm.ai/blog/security-update-march-2026
- EC2 GPU 인스턴스 시세(제3자 집계, 공식 요금과 일치 확인): https://instances.vantage.sh/aws/ec2/g6.xlarge?region=ap-northeast-2
- 영역별 상세 조사와 나머지 출처: [research/platform-infra.md](research/platform-infra.md), [research/llm-stack.md](research/llm-stack.md), [research/security-opensource.md](research/security-opensource.md)

위 자료는 2026-12-18에 원문을 열어 확인했다(research 파일 안의 "미확인" 표시 항목 제외).

2026-12-24에 인프라 구성을 정하며 확인한 자료:
- VPC CNI strict 모드: https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy-configure.html
- EKS 노드 자격 증명(IMDS) 제한: https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html
- KEDA로 추론 Pod 늘리고 줄이기: https://docs.aws.amazon.com/eks/latest/userguide/ml-inference-autoscaling-hpa-keda.html
- AWS WAF 로그 전달(최선 노력): https://docs.aws.amazon.com/waf/latest/developerguide/logging-management.html
- RDS 삭제와 최종 스냅샷: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_DeleteInstance.html
- kube-network-policies(kind에 설치할 ClusterNetworkPolicy): https://github.com/kubernetes-sigs/kube-network-policies
- 노드가 끊겼을 때 Pod를 옮기는 시간: https://kubernetes.io/docs/concepts/scheduling-eviction/taint-and-toleration/
- Argo CD 자동 동기화와 자동 복구: https://argo-cd.readthedocs.io/en/stable/user-guide/auto_sync/

v0.3 미확인 4건 결과:
- NVD 선별 보강 기준: 확인(7절 반영)
- Qwen3.5 호환성: vLLM LoRA 서빙 지원 확인, QLoRA 학습은 비권장(Unsloth)·`transformers v5` 필수 확인(8절 반영)
- WAF + Internal ALB: AWS WAF FAQ에서 리전 리소스의 "internal resources" 보호 가능 확인. 실제 연결은 1주차 Terraform으로 실측
- AWS 공식 GPU 요금: 확인(9절 반영). G·VT 쿼터 기본값 0 vCPU 확인. 실험 계정의 적용값은 0 vCPU였다가(2026-12-20 조회) 증가 요청이 승인돼 8 vCPU(2026-12-25 조회)

남은 미확인(구현 중 확인):
- AWS WAF 로그 단가와 로그 전달 지연(판정 대기 시간 설정용)
- g6·g5의 vLLM 실측 처리량과 콜드스타트 시간
- PostgreSQL FTS 한국어 처리 품질
- 서울 g6.xlarge Spot 가용성
- EKS에서 ClusterNetworkPolicy(Admin tier)의 동작. kind에 따로 설치한 것으로는 Admin Deny가 네임스페이스 정책을 이기는 것을 확인했다([결과](../../experiments/run-kind-isolation/README.md)). EKS와 API 그룹이 달라 다시 확인해야 한다(근거 문서 3-2). Admin Accept가 네임스페이스 정책의 차단을 이기는지는 kind에서도 보지 않았다
- EKS 애드온과 임베딩 서버의 메모리 사용량, 노드 한 대가 죽었을 때 실제로 버티는지. 역할별 Pod는 kind에서 쟀다([결과](../../experiments/run-kind-usage/README.md))
- 로그가 초당 200건씩 들어올 때 주기 조회로 유실 없이 따라가는지(13절 인프라 검증). 로컬 PC에서 앱 하나로([결과](../../experiments/run-log-flood-local/README.md#결과)), kind에서 로그 수집기 이미지로([결과](../../experiments/run-kind-log-flood/README.md)) 확인했다. EKS 시험이 남았다
- Ollama와 vLLM이 같은 `response_format`(`type: json_schema`) 요청을 같은 방식으로 처리하는지

남은 결정: 팀 인원/일정, GPU 대여 서비스 선택(AWS 외 사용 여부), 정확한 모델·라이선스, 초기 평가 데이터 크기, 내부망 업데이트 방식, 실제 대응 승인 임계점. 기술 버전·비용·모델 성능은 실행 전 고정·검증한다. 구현·실측 결과는 각 문서와 `experiments/`에 두고 여기서는 필요한 값만 링크와 함께 적는다.
