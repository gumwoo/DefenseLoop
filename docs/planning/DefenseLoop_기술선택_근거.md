# DefenseLoop 기술 선택 근거 (기획서 v0.4 부속)

- 작성일: 2026-12-18
- **지위: 기술 스택의 단일 기준 문서.** 기획서와 research 조사 문서의 기술 선택이 이 문서와 다르면 이 문서를 따른다. research 문서의 "채택" 표기는 조사 시점의 권고이며, 최종 결정은 아래 표와 각 절이다.
- 상세 근거와 출처 URL: [research/platform-infra.md](research/platform-infra.md), [research/llm-stack.md](research/llm-stack.md), [research/security-opensource.md](research/security-opensource.md)
- 표기 규칙
  - **확인**: 2026-12-18에 원문(공식 문서·가격표·저장소)을 열어 확인한 사실. 다른 날 확인한 것은 날짜를 함께 적는다
  - **계산**: 확인한 단가·스펙에 가정을 넣어 산술한 값. 실측 아님
  - **예측**: 근거는 있으나 측정 전인 판단
  - **미확인**: 원문을 확인하지 못한 내용
- 이 문서에는 구현·실측 결과가 없다. 모든 "재검토 조건"의 임계값은 실측 후 프로젝트가 정한다.

### 조사 문서와 결론이 다른 항목

| 기술 | 조사 문서 권고 | 최종 결정 | 이유 |
|---|---|---|---|
| Karpenter | 채택(llm-stack.md) | 제외, GPU 노드 2대 이상이면 재검토 | GPU 노드가 0 또는 1대라 MNG 스케줄로 충분(2-1) |
| Kyverno | 채택(security-opensource.md) | 대안 | 가드레일은 VAP로 충분, 컨트롤러 운영 부담(3-3) |
| Checkov | 채택(security-opensource.md) | 대안 | IaC 검사는 Trivy로 통합해 도구 수 최소화(6-3) |
| Policy Assistant | 채택·보조(security-opensource.md) | 대안(선택) | 성숙도 미확인, 프로브의 실측이 기준(6-4) |
| ASCP | 채택(platform-infra.md) | 필요해지면 검토 | vLLM Pod에도 IAM 역할을 붙여야 한다. 시크릿이 몇 개뿐이라 Kubernetes Secret으로 충분(2-7) |
| Argo CD | 채택(platform-infra.md) | S2를 할 때만. kind에서 먼저 | S2가 아니면 계속 배포할 것이 없다(2-5) |
| kube-prometheus-stack | 채택(platform-infra.md) | Prometheus와 Grafana만 직접 띄움 | 지표를 읽을 곳이 둘뿐이라 Operator, Alertmanager, 노드 지표가 쓰이지 않는다(2-8) |

## 0. 판단 기준

모든 선택은 아래 순서로 판단했다. 앞 기준이 뒤 기준보다 우선한다.

1. **안전 경계**: AI가 실행 권한을 갖지 않는다는 원칙, 최소 권한, 공급망 무결성을 해치지 않는가
2. **1인·10주 운영 가능성**: 설치·운영·장애 대응을 혼자 감당할 수 있는가
3. **측정 가능성**: 비교 실험을 같은 조건으로 재현하고 지표를 남길 수 있는가
4. **비용**: 서울 리전 공식 단가 기준으로 실험 기간 비용이 감당 가능한가
5. **내부망 이식성**: 외부 SaaS 없이 Private Cloud로 옮길 수 있는가
6. **설명 가능성**: 면접에서 "직접 구성했고 왜 그랬는지" 말할 수 있는가

공통 원칙: 처리량·규모 문제는 측정으로 필요가 확인될 때만 무거운 도구(Kafka, Temporal, KServe, 다중 GPU)를 도입한다. 그래서 항목마다 "재검토 조건"을 둔다.

## 1. 요약

| 영역 | 채택 | 비교 대안 | 제외 |
|---|---|---|---|
| 컴퓨트 | EKS Standard + Managed Node Group | EKS Auto Mode | ECS, Fargate, k3s(운영용) |
| GPU 인스턴스 | g6.xlarge (L4) | g5.xlarge (A10G) | g6e 이상 |
| GPU 노드 구성 | AL2023 NVIDIA AMI + device plugin + DCGM exporter | Auto Mode, NVIDIA DRA driver | GPU Operator |
| IaC | Terraform | OpenTofu | CDK |
| GitOps(S2에서만) | Argo CD 자체 설치 | EKS 관리형 Argo CD, Flux | — |
| CI 인증 | GitHub Actions OIDC | — | 장기 액세스 키 |
| 브랜치 전략 | GitHub Flow(main + 짧은 작업 브랜치, squash merge) | — | Git Flow |
| PR 자동 검증 | GitHub Actions CI, Dependabot, CodeQL, Secret scanning + push protection | — | 유료 AI 리뷰 봇 |
| 워크로드 ID·시크릿 | EKS Pod Identity + Kubernetes Secret | IRSA, ASCP, External Secrets Operator | 노드 역할 권한 |
| 관측 | Prometheus + Grafana(회차 동안만) + CloudWatch Logs(WAF) | kube-prometheus-stack, Amazon Managed Prometheus/Grafana | Container Insights 중심 |
| 운영 DB | RDS PostgreSQL 단일 AZ, 클러스터 밖 | 클러스터 안 PostgreSQL | Multi-AZ |
| WAF | AWS WAF (Internal ALB) | Coraza + OWASP CRS | ModSecurity 신규 도입 |
| NetworkPolicy 엔진 | VPC CNI + ClusterNetworkPolicy | Cilium, Calico | — |
| K8s 가드레일 | ValidatingAdmissionPolicy | Kyverno, Gatekeeper | — |
| Control plane | Spring Boot | FastAPI | NestJS |
| 에이전트 HTTP 서버 | Starlette + Uvicorn | FastAPI | Python 표준 `http.server` |
| 콘솔 | Next.js 정적 export | React + Vite | Next.js 서버 런타임 |
| 실시간 전송 | SSE | — | WebSocket |
| 콘솔 로그인 | Spring Security 세션 쿠키 + 설정에 둔 계정 | OIDC(Cognito 등) | Keycloak 자체 운영, 토큰을 브라우저에 두는 방식 |
| 워크플로 | PostgreSQL 상태 테이블 + SKIP LOCKED + Spring Modulith outbox | Temporal, db-scheduler, pgmq | Kafka/MSK, SQS |
| 결정적 검증기 | Java 코드 + JSON Schema | OPA, Cedar | — |
| WAF 로그 수집 | control-plane 모듈(Java). EKS에서는 로그 수집기 역할로 따로 띄움 | 별도 수집 도구(Fluent Bit, Vector) | 분석 에이전트(Python), Coraza OCSF 출력 |
| 추론 서버 | vLLM | SGLang | TGI, NIM/TensorRT-LLM, Ollama |
| 서빙 구조 | 단일 Deployment + 사이드카 프록시(nginx) | Envoy, KEDA(필요해지면) | KServe, Istio, llm-d (MVP 단계) |
| 기준 모델 | Qwen3-4B-Instruct-2507 | Qwen3.5-4B, Gemma 4 E4B, Foundation-Sec-8B(튜닝 없는 기준선) | EXAONE, HyperCLOVA X SEED, Llama 3.1 베이스 |
| 파인튜닝 | HF Transformers + PEFT + TRL, bf16 LoRA 기본 | QLoRA, Unsloth | torchtune |
| 구조화 출력 | vLLM JSON Schema + Pydantic + 결정적 검증 | — | Instructor 자동 재시도 |
| 임베딩·검색 | bge-m3(TEI) + pgvector + PostgreSQL FTS + RRF | KURE-v1, Qwen3-Embedding, Qdrant | OpenSearch Serverless |
| 평가 | 자체 golden set + pytest, promptfoo | garak, CTIBench | 공격 능력 벤치마크 |
| 실험 추적 | MLflow | — | W&B |
| LLM 관측 | Prometheus + Grafana | MLflow Tracing, Phoenix | Langfuse (MVP) |
| 대상 앱 | OWASP Juice Shop | crAPI | DVWA, WebGoat |
| WAF 시험 | 자체 정상·위험 요청 세트 + WAF 로그(판정). 재검증은 control-plane이 직접 보내고, 손으로 하는 1차 확인은 go-ftw | GoTestWAF(외부 기준선) | CRS 회귀 테스트 그대로 사용 |
| 스캐너 | ZAP(Automation Framework), Trivy | Grype/Syft, Checkov | Nikto, Docker Scout |
| NetworkPolicy 검증 | 전용 프로브(매트릭스는 netassert 형식) | netassert, Policy Assistant | cyclonus |
| 취약점 데이터 | KEV + EPSS + cvelistV5(CISA-ADP 포함) | NVD 2.0, OSV, GHSA | — |
| 사건 관리 | 직접 구현(최소 모델) | DefectDojo | TheHive, Shuffle, Tracecat, OpenCTI |
| 공격 에뮬레이션 도구 | 사용 안 함 | — | Stratus Red Team, Atomic Red Team, Caldera |

---

## 2. 인프라

### 2-1. 컴퓨트: EKS Standard + Managed Node Group

- **결정**: EKS Standard 클러스터, CPU 노드 MNG 2대 + GPU 노드 MNG. GPU MNG는 평소 desired 0, 실험 시간에만 수동이나 스케줄로 1.
  - CPU 노드가 2대인 것은 정책을 바꾸는 중에 노드가 죽어도 다른 노드에서 이어받는지 시험하려는 것이다(2-9). 그래서 한 대가 죽어도 남은 한 대가 필수 작업을 감당하는 크기여야 한다. 그때 남은 한 대에 Pod 15개와 메모리 requests 2,012MiB가 모인다. 모니터링까지 떠 있으면 17개와 2,332MiB다(kind에서 재고 계산, [측정](../../experiments/run-kind-usage/README.md)).
  - **크기는 `c5a.large`(2 vCPU, 4GiB)다(2026-12-28)**: 4GiB에 들어가고 노드 사이의 암호화를 지원한다(2-9). `t3.medium`은 48시간에 3.26 USD 싸지만 암호화를 지원하지 않는다. Pod도 17개까지만 받아 모니터링까지 떠 있으면 자리가 남지 않는다. `m6i.large`(8GiB)는 requests가 31%뿐이라 남고 48시간에 3.07 USD 더 든다(계산).
  - Spot은 쓰지 않는다. 노드를 일부러 죽여 보는 회차라 AWS가 회수한 것과 구분하기 어렵다. 아끼는 돈은 48시간에 5.49 USD다(2026-12-28 시세로 계산).
  - CPU 노드 두 대는 한 가용 영역에 둔다(2026-12-28). NAT Gateway, RDS와 같은 곳이다. AZ 장애는 다루지 않으므로(2-10) 나눠도 얻는 것이 없다.
- **이유**
  - 기술: 첫째 이유는 S3다. S3의 대응은 DefenseLoop가 Kubernetes NetworkPolicy를 직접 바꾸는 것이다. ECS에는 NetworkPolicy라는 리소스가 없다. 그래서 S3 최소 사례를 필수로 둔다(기획서 15절).
  - EKS를 고른 이유가 아닌 것: 권한 분리, 통신 제한, 장애 복구. ECS도 작업(task)마다 IAM 역할과 보안 그룹을 줄 수 있어(확인, 2026-12-24, [작업 역할](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html), [awsvpc 네트워크](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-networking-awsvpc.html)) 이 셋은 ECS로도 할 수 있다.
  - 비용: 제어면 0.10 USD/시간(확인, 서울). 48시간 회차 한 번에 4.80 USD(계산). GPU를 평일 8시간×22일만 켜면 g6.xlarge 월 174.17 USD, 상시 가동 722.41 USD(계산).
  - 설명 가능성: VPC CNI 정책 활성화, NVIDIA AMI, device plugin, GPU 노드 0↔1 스케줄을 직접 구성한다.
- **선택하지 않은 대안**
  - EKS Auto Mode: 운영 부담은 가장 적다. 그러나 g6.xlarge 관리비가 0.07719 USD/시간 더 붙고(확인, 인스턴스 가격의 약 7.8%), 노드가 최대 21일마다 교체된다(확인). 노드·애드온 구성을 직접 설명할 거리도 줄어든다.
  - ECS: S3에서 바꿀 NetworkPolicy가 없다. S3를 하지 않는다면 EKS보다 단순한 선택이다.
  - Fargate(EKS): VPC CNI 정책과 GPU 모두 불가(확인).
  - k3s/kind: 제어면 요금은 0이지만 HA·업그레이드·IAM 연동을 직접 해야 한다. kind는 로컬 개발과 시험에 쓴다.
  - Karpenter: GPU 노드가 0 또는 1대라 빈 패킹 이득이 없다. MNG 스케줄로 충분하다.
- **재검토 조건**: EKS 회차(48시간)에서 노드·애드온 구성이 막혀 정해 둔 시험을 시작하지 못하면, 회차를 끝내고 지운 뒤 Auto Mode로 다시 띄울지 검토한다. GPU 노드가 2대 이상 필요해지면 Karpenter를 검토한다.
- **주의**: K8s 버전은 standard support 구간(1.35~1.37)으로 만든다. extended support는 합계 0.60 USD/시간(확인).

### 2-2. GPU 인스턴스: g6.xlarge 우선, g5.xlarge와 "분석 1건당 비용"으로 비교

- **확인한 사실(AWS 공식 요금 데이터, 2026-12-17 공시, 서울, Linux 온디맨드)**: g4dn.xlarge 0.647, g6.xlarge 0.9896, g5.xlarge 1.237, g6.2xlarge 1.20208, g6e.xlarge 2.288 USD/시간. g6는 L4 24GB(확인, AWS G6 페이지).
- **이유**
  - 비용: 24GB급 중 시간당 가장 싸다.
  - 성능: 4B bf16 가중치 약 8GB, KV cache 토큰당 144KiB, 8K 시퀀스 1개 약 1.125GiB(계산). 24GB에 모델과 여러 동시 요청이 들어간다.
- **선택하지 않은 대안**
  - g4dn(T4 16GB): 가장 싸지만 bf16을 지원하지 않는 세대라 bf16 서빙·학습 비교가 어렵다(예측, 실험 전 확인 필요).
  - g6e(L40S 48GB): 4B 모델에는 과하고 시간당 2.3배 비싸다.
- **성능 주의(예측)**: 디코딩은 메모리 대역폭에 크게 좌우된다. L4 300GB/s, A10G 계열 600GB/s(NVIDIA 공식, llm-stack.md 인용)라 g5가 시간당 비싸도 처리량이 높아 건당 비용이 비슷하거나 낮을 수 있다. 그래서 실험 C에서 두 인스턴스를 "성공한 분석 1건당 비용"으로 비교하고 고른다.
- **쿼터**: EC2 "Running On-Demand G and VT instances" 기본값은 0 vCPU다(확인, EC2 문서). 실험 계정의 서울 리전 적용값은 8 vCPU다(확인, 2026-12-25 Service Quotas 조회). 처음에는 0 vCPU였고(확인, 2026-12-20 조회), 그날 요청한 8 vCPU 증가는 한 번 거절됐다가(확인, 2026-12-22 AWS 답신) 사용 사례를 자세히 적어 케이스를 다시 연 뒤 2026-12-24에 승인됐다. `g6.xlarge`와 `g5.xlarge`는 한 대가 4 vCPU라(확인, 2026-12-25 EC2 API 조회) 합쳐서 두 대까지 함께 띄울 수 있다. Spot은 쿼터가 따로 있고 적용값이 0 vCPU다(확인, 2026-12-25 조회). 쿼터가 있어도 AWS에 남은 용량이 없으면 띄우지 못한다([EC2 문서](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/troubleshooting-launch.html)). 서울에 용량이 있는지는 회차에서 띄워 봐야 안다. 학습용 단독 서버는 g6.xlarge가 없으면 g6.2xlarge, g5.xlarge 순으로 바꾼다. 셋 다 VRAM 24GB 한 장이고 서울의 가용 영역 세 곳(2a, 2c, 2d)에서 제공된다(확인, 2026-12-27 EC2 API 조회).
- **학습용 단독 서버의 이미지**: AWS의 Deep Learning Base GPU AMI(Ubuntu 24.04)를 쓴다. NVIDIA 드라이버, Docker, NVIDIA Container Toolkit이 들어 있어(확인, AWS 릴리스 노트) 켠 뒤 설치하는 시간이 줄어든다. PyTorch가 든 AMI는 쓰지 않는다. 개인 PC와 같은 `uv.lock`으로 설치해야 두 곳의 버전이 같다.

### 2-3. GPU 노드 구성: AL2023 NVIDIA AMI + NVIDIA device plugin + DCGM exporter

- **이유**: AL2023 NVIDIA AMI에 드라이버와 toolkit이 이미 있다. device plugin만 추가하면 GPU 1장을 Pod 1개에 할당할 수 있다. DCGM exporter로 GPU 메모리·사용률을 Prometheus에 넣는다.
- **노드 그룹은 하나다(2026-12-28)**: `g6.xlarge`와 `g5.xlarge`는 같은 때 쓰지 않는다. 변수로 유형을 바꾸면 노드 그룹을 새로 만든다. taint를 걸어 GPU 노드에 두기로 한 Pod(vLLM, 임베딩 서버, 모델 파일을 받는 Job, DCGM exporter)만 뜬다.
- **선택하지 않은 대안**
  - NVIDIA GPU Operator: 드라이버·toolkit을 다시 관리하므로 EKS AMI와 겹친다.
  - NVIDIA DRA driver: AWS가 K8s 1.34 이상 신규 배포에 권장한다(llm-stack.md). 이 프로젝트는 GPU 1장을 Pod 1개가 통째로 쓰므로 DRA의 장점(세밀한 할당)이 없다. 이 판단을 ADR에 남긴다.
- **재검토 조건**: GPU 공유(분할)나 다중 GPU가 필요해지면 DRA를 검토한다.

### 2-4. IaC: Terraform

- **이유**: 자료와 모듈 생태계가 가장 크다. 라이선스는 BUSL-1.1이지만 제3자에게 호스팅·임베드로 제공하지 않는 자체 운영 사용은 허용된다(확인, LICENSE의 Additional Use Grant).
- **선택하지 않은 대안**: OpenTofu(MPL-2.0, CNCF Sandbox)는 이 프로젝트에서 기능 차이로 갈리는 지점을 찾지 못했다. 결정 근거는 자료량뿐이다. CDK는 CloudFormation 종속이고 Helm·K8s 리소스와 함께 관리할 때 이점이 적다.
- **재검토 조건**: 결과물을 제3자에게 서비스 형태로 제공하게 되면 OpenTofu로 옮긴다.
- **비용 근거 남기기**: Infracost로 PR마다 비용 차이를 기록한다(무료 범위는 미확인).

### 2-5. GitOps: Argo CD 자체 설치(S2에서만)

- **결정(2026-12-24 변경)**: 선택 항목인 S2를 할 때만 쓴다. S2는 S3 다음에 만들어 kind에서 먼저 확인하고, 통과하면 EKS 회차에도 올린다. S2를 하지 않으면 넣지 않는다. EKS를 띄웠다 지우는 동안 계속 배포할 것이 없기 때문이다. Argo CD가 관리하는 것은 S2 대상 서비스이고, 나머지 매니페스트는 사람이 적용한다.
- **이유**: S2(이미지 패치)를 Git 변경 → sync → 롤백 이력으로 보여 주기에 UI가 적합하다. 클러스터 자원 외 비용이 없다.
- **선택하지 않은 대안**
  - EKS 관리형 Argo CD: 서울 0.034799 USD/시간 + Application당 0.001726 USD/시간(확인). 운영은 줄지만 Argo CD를 직접 다루는 경험이 사라지고 IAM Identity Center 연동이 필요할 수 있다(미확인).
  - Flux: CLI·CRD 중심이라 시연용 UI가 약하다.

### 2-6. CI 인증과 공급망: GitHub Actions OIDC + 버전·digest 고정

- **이유**: 장기 액세스 키를 없앤다. 보안 프로젝트의 CI에 필수다.
- **실제 사고 근거(확인)**
  - Trivy(CVE-2026-33634, 2026-03-19~23): 악성 v0.69.4 릴리스, trivy-action 77개 태그 중 76개 강제 교체, Docker Hub v0.69.5·v0.69.6 악성 이미지. digest로 고정한 사용자는 영향이 없었다.
  - LiteLLM(2026-03-24): PyPI 1.82.7·1.82.8이 약 40분간 악성 배포. LiteLLM은 원인을 자사 CI의 Trivy 의존성으로 추정했다.
- **결정**: GitHub Action은 커밋 SHA로, 컨테이너 이미지는 digest로, Python 패키지는 해시 고정(lock 파일)으로 지정한다. 스캐너 바이너리는 서명 검증 후 사용한다.
- **주의**: 2026-07-15 이후 만든 저장소는 OIDC `sub` 클레임에 owner·repo의 불변 ID가 들어간다(platform-infra.md). 예전 예시의 신뢰 정책을 그대로 쓰면 AssumeRole이 실패할 수 있다.

### 2-6-1. 브랜치 전략: GitHub Flow

- **결정**: `main` 하나를 보호하고, `feat/`·`fix/`·`infra/`·`exp/`·`docs/` 작업 브랜치에서 PR을 열어 CI 통과 후 squash merge한다. 커밋 메시지는 Conventional Commits. 마일스톤(M1~M6)은 GitHub Milestones로 추적하고 끝나면 태그를 단다.
- **이유**: 배포 대상이 하나이고 구 버전을 유지할 필요가 없다. S2에서 쓸 Argo CD도 `main` 하나를 보고 배포하므로 "main = 배포 가능한 상태" 규칙이 GitOps와 맞는다. 1인 개발이라 머지 단계가 적을수록 손실이 적다.
- **선택하지 않은 대안**: Git Flow(`develop`·`release`·`hotfix`)는 여러 버전을 동시에 유지할 때의 전략이다. 여기서는 같은 변경을 여러 번 머지하는 비용만 생긴다.
- **보호 규칙**: main 직접 푸시 금지, PR 필수, 필수 CI 통과. 리뷰 승인은 필수로 두지 않는다(GitHub는 자기 PR 자기 승인을 허용하지 않아 1인 저장소에서는 병합이 막힘). 사람 리뷰는 PR 템플릿(변경 내용, 검증한 것·못 한 것, AWS 비용 영향, 관련 ADR)으로 대신한다.
- **재검토 조건**: 팀원이 생기면 리뷰 승인 1건 필수를 추가한다.

### 2-6-2. PR 자동 검증: 무료 도구만

- **결정**: GitHub Actions CI(빌드·테스트, Trivy, `terraform fmt/validate`, 매니페스트 검증), Dependabot(version·security updates, GitHub Actions SHA 고정 포함), CodeQL, Secret scanning + push protection. 공개 저장소라 모두 추가 비용이 없다(가격 조건 원문 미확인).
- **선택하지 않은 대안**: 유료 AI 리뷰 봇(Claude Code GitHub Action은 API 사용량 과금 등). 비용 대비 이점이 작고, 공개 저장소에서는 fork PR 내용으로 봇을 조종하는 프롬프트 인젝션 위험도 있다. PR 전 리뷰는 로컬 Claude Code의 `/code-review`로 대신한다.
- **공개 저장소 안전 규칙**: 시크릿이 필요한 워크플로에 `pull_request_target`를 쓰지 않는다. AWS OIDC 신뢰 정책은 `main` 브랜치 또는 지정 environment로만 제한해 PR에서는 AWS 자격 증명을 받지 못하게 한다. 저장소가 2026-07-15 이후 생성이라 OIDC `sub` 클레임의 불변 ID 형식을 신뢰 정책에 반영한다.

### 2-6-3. 개발 하네스·코드 품질 도구

상세 설계와 출처는 [DefenseLoop_개발하네스_설계.md](DefenseLoop_개발하네스_설계.md). 여기에는 결정만 둔다.

| 영역 | 채택 | 대안 | 이유 |
|---|---|---|---|
| 명령 진입점 | just | make | 명령 실행기 전용, 크로스플랫폼, CC0(확인). 레시피가 단순하면 make로 대체 가능 |
| Java 포맷 | Spotless + palantir-java-format | google-java-format | Spotless가 둘 다 지원, 바뀐 파일만 검사(ratchet) 가능(확인) |
| Python | ruff(format·check), mypy | — | 포맷·린트를 한 도구로 |
| TypeScript | Prettier, typescript-eslint, `tsc` | — | — |
| 모듈 경계 | Spring Modulith `verify()` + `allowedDependencies` | ArchUnit 직접 작성 | 이미 쓰는 Spring Modulith가 순환·내부 참조·허용 의존을 검사(확인). LLM 쪽 모듈 → 실행 모듈 의존을 빌드에서 차단 |
| 계약 → 코드 | JSON Schema → datamodel-code-generator(Python), jsonschema2pojo + networknt 검증기(Java). springdoc OpenAPI → openapi-typescript(TS) | 언어별 수작업 타입 | 같은 타입을 언어마다 손으로 쓰는 중복 제거 |
| 중복 탐지 | jscpd(새 중복만 실패) | PMD CPD | 한 도구로 Java·Python·TS, 기준선 기능, MIT(확인). CPD는 Java 외 언어를 위해 도구가 하나 더 필요 |
| git hook | lefthook | pre-commit 프레임워크 | 단일 바이너리, MIT(확인). 도구 설치는 각 생태계가 이미 담당 |
| AI 작업 규칙 | CLAUDE.md(짧게) + 경로별 `.claude/rules/` + hook·deny | AGENTS.md | Claude Code만 사용. 반드시 지킬 규칙은 hook으로(Claude Code 문서) |

### 2-7. 워크로드 ID·시크릿: EKS Pod Identity + Kubernetes Secret

- **결정(2026-12-24 변경)**: 시크릿은 ASCP 대신 Kubernetes Secret으로 넣는다. 사람이 회차를 시작할 때 `just eks-roles`로 만들고, 값은 Git에 올리지 않는다. RDS 소유 계정의 비밀번호만 RDS가 만들어 Secrets Manager에 두고(2026-12-28, [문서](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html)), 같은 명령이 읽어 Secret으로 옮긴다. Terraform 상태 파일에는 비밀번호가 남지 않는다. AWS 권한은 Pod Identity로 준다.
- **이유**
  - 안전: executor 서비스 계정을 WAF / GitOps(S2를 할 때) / NetworkPolicy로 나누고 각각 다른 권한을 준다. Pod 하나에는 서비스 계정을 하나만 붙일 수 있으므로 실행기도 셋을 각각 다른 Pod로 띄운다. 지금 코드에 있는 것은 WAF executor(AWS WAF, Coraza)와 NetworkPolicy executor다. EKS에서 WAF executor는 특정 Web ACL ARN의 `GetWebACL`·`UpdateWebACL`과, 재검증이 읽을 WAF 로그 그룹 하나의 `FilterLogEvents`만 갖는다. 관리형 규칙 그룹을 쓰면 `managedruleset` 리소스의 `UpdateWebACL`도 필요하다([공개 사례](https://github.com/aws-samples/amazon-cloudfront-waf-secretsmanager/issues/3), 미니 스택 회차에서 확인).
  - Pod Identity는 세션 태그(네임스페이스·서비스 계정)로 IAM 조건을 걸 수 있다. 역할이 잘못 공유돼도 권한이 넓어지지 않는다(확인, EKS 문서).
  - NetworkPolicy executor는 정해 둔 네임스페이스에서 이름을 정한 NetworkPolicy만 읽고 고치고([매니페스트](../../deploy/base/network-policy-executor/permissions.yaml)) AWS 권한이 없다. GitOps executor는 배포 저장소의 Git 쓰기만 갖는다. AWS 권한도 Kubernetes 변경 권한도 없고, 실제 배포는 Argo CD가 한다. WAF executor는 EKS에서 Kubernetes 권한이 없다. 로컬 kind에서는 Coraza 정책이 든 ConfigMap 하나를 읽고 고치는 권한과, 재검증에 쓸 Pod 로그를 읽는 권한을 갖는다([ConfigMap](../../deploy/overlays/local/waf-executor.yaml), [로그](../../deploy/overlays/local/roles/waf-executor.yaml)).
  - 시크릿이 DB 비밀번호, 콘솔 계정의 비밀번호 해시, 게이트웨이 키, S2를 하면 배포 저장소의 Git 자격 증명 정도다. EKS는 Kubernetes 1.28부터 API 데이터를 모두 기본으로 봉투 암호화해 etcd에 넣는다(확인, 2026-12-24, [EKS 문서](https://docs.aws.amazon.com/eks/latest/userguide/envelope-encryption.html)).
- **노드 자격 증명 막기**: Pod Identity를 써도 Pod는 노드의 인스턴스 역할을 물려받을 수 있다. 노드의 IMDS를 IMDSv2만 받게 하고 hop limit을 1로 둔다(확인, 2026-12-24, [EKS 모범 사례](https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html)). `hostNetwork` Pod에는 이 제한이 듣지 않으므로 우리 Pod에는 쓰지 않는다. 네임스페이스에 Pod Security `restricted`를 걸어 그런 Pod를 API 서버가 거절하게 한다(2026-12-28). `kube-system`에는 걸지 않는다. VPC CNI처럼 노드의 네트워크를 쓰는 AWS 애드온이 있다. EBS 드라이버도 hop limit 1에서 노드 정보를 읽게 `hostNetwork`를 켠다([문서](https://docs.aws.amazon.com/eks/latest/userguide/ebs-csi.html)).
- **한계**: 봉투 암호화는 etcd에 저장된 값을 지킨다. Kubernetes API로 Secret을 읽을 권한이 있는 계정에는 그대로 보인다. 그래서 어느 역할의 서비스 계정에도 Secret 읽기 권한을 주지 않고, 필요한 Secret만 Pod에 마운트한다.
- **선택하지 않은 대안**: ASCP는 시크릿을 파일로 마운트해 Kubernetes Secret 사본을 남기지 않는다. 대신 시크릿을 받는 Pod의 서비스 계정마다 IAM 역할이 있어야 해서([AWS 문서](https://docs.aws.amazon.com/secretsmanager/latest/userguide/ascp-pod-identity-integration.html)), 게이트웨이 키를 받는 vLLM Pod에도 역할이 붙는다. 모델에 클라우드 권한을 주지 않는다는 원칙(기획서 4절)과 어긋난다. IRSA는 세션 태그를 지원하지 않는다. External Secrets Operator는 K8s Secret으로 동기화하고, 2025-08 유지보수 인력 부족으로 릴리스를 멈춘 이력이 있다(현재 재개).
- **제외**: 노드 인스턴스 역할에 권한 부여. 노드의 모든 Pod가 같은 권한을 갖게 된다.
- **재검토 조건**: 회차 중에 시크릿을 자동으로 바꿔야 하거나 클러스터를 계속 띄워 두게 되면 ASCP를 다시 검토한다.

### 2-8. 관측: Prometheus + Grafana + CloudWatch Logs(WAF 로그 한정)

- **결정(2026-12-24 변경)**: Prometheus와 Grafana는 회차 동안에만 띄우고 상시 운영하지 않는다. 모으는 것은 vLLM 지표, GPU 점유(DCGM exporter), 작업 큐 지표다. 로그 유실률, 적용·롤백 성공률, 중복 변경 수, 모델 출력 형식 오류율은 Prometheus가 아니라 DB와 실험 기록에서 계산한다. DCGM exporter가 필요한 것은 실험 C가 GPU 점유를 재는데, vLLM 지표에는 KV cache 사용률만 있고 GPU 메모리와 사용률이 없기 때문이다. 작업 큐 지표는 아직 내보내지 않는다. control-plane에 Prometheus 레지스트리가 없다.
- **결정(2026-12-28 변경)**: kube-prometheus-stack을 쓰지 않고 Prometheus와 Grafana를 매니페스트로 직접 띄운다([매니페스트](../../deploy/overlays/aws/monitoring/kustomization.yaml)). 읽을 곳이 Model Gateway의 메트릭 포트와 DCGM exporter 둘로 정해져 있어 주소를 설정에 적으면 된다. 그러면 Kubernetes API를 읽는 권한도 필요 없다. 기록은 Pod와 함께 사라지므로 실험이 끝나면 쓸 값을 조회해 저장소에 남긴다.
- **이유**: vLLM `/metrics`(TTFT, 큐 대기, KV cache)와 애플리케이션 지표를 PromQL로 재현 가능하게 남기는 것이 실험의 핵심이다. 클러스터 자원 외 비용이 없고 내부망으로 옮기기 쉽다.
- **선택하지 않은 대안**
  - kube-prometheus-stack: Prometheus Operator, Alertmanager, node-exporter, kube-state-metrics가 함께 온다. 48시간 동안 볼 지표에 쓰이지 않는다. 경보나 늘어나는 대상을 다뤄야 하면 다시 본다.
  - Amazon Managed Prometheus: 샘플 수만큼 비용이 늘어난다. 활성 시계열 5,000개·15초 수집이면 월 약 74 USD(계산, 가정 기반).
  - Container Insights 중심: 인프라 지표는 좋지만 vLLM 커스텀 지표·비교 대시보드에는 Prometheus가 필요하다.
- **라이선스 주의**: Grafana는 AGPL-3.0이다(확인). 내부 사용에는 문제가 없지만 기술 스택 표에 "Apache"로 쓰면 틀린다.

### 2-9. 네트워크·프로세스·DB의 배치 (2026-12-24)

구성과 역할별 권한은 기획서 4절에 있다. 여기에는 그렇게 나눈 이유를 적는다. 앱이 역할을 나누는 설정은 만들었다([역할별로 나눠 띄우기](../design/process-roles.md)). 로컬 kind에는 역할별 Pod로 나눠 띄운다. EKS·RDS·VPC 연결은 Terraform과 매니페스트만 있고 AWS에 띄워 보지 않았다([순서와 비용](../../infra/terraform/eks-stack/README.md)). GitOps 실행기는 만들지 않았다. NetworkPolicy 실행기는 시험용 kind에 띄워 봤다([결과](../../experiments/run-kind-network-policy/README.md#결과)).

- **전제**: DefenseLoop에는 사용자 요청이 지나가지 않는다. 인프라를 정하는 것은 트래픽이 아니라 권한 격리, 사건 유실 방지, 정책을 바꾸는 중의 장애 복구, GPU 비용이다.
- **공격받는 앱은 EKS 밖에 둔다**: 미니 스택(Internal ALB + AWS WAF → Juice Shop)을 그대로 쓴다. 일부러 취약하게 만든 앱을 관리 VPC에 두지 않고, 미니 스택 1회차에서 확인한 구성을 다시 만들지 않는다.
- **VPC 연결은 WAF 실행기가 보내는 요청에만 쓴다**: 재검증과, 정책이 켜졌는지 묻는 표지 요청이다. 미니 스택의 ALB 보안 그룹은 미니 스택 EC2에서 온 요청만 받으므로 새로 열어야 한다.
  - 보안 그룹만으로는 WAF 실행기 Pod를 가려낼 수 없다. Pod가 다른 VPC로 보내는 요청은 기본으로 노드의 주소로 나가고(확인, 2026-12-24, [EKS 문서](https://docs.aws.amazon.com/eks/latest/userguide/external-snat.html)), Pod마다 보안 그룹을 주는 기능을 써도 같다. Pod Identity와 함께 쓰려면 `standard` 모드여야 하고, 이 모드에서는 VPC 밖으로 가는 요청에 노드의 보안 그룹이 적용된다(확인, 2026-12-28, [EKS 문서](https://docs.aws.amazon.com/eks/latest/userguide/security-groups-for-pods.html)). ALB는 노드에서 온 것까지만 가리고, 어느 Pod가 보낼 수 있는지는 NetworkPolicy와 ClusterNetworkPolicy로 막는다.
  - VPC 피어링으로 잇는다(2026-12-28). VPC가 둘뿐이고 만드는 요금이 없다(확인, 2026-12-24, [VPC 문서](https://docs.aws.amazon.com/vpc/latest/peering/what-is-vpc-peering.html)). Transit Gateway는 연결마다 시간당 요금이 나온다(확인, 2026-12-28, [문서](https://docs.aws.amazon.com/vpc/latest/tgw/what-is-transit-gateway.html)).
  - ALB는 EKS 노드에 붙인 보안 그룹에서 온 요청만 받는다(2026-12-28). 이 그룹은 규칙이 없는 표지이고 `mgmt-base`에 둔다. EKS가 만드는 보안 그룹은 클러스터를 다시 만들면 바뀐다. 서브넷 주소로 열면 그 서브넷에 있는 것이 모두 들어온다.
- **콘솔은 `kubectl port-forward`로 연다(2026-12-28)**: 쓰는 사람이 한 명이라 로드밸런서와 인증서를 두지 않는다. API 서버는 이 PC의 공인 IP(/32)와 VPC 안에서만 열린다.
- **노드 사이의 암호화는 EC2에 맡긴다(2026-12-28)**: 에이전트와 Model Gateway 사이는 HTTP다. EC2는 양쪽이 지원하는 유형이면 같은 VPC의 인스턴스 사이 트래픽을 저절로 암호화한다(확인, 2026-12-28, [EC2 문서](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/data-protection.html)). CPU 노드로 고른 `c5a.large`(2-1)와 `g6.xlarge`, `g5.xlarge`가 모두 지원한다(확인, 2026-12-28 EC2 API 조회와 [유형 사양](https://docs.aws.amazon.com/ec2/latest/instancetypes/co.html)). 앞의 EC2 문서에 있는 유형 목록에는 C5a가 없어 AWS 문서끼리 어긋난다. 로드밸런서 같은 네트워크 장치를 지나는 트래픽은 해당하지 않는데, 이 구간은 ClusterIP Service라 지나지 않는다. 그래서 TLS 인증서를 따로 관리하지 않는다. CPU 노드의 유형을 바꿀 때는 지원하는지 먼저 본다. t3 계열은 지원하지 않는다.
- **앱 이미지는 GHCR에 공개로 둔다(2026-12-28)**: 코드가 공개라 이미지에도 숨길 것이 없고, 공개 패키지는 요금이 없다(확인, [GitHub 문서](https://docs.github.com/en/billing/concepts/product-billing/github-packages)). ECR을 쓰면 지울 것이 하나 는다. 매니페스트에는 digest를 적는다.
- **스택끼리는 상태 파일의 출력을 읽는다(2026-12-28)**: 상태가 모두 한 PC에 있다. 값을 손으로 옮겨 적지 않는다. 만들 때는 `mini-stack`, `mgmt-base`, `eks-stack` 순이고 지울 때는 반대다.
- **같은 이미지를 역할별로 따로 띄운다**: control-plane, 로그 수집기, 실행기들은 코드를 여러 서비스로 쪼개지 않고 설정(프로필)만 바꿔 띄운다. Pod Identity는 서비스 계정 하나에 역할 하나라(확인, [EKS 문서](https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html)), 한 프로세스로 띄우면 콘솔 API까지 Web ACL을 바꾸는 권한을 갖는다. 서비스를 쪼개면 사건 전이와 작업 완료를 한 트랜잭션에 묶은 구조(4-4)를 다시 만들어야 한다.
- **취약점 수집은 네 번째 역할로 둔다(2026-12-24)**: KEV·EPSS·CVE List·NVD를 받으려면 인터넷에 나가야 한다. 로그 수집기에 합치면 WAF 로그를 읽는 권한을 가진 Pod에, control-plane에 두면 승인을 받는 Pod에 인터넷을 열게 된다. S1 루프에는 필요 없어 로컬 기본 구성에는 띄우지 않는다.
- **실행기는 노드마다 하나씩 두 개를 띄운다**: 노드가 갑자기 끊기면 Kubernetes는 그것을 알아챈 뒤 기본으로 5분(`tolerationSeconds=300`)을 기다렸다가 Pod를 옮긴다(확인, 2026-12-24, [Kubernetes 문서](https://kubernetes.io/docs/concepts/scheduling-eviction/taint-and-toleration/)). 작업 큐는 lease 30초가 지나면 다른 워커가 이어받으므로, 다른 노드에 이미 떠 있는 실행기가 있어야 5분을 기다리지 않는다. 두 Pod가 서로 다른 노드에 놓이도록 배치 규칙을 건다.
  - 끊긴 노드의 Pod는 계속 돌 수 있다(같은 문서). 그래서 앞 실행기와 이어받은 실행기가 함께 움직이는 때가 생긴다. 막는 범위는 [작업 복구](../design/job-recovery.md)대로다.
    - DB: 사건을 옮기거나 정책을 쓰기 직전의 트랜잭션은 lease가 그대로일 때만 커밋된다(펜싱). lease를 잃은 앞 실행기는 여기서 멈춘다.
    - WAF: 펜싱을 확인한 뒤 늦게 도착한 쓰기는 DB가 막지 못한다. 적용에서는 그사이 이어받은 쪽이 정책을 썼으면 `LockToken`이 거절하고, 아무도 쓰지 않았으면 늦은 쓰기가 성공한다. 되돌리기는 쓸 때 정책을 새로 읽으므로 대개 해시로 가린다. 이어받은 쪽은 정책을 쓰기 전에 의도 기록의 해시와 지금 정책을 대조한다.
    - 남는 위험: 이미 사람에게 넘기거나 규칙을 다시 정하기로 한 뒤에 늦은 쓰기가 반영될 수 있다. 늦은 되돌리기는 그사이 다른 사건이 똑같은 사양을 적용했으면 그것을 되돌릴 수 있다. 재검증 요청은 두 번 나갈 수 있다. 끊긴 쪽이 사건 행과 작업 행을 잠근 채였으면 DB가 그 연결을 닫아야 이어받는다. kind에서 120초를 기다려도 이어받지 못해([장애 복구 시험](../../experiments/run-kind-failover/README.md#커밋하는-중에-통신만-끊기면-이어받지-못한다)) DB와 JDBC의 시간 제한을 기본 구성에 넣었다([TS-007](../troubleshooting/TS-007-db-cut-leaves-lock-and-stuck-worker.md)).
  - control-plane은 로그인 세션을 메모리에 두어 하나만 띄운다. 로그 수집기도 하나다. 이 둘이 있던 노드가 죽으면 다른 노드로 옮겨질 때까지 콘솔과 사건 생성이 멈춘다. 로그 수집기는 어디까지 읽었는지 DB에 남기므로 다시 뜨면 그 자리부터 읽는다. 통신 시험은 멈춘 동안의 것을 되살릴 수 없고, 다시 뜬 뒤의 상태부터 본다.
- **정책을 누가 관리하는가**: 한 정책을 두 곳에서 고치면 한쪽이 다른 쪽의 변경을 되돌린다.
  - WAF 규칙: 이미 나뉘어 있다. Terraform은 Web ACL을 만들 때만 규칙을 정하고, 그 뒤에는 [`waf.tf`](../../infra/terraform/mini-stack/waf.tf)의 `ignore_changes = [rule]` 때문에 WAF 실행기가 바꾼 규칙을 건드리지 않는다. 변수 `block_content_rules`를 바꾸면 Web ACL을 새로 만든다.
  - NetworkPolicy: ClusterNetworkPolicy와 기본 차단 정책은 초기 구성(Terraform이나 Git)이 관리하고, 대응으로 바꾸는 네임스페이스 정책은 NetworkPolicy 실행기가 관리한다. 실행기가 바꾸는 정책은 Argo CD가 관리하는 Git에 넣지 않는다. 넣고 자동 복구(self-heal)를 켜면 Argo CD가 대응을 Git의 내용으로 되돌릴 수 있다(확인, 2026-12-24, [Argo CD 문서](https://argo-cd.readthedocs.io/en/stable/user-guide/auto_sync/)).
- **DB는 클러스터 밖의 RDS에 둔다**: 이유는 벡터 검색이 아니다. 되돌릴 원본 정책, 승인 기록, 감사 로그, 작업 큐가 클러스터와 함께 사라지면 안 되기 때문이다. VPC와 RDS는 EKS와 Terraform 상태를 나눠, EKS를 지우는 `destroy`가 DB를 지우지 못하게 한다. 이렇게 나누면 EKS만 지웠다가 다시 만들 수도 있다.
  - DB에 기록이 남아도 다시 만든 클러스터에서 이어 갈 수 있는 것은 클러스터 밖에 있는 Web ACL의 대응뿐이다. NetworkPolicy 실행기가 바꾼 정책은 클러스터와 함께 사라지므로, 다시 만든 클러스터에서는 DB의 기록과 맞추지 않는다(2026-12-25). 새 클러스터의 정책은 초기 구성이 기준이고, 옛 정책의 `uid`가 달라 진행 중이던 대응은 사람에게 간다([네트워크 정책 대응](../design/network-policy-response.md#스냅샷과-충돌)).

### 2-10. 넣지 않은 인프라 (2026-12-24)

| 항목 | 판단 | 이유 |
|---|---|---|
| Multi-AZ | 제외 | 48시간 동안 쓰는 실험 환경이다. RDS는 단일 AZ이고 NAT Gateway는 1개라, 다루는 장애는 노드까지다. AZ 장애는 범위 밖이다 |
| Kafka·SQS | 제외 | 상태 전이, 작업, 감사 기록을 한 DB 트랜잭션에 묶는다(4-4). 큐를 밖에 두면 이 묶음이 깨진다. 처리량 때문에 필요하다는 측정도 없다 |
| KServe·Istio | 제외 | GPU 한 장에 모델 하나라 라우팅할 대상이 없다(5-2). 통신 제한은 NetworkPolicy가, 경로 제한은 nginx가 맡는다 |
| 벡터 색인(HNSW) 확인 | 제외 | 문서 조각이 수백 개라 모두 비교한다(5-6) |
| KEDA | 필요해지면 검토 | Pod 수만 늘리고 줄인다. GPU 노드는 켜지 못해 Karpenter 같은 노드 확장이 따로 있어야 한다. GPU 유휴 비용을 재고 나서 다시 본다. 그때까지 부하에 따라 저절로 늘어나는 것은 없고 GPU는 최대 1대다 |
| EKS Auto Mode | 필요해지면 검토 | 2-1의 재검토 조건 |
| ASCP | 필요해지면 검토 | 2-7의 재검토 조건 |
| Argo CD | S2에서만 | S2를 하지 않으면 넣지 않는다. kind에서 통과하면 EKS 회차에도 올린다(2-5) |

---

## 3. 보안 통제

### 3-1. WAF: AWS WAF를 Internal ALB에 연결

- **이유**
  - 기술: executor가 다룰 API 계약이 문서로 명확하다. 이 계약 자체가 멱등성·동시성·롤백 설계의 재료다.
    - `UpdateWebACL`은 변경 가능한 설정 전체를 교체한다(확인).
    - `LockToken` 낙관적 잠금. 다른 변경이 끼어들면 `WAFOptimisticLockException`(확인).
    - 변경 전파는 수 초~수 분(확인).
    - Count 모드로 운영 트래픽을 먼저 관측하라고 권장한다(확인).
  - 호출 방법: AWS SDK는 서명과 자격 증명에만 쓰고 `GetWebACL`·`UpdateWebACL`은 JSON 그대로 주고받는다. WAFV2 클라이언트는 자기가 모르는 필드를 버려, 설정 전체를 교체할 때 그 설정이 지워진다(ADR-004).
  - 관리형 규칙 그룹은 버전을 고정한다. 고정하지 않으면 AWS가 기본 버전을 옮길 때 승인한 정책의 규칙이 바뀐다. 고정한 버전도 만료되고, 만료된 뒤에는 AWS가 기본 버전으로 옮기고 다른 변경을 거절하므로 회차 전에 확인한다.
  - Internal ALB 연결: WAF FAQ에 리전 리소스(ALB 등)에서 "internet-facing resources as well as internal resources"를 보호할 수 있다고 적혀 있다(확인). 2026-12-23 미니 스택 회차에서 Internal ALB에 Web ACL을 연결해 로그와 차단을 확인했다(실측, [기록](../../experiments/probe-aws-waf-request-set/README.md)).
- **비용(확인)**
  - 2027-01-31 사용분까지: Web ACL 5 USD/월 + 룰당 1 USD/월 + 100만 요청당 0.60 USD.
  - 2027-02-01 사용분부터 요금 체계 변경: 보호 리소스당 0.01 USD/시간 + 100만 요청당 0.60 USD. Web ACL·룰 요금 폐지. 프로젝트 기간이 이 날짜를 걸치므로 비용 보고를 두 기간으로 나눈다.
  - 예시(Web ACL 1, 룰 10, 관리형 그룹 1, 요청 100만): 현재 16.60 → 변경 후 7.90 USD/월(계산).
- **선택하지 않은 대안**
  - Coraza + OWASP CRS: 라이선스 비용 0이고 내부망 설명에 유리하다. 그러나 "관리형 WAF 정책을 안전하게 자동 변경"한다는 S1의 중심 서사가 약해진다. 같은 정책을 Coraza로 내보내는 이식성 실험은 선택 과제로 남긴다.
    - 로컬 개발에는 Coraza를 쓴다(아래 "로컬 WAF" 행). 정책은 ConfigMap 하나에 두고, 바뀌면 Pod 안의 스크립트가 재로드한다. 정책을 바꾸는 권한이 그 ConfigMap의 조회·수정으로 끝나고, `resourceVersion`으로 AWS `LockToken`과 같은 충돌 처리를 로컬에서 시험할 수 있다. Deployment 재시작은 이미지까지 바꿀 수 있는 권한이 필요하고, Caddy 관리 API는 Pod가 재시작하면 정책이 사라지며, Argo CD는 S2를 할 때만 넣으므로(2-5) 고르지 않았다. 동작은 `docs/design/waf-adapter.md`에 있다.
  - ModSecurity: Trustwave 상용 지원이 2024-07-01에 끝났고 프로젝트는 OWASP로 이관돼 릴리스가 계속된다(확인). "EOL"이라고 단정하면 틀린다. 신규 도입 대상으로는 Coraza보다 이점이 없다.
- **주의**: AWS 모범사례 가이드는 사설 ALB에 WAF를 붙이는 구성을 "비용 대비 흔치 않다"고 한다. 이 프로젝트는 내부 위협 시나리오를 재현하려고 의도적으로 붙인다. 이 긴장을 ADR에 적는다.

### 3-2. NetworkPolicy 엔진: Amazon VPC CNI + ClusterNetworkPolicy

- **이유**: 추가 컴포넌트가 없다. 관리자 정책(Admin tier)으로 "꼭 지킬 통신은 Admin Accept, 꼭 막을 통신은 Admin Deny, 나머지만 executor가 만드는 네임스페이스 정책"이라는 3계층을 만들 수 있다. 네임스페이스 정책은 Admin의 Deny/Accept를 뒤집지 못한다(확인). "executor도 열 수 없는 경계"를 네트워크 수준에서 보여 준다.
  - S3에서 고칠 통신은 Admin 정책으로 고정하지 않는다(2026-12-25). 고정하면 위반도, 되돌릴 일도 생기지 않는다(기획서 6절 S3).
- **선택하지 않은 대안**
  - Cilium(VPC CNI chaining): L7 정책과 Hubble 가시성이 매력이지만 chaining 모드에서는 L7 정책과 IPsec이 제한된다(확인, Cilium 문서).
  - Calico: VPC CNI의 정책 기능과 충돌한다고 문서에 적혀 있다. 둘 중 하나만 써야 한다.
- **주의(확인)**: VPC CNI v1.21.1 이상 사용(문서 간 표기 차이로 높은 쪽 선택). EC2 Linux 노드만 지원, Pod 이름 접두사 공유 문제, 서드파티 정책 엔진과 동시 사용 금지.
- **strict 모드**: 표준 모드에서는 새 Pod가 정책이 걸리기 전까지 모든 통신이 열린 채로 뜬다. strict 모드는 모두 막힌 채로 뜬다. 대신 CoreDNS를 포함해 Pod가 닿아야 하는 곳마다 정책이 있어야 한다(확인, 2026-12-24, [EKS 문서](https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy-configure.html)). 표준 모드로 정했다(2026-12-28). strict 모드는 CoreDNS와 EBS 드라이버처럼 AWS가 관리하는 것에도 정책을 직접 써야 해서, 48시간 회차의 첫머리에서 막힐 위험이 크다. 대신 새 Pod가 뜬 직후 잠깐은 통신이 열려 있을 수 있다.
- **Admin 정책은 `priority`를 나눠 쓴다(2026-12-28)**: EKS에서는 번호가 작은 정책이 이기고, 번호가 같으면 Deny가 이긴다(확인, 소스와 시험 코드를 읽음, [aws-network-policy-agent v1.6.0](https://github.com/aws/aws-network-policy-agent/blob/v1.6.0/test/integration/clusternetworkpolicy/rules_preceedence_test.go)). kind에서 쓴 정책처럼 "몇 곳 허용, 나머지 차단"을 한 정책에 적으면 허용한 곳까지 막힌다. 그래서 에이전트의 경계를 번호가 다른 정책 둘로 나눴다([매니페스트](../../deploy/overlays/aws/cluster/cluster-network-policies.yaml)). EKS에서는 아직 보지 않았다.
- **kind에서의 차이**: EKS의 ClusterNetworkPolicy는 `networking.k8s.aws/v1alpha1`이다(확인, 2026-12-24, [EKS 문서](https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy.html)). kind에는 Kubernetes SIG의 [kube-network-policies](https://github.com/kubernetes-sigs/kube-network-policies)를 따로 설치해야 하고, 그쪽 CRD는 `policy.networking.k8s.io` 그룹이다(확인, 2026-12-24). 같은 매니페스트를 두 곳에 그대로 쓸 수 없고, kind에서 통과해도 EKS에서 다시 봐야 한다. kind에 v1.2.0을 넣어 보니 네임스페이스 정책을 다 열어도 Admin tier의 Deny가 막았다(실측, 2026-12-25, [원자료](../../experiments/run-kind-isolation/README.md)). kind의 기본 CNI(kindnet)도 네임스페이스 정책을 따로 집행해서, Admin의 Accept가 네임스페이스 정책의 차단을 이기는지는 아직 모른다.
- **한계**: Pod는 노드의 커널을 함께 쓴다. 이 정책들은 네트워크 경로를 막을 뿐, 컨테이너를 벗어난 공격까지 막지는 못한다. NetworkPolicy는 L4(포트) 단위다. HTTP 경로 제한은 할 수 없으므로 경로 제한은 프록시가 맡는다(5-2 참고).

### 3-3. Kubernetes 가드레일: ValidatingAdmissionPolicy

- **이유**: Kubernetes 1.30부터 stable이고 별도 컨트롤러가 없다(확인). S3 실행기가 고치는 NetworkPolicy에 "허용 네임스페이스 밖이나 들어오는 규칙 말고는 변경 금지" 같은 가드레일을 클러스터 쪽에 한 겹 더 둔다. 규칙은 만들었고([매니페스트](../../deploy/base/network-policy-executor/permissions.yaml)) 시험용 kind에서 시험한 요청 가운데 거절해야 할 것을 모두 거절했다([결과](../../experiments/run-kind-network-policy/README.md#결과)). 적용 전에는 서버 측 dry-run으로 같은 정책을 미리 평가한다(Kubernetes 1.37에서 dry-run 요청에도 VAP가 평가되는 것을 확인).
- **선택하지 않은 대안**: Kyverno(CNCF Graduated)는 `kyverno test`로 오프라인 시험이 쉽고 mutate·generate 기능이 많다. 이 프로젝트 가드레일에는 기능이 과하고 컨트롤러 운영이 추가된다. Gatekeeper도 같은 이유로 대안에 둔다.
- **재검토 조건**: 가드레일 규칙이 CEL로 표현하기 어려워지거나 클러스터 밖에서 정책 단위 테스트가 많이 필요해지면 Kyverno로 옮긴다.

---

## 4. 애플리케이션

### 4-1. Control plane: Spring Boot

- **이유**
  - 안전: LLM을 다루는 Python 에이전트와 결정적 검증기·실행기를 다른 프로세스·언어에 둔다. "LLM 출력은 신뢰하지 않는 입력"이라는 경계를 구조로 보여 준다.
  - 기술: Spring Modulith의 이벤트 발행 기록(outbox)을 쓸 수 있다.
- **선택하지 않은 대안**: FastAPI는 언어를 통일할 수 있지만 control plane과 에이전트가 같은 런타임에 섞이기 쉽다. NestJS는 세 번째 언어만 늘어난다.
- **에이전트의 HTTP 서버**: Starlette + Uvicorn. 엔드포인트가 하나이고 형식은 `contracts/`에서 만든 타입으로 검사하므로, 경로와 요청·응답만 있으면 된다. FastAPI는 Starlette 위에 자체 스키마와 문서 생성을 더한 것이라 여기서 쓰지 않는 기능이 딸려 온다. Python 표준 `http.server`는 공식 문서가 운영에 권하지 않는다.

### 4-2. 콘솔: Next.js 정적 export(`output: 'export'`)

- **이유(안전)**: React Server Components의 비인증 RCE(CVE-2025-55182, CVSS 10.0)가 있었다. React 공지에 따르면 서버를 쓰지 않는 React 앱은 영향이 없다. 보안 플랫폼 콘솔이 또 하나의 공격면이 되지 않도록 서버 런타임을 두지 않는다. 권한 판단은 전부 Spring이 한다.
- **선택하지 않은 대안**: React + Vite SPA는 기능상 동등하다. 기획서 변경을 최소로 하려고 Next.js를 유지한다.

### 4-3. 실시간 전송: SSE

- **이유**: 필요한 것은 서버→브라우저 단방향 상태 스트림이다. 승인 같은 명령은 REST POST로 분리한다. WebSocket은 양방향이 필요 없고 인증·재연결 코드만 늘어난다.
- **주의(확인)**: ALB 유휴 타임아웃 기본 60초라 그보다 짧은 heartbeat가 필요하다.
- **재연결 위치(2026-12-21 변경)**: 재연결 시 브라우저가 보내는 `Last-Event-ID`로 이어 보낼 위치는 `audit_log`의 (트랜잭션 ID, 행 ID)로 정한다. 처음엔 outbox 이벤트 ID를 쓰려 했다. 그러나 Spring Modulith 2.2.0의 발행 기록(`event_publication`)은 리스너마다 행이 생기고 ID가 무작위 UUID이며, 완료된 기록은 설정에 따라 지워져 이어 읽을 순서가 없다(2026-12-21 jar 확인). outbox는 4-4의 용도(상태 변경과 이벤트 발행을 한 트랜잭션에 묶기)로 남는다. 읽는 규칙은 [docs/design/incident-events.md](../design/incident-events.md).

### 4-4. 워크플로: PostgreSQL 상태 테이블 + `FOR UPDATE SKIP LOCKED` + Spring Modulith outbox

- **이유**
  - 기술: 상태 전이(`UPDATE … WHERE state = :expected`), job 청구, 감사 기록, 이벤트 발행을 한 DB 트랜잭션에 묶는다. 분산 트랜잭션이 없다.
  - 비용: 이미 쓰는 PostgreSQL 외 추가 0.
  - **주기 수집(2026-12-23 변경)**: db-scheduler를 타이머로 쓰려던 것을 넣지 않았다. 수집 실행 기록과 근거를 마지막으로 확인한 시각이 DB에 있어, 10분마다 받을 때가 됐는지 보는 스레드 하나로 충분하다. 규칙은 [docs/design/vulnerability-collector.md](../design/vulnerability-collector.md).
  - **WAF 전파 확인 같은 지연 실행(2026-12-22 변경)**: db-scheduler 대신 `job` 테이블에 실행 시각(`run_after`)을 둔다. 처음엔 db-scheduler로 다음 확인 작업을 예약하려 했다. 그러면 기다리는 작업은 db-scheduler 테이블에, 실행할 작업은 `job`에 나뉘고 확인할 때마다 둘을 거친다. 열 하나와 청구 조건 하나면 지금 작업을 끝내는 일, 사건 전이, 다음 작업 등록이 한 트랜잭션에 들어간다. 읽는 규칙은 [docs/design/job-queue.md](../design/job-queue.md).
- **선택하지 않은 대안**
  - Temporal: 사람 승인 대기·타이머·재시도가 1급 기능이라 요구사항에는 가장 잘 맞는다. 그러나 self-host는 서버 여러 개와 별도 저장소를 운영해야 하고, Cloud는 외부 SaaS라 내부망 지향과 충돌한다.
  - Step Functions: 이 규모에서 비용은 거의 0이지만(4,000 전이 무료, 확인) 워크플로가 AWS에 묶이고 승인·감사 데이터가 앱 DB와 나뉜다.
  - Kafka/MSK: MSK Serverless만 서울 0.92 USD/시간, 월 671.60 USD(계산). 처리량 요구가 없다.
  - SQS: 작업이 DB 밖에 있으면 상태 전이와 작업 등록을 한 트랜잭션에 묶을 수 없다.
- **장애 복구 설계(SKIP LOCKED만으로는 부족)**: `SKIP LOCKED`는 청구 경합만 줄인다. 외부 호출과 전파 대기 때문에 청구를 바로 커밋하므로, 그 뒤 워커가 죽으면 작업이 `RUNNING`으로 남는다. 그래서 lease(`lease_expires_at`), heartbeat(소유자·시도 번호 조건부 연장), 만료 작업 재청구(`attempt` 증가, fencing), 외부 호출 전 의도 기록과 재수행 전 실제 상태 대조(reconcile)를 직접 구현한다. 상세는 기획서 10절. 이 부분이 Temporal이 기본 제공하는 기능을 직접 만드는 비용이며, 범위가 커지면 Temporal 재검토 근거가 된다.
- **재검토 조건**: job 처리 지연 p95나 워커 경합이 목표를 넘으면 큐 분리를 검토한다. 워크플로 단계와 보상 트랜잭션이 크게 늘면 Temporal을 검토한다.

### 4-5. 결정적 검증기: Java 코드 + JSON Schema + 표 기반 테스트

- **이유**: 검증 항목이 10개 안팎이다(근거 ID 실재, 허용 템플릿, 대상 리소스 소유, 권한 범위, 변경 크기 상한). 변경 크기 상한은 바꿀 내용을 control-plane이 정하는 단계에서 본다(`docs/design/rule-planning.md`). 형식은 JSON Schema로 먼저 거르고 의미는 코드로 검증하면 거부 사유를 테스트에서 정확히 단언할 수 있다. OWASP Excessive Agency의 "허용 여부는 LLM이 아니라 로직이 판정" 원칙과 같다.
- **선택하지 않은 대안**: OPA/Rego는 정책과 코드를 나누는 이점이 있지만 정책 작성자가 개발자 본인 한 명이라 그 이점이 실현되지 않고 언어가 하나 더 는다. Cedar는 "누가 무엇을 승인할 수 있는가"(승인자 권한)에만 떼어 쓰는 선택지로 둔다.
- **재검토 조건**: 규칙이 30개를 넘거나 두 서비스 이상이 같은 정책을 공유하면 OPA로 옮긴다.

### 4-6. WAF 로그 수집: control-plane 모듈

- **결정**: Coraza 감사 로그와 AWS WAF 로그를 control-plane의 `waflog` 모듈이 같은 내부 이벤트로 정규화해 저장한다. 이 모듈은 EKS에서 control-plane과 같은 이미지를 로그 수집기 역할로 따로 띄워 돌린다(2-9). 분석 에이전트는 control-plane이 고른 필드만 받는다. 필드 대응과 처리 규칙은 `docs/design/waf-log-ingest.md`에 있다.
- **이유**
  - 안전: WAF 로그의 경로·쿼리·헤더는 공격자가 쓴 문자열이다. 이 입력을 처음 파싱하고 저장하는 쪽을 LLM 프로세스와 떼어 둔다(4-1의 경계). 클라우드 로그에 넣은 지시문으로 LLM 디버깅 에이전트를 공격한 LogJack(arXiv 2604.15368, 단일 저자 프리프린트)은 8개 모델 가운데 6개에서 원격 코드 실행(`curl | bash` 등)이 성공했다고 보고했다. 입력 쪽 가드레일은 공격 페이로드 32개 가운데 Azure Prompt Shield가 1개, GCP Model Armor가 0개를 잡았고, AWS Bedrock Guardrails는 도구 결과를 검사하지 않아 측정하지 못했다. 에이전트가 AWS 로그 읽기 자격 증명을 갖지 않아도 된다(OWASP LLM01:2025의 최소 권한).
  - 구조: 기획서 4절 구조도(보안 로그 → control plane)와 같다. 3단계의 로그 기준 판정기와 사건 생성이 같은 쪽에 있어 한 트랜잭션에 묶을 수 있다. 주기 수집(KEV/EPSS)도 같은 앱의 모듈로 둔 4-4와도 같다.
- **모델에 주는 요청 값**: 경로와 쿼리, 그리고 본문·헤더에서는 WAF에 걸린 부분만. Coraza는 걸린 조각과 그 조각이 든 인자의 값을, AWS WAF는 걸린 조각만 준다. 규칙마다 280자까지다. Coraza에서 조각만 주지 않는 것은 942100처럼 조각이 `s&1c` 같은 내부 표기여서 그것만으로는 무엇이 걸렸는지 알 수 없는 규칙이 있기 때문이다.
  - 본문은 로그에 남지 않고 헤더는 저장하지 않아, 경로와 쿼리만으로는 본문이나 헤더만 다른 요청을 구분하지 못한다. 평가용 요청 세트 v1의 고정 테스트 위험 요청 105건은 메서드·경로·쿼리로 보면 45가지다([`attack.yaml`](../../waf/requests/eval-v1/test/attack.yaml)에서 센 수).
  - 본문 전체를 남기지 않는 이유: 비밀번호처럼 판단에 필요 없는 값까지 모델 입력과 학습 데이터에 들어간다.
  - 공격자가 쓴 글이 모델에 더 들어가는 것은 맞다. 경로·쿼리와 마찬가지로 입력에서 거르는 데 기대지 않고 허용 템플릿과 결정적 검증기로 막는다(5-7).
  - AWS WAF는 SQL 주입과 XSS 규칙에만 걸린 값을 남긴다. 다른 규칙에 걸린 AWS 요청은 이 값 없이 판단해야 한다.
- **선택하지 않은 대안**
  - 분석 에이전트(Python): 요청 세트 도구와 언어가 같지만 위 두 이유에 어긋난다.
  - 별도 수집 프로세스(Fluent Bit, Vector): 대량 로그에 강하지만 운영할 구성요소가 늘고, 결국 control-plane DB로 넣어야 한다.
  - Coraza의 OCSF 출력: 로컬 쪽 변환을 Coraza에 맡길 수 있다. 그러나 AWS WAF 로그는 OCSF가 아니어서(Security Lake를 거쳐야 OCSF가 된다) 변환기는 어차피 control-plane에 하나 있어야 한다. 또 coraza v3 3.4.0~3.8.1에는 OCSF 형식에서 감사 로그 부분에 H가 있고 K가 없으면 panic하는 결함(GHSA-94qx-v882-xgh3)이 있고, 로컬 이미지의 Coraza가 v3.8.1이다(`caddy build-info`로 확인). 지금 설정은 감사 로그가 커지는 문제 때문에 K를 뺐으므로(`docs/design/waf-log-ingest.md`), OCSF로 바꾸면 이 조건에 걸린다. 결함의 대상이 아닌 JSON 형식을 쓴다.
- **재검토 조건**: 로그 폭주 시험(기획서 13절)의 목표를 주기 조회로 맞추지 못하면 먼저 다시 읽는 양을 줄인다. 그래도 안 되면 구독 필터처럼 로그를 밀어 주는 전달 방식을 검토한다.
  - 폭주 시험(2026-12-24, 이 PC): 초당 200건을 10분 보냈고 유실은 0건이었다. 수집은 처음에 최대 185초 밀렸고, 로그를 묶어 저장하고 밀렸을 때 쉬지 않게 고친 뒤에는 최대 103초였다(한 번씩, [결과](../../experiments/run-log-flood-local/README.md#결과)). 같은 코드를 kind에서 한 번 돌렸을 때도 유실은 0건이었고 최대 109초 밀렸다(2026-12-25, [결과](../../experiments/run-kind-log-flood/README.md)). EKS에서는 아직 하지 않았다.
  - 한 번(30초) 부를 때 다시 읽기를 끝낼 수 있는 양(계산)은 로그가 초당 약 55건씩 계속 들어올 때까지다. 넘으면 쉬지 않고 읽던 자리에서 이어 읽는다([IMP-003](../improvements/IMP-003-keep-reading-when-behind.md)). 초당 200건이 계속 들어오면 한 번 다시 읽는 데 약 124초가 걸린다(계산, [구하는 법](../../experiments/run-log-flood-local/README.md#이제-무엇에-막히는가)). 구조상 로그가 빠지지는 않고 사건이 늦게 생긴다. 55건은 폭주 시험에서 30초를 다 쓴 차례에 읽은 73,262건을, 다시 읽는 20분, 앞 읽기 30초, 쉬는 1분, 이번 읽기 30초를 더한 1,320초로 나눈 값이다. 앱을 켠 지 20분이 넘어 다시 읽는 구간이 다 찼을 때의 값이고, 초당 55건을 직접 보내 본 것은 아니다. 전에는 호출 한도(초당 10회, 페이지 1MiB, 로그 평균 2,119바이트([미니 스택에서 관측으로 보낸 v1 학습 세트 177건](../../experiments/probe-aws-waf-request-set/results-v1/observe/train/raw-logs.jsonl)의 평균))만으로 약 115건이라고 계산했다. 재 보니 한도가 아니라 앱이 로그를 한 줄씩 저장하는 속도에 먼저 막혀 약 30건이었다. 초당 10회는 계정 한도라 WAF 실행기의 재검증도 나눠 쓰므로, 저장을 고친 뒤에는 한 쪽이 초당 5회까지만 부른다. 지금은 이 간격에 막힌다([IMP-002](../improvements/IMP-002-store-logs-in-batches.md)).

### 4-7. 콘솔 로그인: Spring Security 세션 쿠키 + 설정에 둔 계정

- **결정**: 콘솔과 API가 같은 출처이고 서버가 세션을 갖는다. 계정은 설정에 두고(비밀번호는 PBKDF2 해시) 역할은 `SECURITY_OPERATOR`와 `AUDITOR` 둘이다. 규칙은 [docs/design/console-login.md](../design/console-login.md)에 있다.
- **이유**
  - 구조: 콘솔은 정적 파일이고 권한 판단은 Spring이 한다(4-2). RFC 10017(브라우저 앱의 OAuth, 2026-08) 7.1절은 앱과 API가 한 도메인이면 접근 토큰 대신 서버의 쿠키 세션으로 충분한 경우가 많다고 한다.
  - SSE: 브라우저 `EventSource`는 헤더를 넣을 수 없다. 쿠키는 그대로 간다.
  - 규모: 사용자가 한두 명이다. Argo CD 문서도 아주 작은 팀에서 SSO 연동이 과할 때 쓰라고 로컬 사용자를 둔다. 추가 비용과 추가 구성요소가 없다.
- **선택하지 않은 대안**
  - Keycloak 자체 운영: Pod 하나의 기본 메모리가 1,250MB다(공식 사이징 문서. 세션 1만 개 캐시 포함). RAM 16GB인 로컬 PC에서 계정 둘을 위해 쓰기에는 크다.
  - ALB 인증 + Cognito: HTTPS 리스너가 있어야 한다. 로컬에는 ALB가 없어 로그인을 두 벌 만들어야 한다.
  - 토큰을 브라우저에 두는 방식(JWT): 스크립트가 읽을 수 있는 곳에 토큰이 놓이고, `EventSource`에 실을 수 없다.
  - 패스키: 비밀번호보다 낫지만 IP 주소에서는 등록할 수 없다(`127.0.0.1`에서 실패 확인). 콘솔에 도메인과 HTTPS를 붙이면 더할 수 있다.
- **주의(확인)**: 쿠키는 포트를 구분하지 않아(RFC 6265bis 8.5절) 콘솔을 실습 앱과 같은 `localhost`에서 열면 세션 쿠키가 실습 앱에도 간다. `console.localhost`처럼 이름만 나누면 실습 앱이 그 이름으로 옮겨 와 받을 수 있다. 그래서 IP 주소를 나눠 콘솔은 `127.0.0.2`에서만 연다.
- **재검토 조건**: 콘솔을 인터넷에 열거나, 사용자가 늘어 계정을 설정 파일로 관리하기 어려워지면 OIDC로 바꾼다. 세션과 역할 규칙은 그대로 쓸 수 있지만, 쿠키의 `SameSite=Strict`는 바꿔야 한다. 외부 로그인에서 돌아오는 이동에 세션 쿠키가 실리지 않기 때문이다.

---

## 5. AI·ML

### 5-1. 추론 서버: vLLM

- **이유**
  - 측정 가능성: 서버 하나에서 `model` 이름만 바꿔 기본 모델과 LoRA 어댑터를 같은 조건으로 비교할 수 있다(A4 vs A5).
  - 기술: JSON Schema 구조화 출력, TTFT·ITL·큐 시간·KV cache 사용률 Prometheus 메트릭(확인). Qwen3·Qwen3.5 모두 LoRA 지원 표시(확인, 지원 모델 표).
- **선택하지 않은 대안**
  - SGLang: v1.0.0이 나온 지 2주이고 하위 호환이 깨지는 변경이 있다(llm-stack.md). 시간이 남을 때 하는 선택 비교 실험으로 둔다.
  - Hugging Face TGI: README에 maintenance mode라고 명시돼 있다(확인).
  - NVIDIA NIM: 운영에 NVIDIA AI Enterprise 라이선스가 필요하다(llm-stack.md, GPU당 연 4,500 USD 또는 시간당 1 USD).
  - TensorRT-LLM: 엔진 빌드 단계가 늘어나고 일부가 NVIDIA 라이선스다.
  - Ollama/llama.cpp: 로컬 개발용으로만 쓴다. 다중 어댑터 서빙과 운영 메트릭이 약하다.

### 5-2. 서빙 구조: 단일 Deployment + 같은 Pod의 사이드카 프록시

- **결정**
  - vLLM은 Pod 루프백(127.0.0.1)에만 바인딩한다.
  - 같은 Pod의 프록시(nginx)가 두 포트를 연다. 정규화한 경로가 아니라 요청 줄에 적힌 그대로를 허용 목록과 비교한다([ADR-006](../adr/ADR-006-model-gateway-raw-path.md)).
    - 추론 포트: `/v1/chat/completions`, `/v1/models`만 전달하고 인증을 확인한다.
    - 메트릭 포트: `/metrics`만 전달한다.
  - NetworkPolicy는 추론 포트를 분석 에이전트에게만, 메트릭 포트를 Prometheus에게만 연다.
- **이유(안전)**: vLLM `--api-key`는 `/v1` 등만 보호하고 `/invocations`, `/metrics`, `/tokenize` 등은 인증 없이 열린다(확인). NetworkPolicy는 L4라 경로를 막지 못한다. 그래서 경로 제한은 프록시가, 출처 제한은 NetworkPolicy가 나눠 맡는다. vLLM 포트 자체가 Pod 밖에 노출되지 않으므로 Prometheus도 추론 경로를 호출할 수 없다.
- **선택하지 않은 대안**
  - 별도 Gateway Deployment: 이 구성도 가능하지만 vLLM 포트를 Pod 밖에 열어야 한다.
  - Envoy: 경로 제한은 같은 수준으로 된다. API 키 필터(`api_key_auth`)가 v1.40.2에서 아직 안정된 기능이 아니고 키를 설정 파일에 적어야 해서 고르지 않았다(확인, 2026-12-23 v1.40.2의 시작 로그와 proto).
  - LiteLLM proxy: 백엔드가 하나라 라우팅 이점이 없다.
  - KEDA: vLLM의 대기열을 보고 Pod를 0까지 줄일 수 있다. 하지만 바꾸는 것은 Deployment의 Pod 수이고 노드가 아니다(확인, 2026-12-24, [EKS 문서](https://docs.aws.amazon.com/eks/latest/userguide/ml-inference-autoscaling-hpa-keda.html)). GPU 요금은 노드에 붙으므로 MNG를 0으로 내리는 것을 대신하지 못한다.
  - KServe, llm-d, vLLM production-stack: GPU 1장에 모델 1개면 라우팅·오토스케일 대상이 없다. llm-d 공개 벤치마크도 다중 GPU 기준이다(llm-stack.md).
- **재검토 조건**: 모델이 2개 이상 상시 서빙되거나 GPU가 2장 이상이 되면 KServe를 검토한다.

### 5-3. 기준 모델: Qwen3-4B-Instruct-2507

- **이유**
  - 기술: Apache-2.0, non-thinking 전용이라 짧은 JSON 출력에 맞다. 표준 Transformer 구조라 LoRA 학습·서빙 자료가 가장 많다(확인).
  - 비용: 24GB GPU 한 장에 bf16 그대로 들어간다(계산).
- **비교 대안**
  - Qwen3.5-4B(Apache-2.0): 최신이지만 thinking이 기본이고 비전 인코더가 포함된다. vLLM LoRA는 지원하지만(확인), Unsloth 가이드가 QLoRA를 권장하지 않고 `transformers v5`가 필수다(확인). bf16 LoRA로만 비교한다.
  - Gemma 4 E4B: Apache-2.0으로 바뀌었다(확인).
  - Foundation-Sec-8B-Instruct: 보안 도메인 모델. 튜닝 없이 한 번 측정하는 기준선으로만 쓴다. Llama 3.1 파생이라 재배포 시 "Built with Llama" 표시 등 조건이 붙는다(llm-stack.md).
- **제외**: EXAONE 4.0(비상업 라이선스), HyperCLOVA X SEED 14B(배포 모델 이름 조건, 24GB에 bf16으로 안 들어감), Llama 3.1을 베이스로 직접 튜닝(라이선스 조건).
- **재검토 조건**: A4 기준선이 목표에 크게 못 미치면 9B급(24GB에서 bf16 LoRA 여유가 거의 없음, 예측)이나 비교 대안 중 상위 모델로 바꾼다.

### 5-4. 파인튜닝: HF Transformers + PEFT + TRL, bf16 LoRA 기본 + QLoRA 비교

- **이유**
  - 기술: 표준 경로다. 결과 어댑터가 vLLM `--lora-modules`에 그대로 들어간다.
  - 성능·메모리: Unsloth 가이드 기준 Qwen3.5-4B bf16 LoRA는 10GB다(확인, Unsloth 환경 수치). 24GB GPU라면 4B는 4비트 양자화 없이 학습할 수 있는 크기다. 순수 PEFT로 Qwen3-4B를 학습하니(batch 1, 최대 5,501토큰, r 16) PyTorch 할당은 최대 11.03GB, GPU 전체는 12.38GB였다([실측](../../experiments/run-lora-gpu/README.md#결과)).
  - 버전 고정: Windows(개인 PC)와 Linux(GPU 서버)를 `training/uv.lock` 하나로 고정한다. 학습 설정을 고른 이유는 [실험 문서](../../experiments/run-lora-gpu/README.md)에 있다.
  - 학습과 서빙 조건 일치: QLoRA는 4비트 베이스에서 학습하고 서빙은 bf16 베이스에서 한다. bf16 LoRA는 이 차이가 없다.
- **선택하지 않은 대안**
  - QLoRA 고정: 메모리 이득이 4B에서는 필수가 아니고, Qwen3.5 계열에는 권장되지 않는다. 메모리·성능 비교군으로만 둔다.
  - Unsloth: 속도 이점이 있어 비교군에 둔다. 코어만 쓰고 AGPL인 Studio UI는 쓰지 않는다.
  - torchtune: 유지보수 종료(llm-stack.md).

### 5-5. 구조화 출력: vLLM JSON Schema 강제 + Pydantic + 결정적 검증

- **이유**: 형식은 디코딩 단계에서 강제하고, 의미는 Java 검증기가 다시 본다.
- **선택하지 않은 대안**: Instructor의 자동 재시도는 쓰지 않는다. 재시도가 첫 응답 실패율을 가려서 "잘못된 출력 비율"이라는 핵심 지표를 측정할 수 없게 된다. 구 파라미터 `guided_json`은 vLLM v0.12.0에서 제거됐다(확인).

### 5-6. 임베딩·검색: bge-m3(TEI) + pgvector + PostgreSQL FTS + RRF

- **이유**
  - bge-m3: MIT, 입력 8,192 토큰, 한·영 다국어, dense·sparse 동시 출력(llm-stack.md).
  - TEI로 생성 모델과 분리해 서빙한다. 생성 모델 장애가 검색까지 멈추지 않는다. EKS에서는 GPU 노드에 따로 띄우고 CPU로 계산한다(2026-12-28). 에이전트는 vLLM이 떠 있을 때만 일하므로 GPU 노드가 꺼져 있을 때 검색만 되는 것은 쓸 데가 없고, CPU 노드를 그만큼 키우지 않아도 된다. 로컬에서는 같은 OpenAI 호환 API를 주는 Ollama의 `bge-m3`를 쓴다. 색인할 때와 모델 이름이 다르면 검색을 거절한다.
  - pgvector: 문서 조각이 수백 개라 별도 저장소도, 벡터 색인(HNSW)도 필요 없다. 모두 비교한다([근거 문서 검색](../design/evidence-search.md)). RAG 근거와 감사 기록을 같은 DB·같은 ID 체계로 묶는다.
  - 비용: 기존 DB 외 추가 0.
- **선택하지 않은 대안**
  - multilingual-e5: 입력 512 토큰에서 잘린다.
  - OpenSearch Serverless: 서울 OCU당 0.293 USD/시간, 1개 상시면 월 213.89 USD(계산).
  - Qdrant: 필터·멀티 벡터가 많아지면 전환 후보.
  - 리랭커: 처음에는 넣지 않는다. 검색 평가(recall@k)가 부족할 때 bge-reranker-v2-m3를 추가한다.
- **한국어 낱말 검색**: PostgreSQL 기본 FTS로는 조사가 붙은 한국어 낱말을 찾지 못한다(확인, PostgreSQL 17.11). 한국어 설정이 없고, `simple`은 조사가 붙은 낱말을 통째로 넣어 "규칙은"을 "규칙"으로 찾을 수 없다. 그래서 agent가 한글을 두 글자씩 나눠 `tsvector`에 넣고, 드문 낱말이 맞을수록 앞에 둔다. `pg_trgm`과 견준 수치는 [실험 기록](../../experiments/probe-evidence-search/README.md)에 있다.
- **주의**: RDS의 pgvector는 0.8.6이다(확인). 나중에 HNSW를 만들면 iterative scan을 직접 켜야 한다.
- **재검토 조건**: 검색 p95 목표 초과, HNSW 빌드 메모리 압박, 필터 결합 recall 미달 중 하나가 실측되면 전환을 검토한다.

### 5-7. 평가: 자체 golden set + pytest, promptfoo

- **이유**: 근거 평가를 세 지표로 나눈다. (1) 근거 ID 유효성: 인용 ID가 검색 결과 안에 있는지(결정적). (2) 근거 해석 정확도: 모델이 근거별 핵심 판단을 구조화 필드로 내고 golden set 정답 필드와 비교(결정적), 자유 서술은 표본을 사람이 검토. (3) 대응 추천 정확도: 템플릿 ID와 `MANUAL_REQUIRED` 판단을 정답과 비교(파라미터는 모델이 고르지 않는다). ID 검사만으로는 실제 근거를 잘못 해석한 경우를 잡지 못하기 때문이다. LLM judge는 주 지표로 쓰지 않는다. 내부망 모드에서는 judge도 같은 소형 모델이라 편향을 통제할 수 없다. promptfoo로 프롬프트 회귀와 프롬프트 인젝션 시험을 자동화한다.
- **보조**: garak은 1회 스캔용. CTIBench는 CC BY-NC-SA라 학습에 섞지 않고 일반 보안 지식이 망가지지 않았는지 보는 평가 전용으로 쓴다.
- **제외**: 공격 능력 벤치마크. 이 프로젝트는 방어 분석만 다룬다.
- **가드 모델(Llama Guard, Qwen3Guard, NeMo Guardrails)을 넣지 않는 이유**: 유해 콘텐츠 분류기라서 "로그에 심긴 지시문이 잘못된 대응을 유도하는" 위협과 대상이 다르다. 그 위협은 허용 템플릿 + 결정적 검증기가 막는다.
- **주의**: OpenAI가 2026-03 promptfoo 인수를 발표했다(llm-stack.md). 현재 MIT이므로 버전을 고정해 쓴다.

### 5-8. 실험 추적: MLflow / LLM 관측: Prometheus + Grafana

- **이유**: MLflow는 Apache-2.0이고 self-host 비용이 없다. 모델·데이터·프롬프트 버전과 평가 결과를 한곳에 묶는다. LLM 지표는 이미 쓰는 Prometheus로 충분하다.
- **쓰는 방법**: 서버를 띄우지 않고 개인 PC의 SQLite 파일에 바로 적는다. GPU 서버는 쓰고 나면 지우고 기록하는 사람도 한 명이라, 서버에서는 JSON만 남기고 내려받아 적는다([스크립트](../../training/record_mlflow.py)). MLflow는 [클라이언트가 DB에 직접 적는 것을 지원한다](https://mlflow.org/docs/latest/self-hosting/architecture/backend-store.md)(확인, 2026-12-28에 두 학습을 적어 봤다). 여럿이 보거나 실행이 많아지면 서버를 다시 검토한다.
- **선택하지 않은 대안**
  - W&B: 무료 self-host 플랜이 기업 사용을 금지한다(llm-stack.md).
  - Langfuse: 저장소 4종이 필요해 1인 운영에 무겁다.
  - Phoenix: Elastic License 2.0이다. trace UI가 필요해지면 MLflow Tracing을 먼저 검토한다.

---

## 6. 보안 검증 도구와 데이터

### 6-1. 대상 앱: OWASP Juice Shop

- **이유**: MIT, 단일 컨테이너, 활발한 릴리스(security-opensource.md). WAF 시험용 앱과 API 표면이 충분하다.
- **선택하지 않은 대안**: crAPI는 API 시나리오가 풍부하지만 마이크로서비스 구조에 LLM 챗봇 의존이 있어 무겁다. DVWA·WebGoat는 API 표면이 약하다.

### 6-2. WAF 시험: 자체 요청 세트 + WAF 로그 + go-ftw

- **결정**
  - go-ftw cloud mode는 WAF 로그를 보지 않고 HTTP 상태 코드(차단 403 / 통과 2xx)만으로 판정한다(확인). 그래서 판정에는 쓰지 않는다.
  - 최종 판정은 WAF 로그 기준(확인, AWS WAF 로그 필드 문서): 시험 ID 헤더로 요청과 로그를 묶고, 바꾼 규칙이 막았다는 것은 `action = BLOCK` + `terminatingRuleId`(규칙 그룹이 막았으면 그룹 안의 `ruleGroupList[].terminatingRule.ruleId`)가 기대 규칙일 때만 센다. 상태 코드 403만 보면 애플리케이션 자체의 403과 섞인다. go-ftw는 요청 실행·1차 확인용이다.
  - 승인 뒤의 재검증 요청은 go-ftw가 아니라 control-plane이 직접 보낸다(ADR-003). 판정을 로그로 하므로 go-ftw에서 쓸 것은 전송뿐인데, 자동으로 돌리려면 Job 권한과 이미지가 더 필요하다. 요청 세트의 형식은 go-ftw 것을 그대로 쓴다.
  - **재검토 조건**: 요청을 보내는 실행 환경을 control-plane과 나눠야 하면 go-ftw를 Kubernetes Job으로 띄우는 안을 검토한다.
  - Count 단계: Count 모드에서는 요청이 모두 통과한다. 매칭은 `nonTerminatingMatchingRules`에 `action: COUNT`로 남으므로 이 목록으로 관측한다. 관리형 규칙 그룹의 규칙은 최상위가 아니라 `ruleGroupList[]` 안의 목록에 남는다.
  - 정상 요청 세트: 라이선스와 대표성을 함께 갖춘 공개 정상 HTTP 코퍼스는 찾지 못했다. Juice Shop의 라우트(`server.ts`)와 화면 흐름으로 업무 요청 세트를 만들고(v20.5.0의 `swagger.yml`에는 B2B 주문 `POST /orders` 하나만 있어 OpenAPI로는 만들 수 없다, 확인), 오탐을 잘 일으키는 정상 입력(특수문자 이름, 긴 본문 등)을 따로 넣는다. 생성 규칙으로 라벨을 정하고 manifest(시드, 해시)를 남긴다.
- **비교 대안**: GoTestWAF를 버전 고정한 외부 기준선으로 한 번 측정한다. 오탐 세트로 정상 요청 통과율도 낸다.
- **제외**: OWASP CRS 회귀 테스트를 그대로 쓰는 것. CRS 규칙 ID별 기대값으로 짜여 있어 AWS WAF에는 맞지 않는다.

### 6-3. 스캐너: ZAP(Automation Framework), Trivy

- **이유**: ZAP은 승인된 스캔 계획을 YAML로 고정해 재검사를 같은 조건으로 반복할 수 있다. Trivy는 이미지·IaC·K8s 설정을 한 도구로 본다(도구 수 최소화).
- **비교 대안**: Grype/Syft로 S2 결과를 교차 검증한다(EPSS·KEV 우선순위 지원). Checkov는 IaC 전용 대안이다.
- **제외**: Nikto(DB 라이선스 조건), Docker Scout(상용, 무료는 저장소 3개).
- **안전 조건**: Trivy는 digest 고정·서명 검증 후 사용하고 DB는 내부 미러를 둔다(2-6의 사고 근거).

### 6-4. NetworkPolicy 검증: 전용 프로브

- **결정(2026-12-25 변경)**: 서비스마다 띄운 프로브가 실제로 연결해 보고, 앱이 열림·막힘·모름을 정한다([ADR-013](../adr/ADR-013-own-connectivity-probe.md)). 매트릭스 파일은 netassert 형식(출발지·목적지·포트·기대 결과)으로 두고, 사람이 netassert를 한 번 돌려 두 결과를 견준다.
- **이유**: 결과로 사건을 만들고 되돌릴지도 정하므로, 정책이 막은 것과 목적지가 죽은 것을 가려야 한다. 1분마다 시험하는 역할에 Kubernetes 권한을 주지 않아도 된다.
- **선택하지 않은 대안**: netassert로 판정하는 것. 연결 거절과 시간 초과를 같은 종료 코드(1)로 내고, Pod에 임시 컨테이너를 넣는 권한이 필요하다(확인, 2026-12-25, [v2.1.8 소스](https://github.com/controlplaneio/netassert)). Cyclonus와 netchecks도 거절과 시간 초과를 모두 막힘으로 센다(확인, ADR-013의 표).
- **비교 대안**: Policy Assistant로 클러스터 없이 정책상 기대값을 계산하고, 프로브의 실측과 다르면 드리프트로 판정한다(성숙도 미확인, 선택).
- **제외**: cyclonus는 개발이 Policy Assistant 쪽으로 옮겨갔다.
- **주의**: netassert가 주입하는 임시 컨테이너가 Pod 스펙에 남으므로, 견줘 볼 때도 실제 앱이 아니라 프로브 Deployment에 돌린다.

### 6-5. 취약점 데이터: KEV + EPSS + cvelistV5(CISA-ADP)

- **이유**
  - "실제 악용(KEV) / 악용 확률(EPSS) / CVE 원문 + CISA SSVC(cvelistV5)"의 세 축이 갖춰진다.
  - NVD는 2026-04-15부터 KEV 등재 CVE, 연방정부 사용 소프트웨어, EO 14028 핵심 소프트웨어만 우선 보강하고 나머지는 "Lowest Priority"로 둔다(확인). 2026-03-01 이전 적체분은 "Not Scheduled"로 옮겼다. 그래서 NVD를 주 소스가 아닌 보조 소스로 둔다.
  - 크기가 작아 내부망 스냅샷 반입이 쉽다: KEV 약 2MB(1,853건), EPSS 일일 CSV 약 3MB(gzip)(security-opensource.md).
- **보조**: NVD 2.0(CVSS·CPE가 있을 때), OSV·GHSA(Juice Shop 의존성 같은 오픈소스 패키지 취약점).
- **라이선스 주의**: CVE 목록은 CVE Program 이용약관을 따른다. EPSS는 출처 표기를 요청한다. OSV 일부 소스는 비상업 라이선스라 필요한 생태계만 받는다.

### 6-6. 사건 관리: 최소 모델 직접 구현

- **이유**: 이 포트폴리오의 가치는 "안전한 자동 대응 루프" 자체다. 사건·승인·실행·감사를 직접 설계해야 그 루프를 보여 줄 수 있다.
- **비교 대안**: DefectDojo(BSD-3)를 Finding 저장소로 분리하는 안.
- **제외**: TheHive 5(등록제, 기본 2 사용자), Shuffle·Wazuh(AGPL 포함), Tracecat(사람 승인 기능이 상용 EE), OpenCTI(규모 과함).

### 6-7. 공격 에뮬레이션 도구: 사용 안 함

- **이유**: Stratus Red Team·Atomic Red Team·Caldera는 탐지 검증용이다. 이 프로젝트는 통제 검증과 대응 루프가 범위다. 안전 범위를 넓히지 않는다.
- **참고만**: Stratus Red Team의 warmup → detonate → revert → cleanup 수명주기는 롤백 설계 참고로만 쓴다.

---

## 7. 비용 요약 (계산, 가정 기반)

실제 계획의 비용은 7-1에 있다. 아래 표는 처음 구성을 한 달 내내 띄운다고 본 비교값이다. 미니 스택의 앱 서버는 들어 있지 않다.

가정: EKS 1개, t3.medium 2대 상시, g6.xlarge 월 176시간, NAT Gateway 1개, ALB 1개(LCU 제외), RDS db.t4g.small 1대, AWS WAF(현재 요금, Web ACL 1·룰 10·관리형 그룹 1·요청 100만). 스토리지·데이터 전송·로그 비용 제외. 단가는 서울 공식 요금(확인).

| 항목 | 월 금액(USD, 계산값·실측 아님) |
|---|---|
| EKS 제어면 | 73.00 |
| t3.medium × 2 | 75.92 |
| g6.xlarge × 176시간 | 174.17 |
| NAT Gateway(시간분) | 43.07 |
| ALB(시간분) | 16.43 |
| RDS db.t4g.small | 37.23 |
| AWS WAF | 16.60 |
| 합계 | 436.42 |

GPU를 상시 켜면 g6.xlarge만 722.41 USD로 합계가 약 두 배가 된다(계산). 그래서 GPU 노드 0↔1 운영이 비용 통제의 핵심이다. 실제 청구액은 Infracost(PR 단위)와 Cost Explorer(일 단위)로 따로 기록한다.

### 7-1. 회차별 운영으로 바꾼 뒤의 비용

위 표는 클러스터를 상시 운영하는 가정이다. 실제 계획은 로컬 개발 + AWS 회차별 apply→destroy이고(기획서 15절), EKS의 기본 계획은 마지막에 한 번, 48시간이다. 다시 띄우면 그만큼 더 든다.

| EKS 회차 48시간 | 단가(USD/시간) | 금액(USD, 계산값·실측 아님) |
|---|---|---|
| EKS 제어면 | 0.10 | 4.80 |
| `c5a.large` 2대 | 0.086 × 2 | 8.26 |
| NAT Gateway(시간분) | 0.059 | 2.83 |
| RDS `db.t4g.small` | 0.051 | 2.45 |
| GPU 32시간(`g6.xlarge`로 계산) | 0.9896 | 31.67 |
| 관리 VPC와 GPU 합계 | | 50.00 |
| 미니 스택(ALB, `t4g.small`, Web ACL과 규칙 5개) | 0.0570 | 2.74 |
| 합계 | | 52.74 |

- 합계는 반올림하기 전 값으로 더했다.
- 디스크, 공인 IPv4, 시크릿까지 넣고 `g5.xlarge` 8시간으로 계산하면 56.10 USD다([항목](../../infra/terraform/eks-stack/README.md#비용)).
- 실험 C에서 GPU 32시간 가운데 8시간을 `g5.xlarge`로 쓰면 1.98 USD가 더 들어 54.72 USD다.
- 미니 스택은 [README](../../infra/terraform/mini-stack/README.md)의 단가로 계산했다. AWS WAF는 2027-01-31까지의 요금(월 10 USD를 730시간으로 나눔)이다. 2027-02-01부터는 0.01 USD/시간이라 0.18 USD 줄어든다. 요청 수에 붙는 요금은 뺐다.
- 뺀 것: 디스크, 로그, 데이터 전송, 공인 IPv4, 로드밸런서 사용량(LCU), 스냅샷과 복구 확인용 DB, 학습·평가용 GPU. 학습·평가용 서버는 디스크와 IPv4를 더해 시간당 1.0133 USD(`g6.xlarge`), 40시간이면 40.53 USD다(계산, [항목](../../infra/terraform/gpu-standalone/README.md#비용)).

### 7-2. 로컬 개발 환경 선택

| 항목 | 채택 | 대안 | 이유 |
|---|---|---|---|
| 로컬 Kubernetes | kind | k3d | kind는 v0.24.0부터 NetworkPolicy를 기본 지원하고(확인, 릴리스 노트), CI 테스트에도 이미 쓴다(2-1). k3s도 내장 정책 컨트롤러가 있어 RAM이 부족하면 k3d로 바꾼다 |
| 로컬 WAF | Coraza + OWASP CRS | — | 라이선스 비용 0, 로컬 컨테이너로 실행. AWS WAF와 결과가 같지 않으므로 실험 B 수치에는 쓰지 않는다(3-1) |
| 로컬 추론 | Ollama(Windows 네이티브) | WSL2의 vLLM | NVIDIA GPU를 지원하는 Windows 네이티브 앱이라(확인, Ollama 문서) VRAM 8GB·RAM 32GB인 노트북에서 모델 프로세스를 WSL 메모리 밖에 둔다. 구조화 출력은 OpenAI 호환 `response_format`으로 동작한다(확인, Ollama 문서). vLLM은 Windows를 기본 지원하지 않아 WSL에서만 돌아간다(확인, vLLM 설치 문서). 서빙 경로 자체(LoRA 로드, 구조화 출력 파라미터)를 확인할 때만 WSL vLLM을 쓴다 |
| 로컬 학습 | 노트북에서 QLoRA(Qwen3-4B-Instruct-2507), 파이프라인 확인용. 그 전에 데스크톱에서 Qwen3-0.6B로 스크립트를 시험 | 데스크톱에서 4B | 노트북의 8GB에서는 4B bf16 LoRA가 어렵다. 데스크톱(GTX 1660 SUPER 6GB)은 bf16 연산이 없어(확인, NVIDIA PTX 문서) fp32로 돌리는데, 그러면 4B는 들어가지 않는다(예측). 0.6B는 스크립트의 오류를 찾는 데만 쓰고 품질은 재지 않는다([결과](../../experiments/run-qlora-local/README.md)). 최종 A5는 클라우드 GPU의 bf16 LoRA로 학습해 5-4의 결정(학습·서빙 정밀도 일치)을 유지한다 |

## 8. v0.3 미확인 4건 결과

| 항목 | 결과 | 근거 |
|---|---|---|
| NVD 선별 보강 기준 | 확인. KEV 등재 CVE(1영업일 내 목표), 연방정부 사용 소프트웨어, EO 14028 핵심 소프트웨어. 나머지는 Lowest Priority, 2026-03-01 이전 적체분은 Not Scheduled. CNA가 점수를 준 CVE에는 NIST 별도 점수를 더 이상 기본 제공하지 않음 | NIST 2026-04-15 공지 |
| Qwen3.5 LoRA 호환성 | vLLM LoRA 서빙 지원 확인. 학습은 QLoRA 비권장(Unsloth), `transformers v5` 필수. bf16 LoRA 4B 10GB(Unsloth 수치) | vLLM 지원 모델 표, Unsloth Qwen3.5 가이드 |
| WAF + Internal ALB | 문서상 가능 확인("internal resources" 보호 가능). 2026-12-23 미니 스택에서 실제로 연결해 확인(실측) | AWS WAF FAQ, 연결 가능 리소스 문서 |
| AWS 공식 GPU 요금·쿼터 | 요금 확인(g6.xlarge 0.9896 USD/시간 등). G·VT 온디맨드 쿼터 기본값 0 vCPU 확인. 실험 계정 적용값은 0 vCPU였다가 증가 요청이 승인돼 8 vCPU 확인(Spot은 0 vCPU) | AWS 요금 데이터(2026-12-17 공시), EC2 쿼터 문서, Service Quotas 조회(2026-12-20, 2026-12-25), AWS 답신(2026-12-22) |

## 9. 남은 미확인 (구현 중 확인)

- AWS WAF 로그 단가와 로그 전달 지연
- g6·g5의 vLLM 실측 처리량과 콜드스타트 시간
- g4dn(T4)의 bf16 지원 여부
- 서울 g6.xlarge Spot 가용성
- Infracost 무료 범위, EKS 관리형 Argo CD의 IAM Identity Center 필수 여부
- 일부 도구의 라이선스 원문(Karpenter, Argo CD, Flux, VPC CNI, CRS 등; 각 research 파일의 "미확인" 목록 참고)
