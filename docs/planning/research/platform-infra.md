# DefenseLoop 플랫폼·인프라·백엔드 기술 선택 조사

> **결정 기준 안내(2026-12-18 추가)**: 이 문서는 조사 자료다. 최종 기술 선택은 [../DefenseLoop_기술선택_근거.md](../DefenseLoop_기술선택_근거.md)가 단일 기준이며, 이 문서의 "채택" 표기와 다르면 근거 문서를 따른다.

- 조사일: 2026-12-18 (모든 가격·버전·상태는 이 날짜에 웹에서 연 페이지 기준)
- 범위: 컴퓨트/오케스트레이션, WAF, 내구성 워크플로, 백엔드·프론트엔드, 벡터/하이브리드 검색, Policy-as-code, IaC·GitOps, 관측성, NetworkPolicy 엔진, 시크릿·워크로드 ID
- 표기 규칙
  - **공식 단가**: AWS Price List API(`https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/<Offer>/current/ap-northeast-2/index.csv`)에서 서울(ap-northeast-2) 행을 직접 내려받아 확인한 값. 각 행의 EffectiveDate를 함께 적는다.
  - **계산**: 공식 단가 × 730시간(월) 같은 산술. 측정값이 아니다.
  - **예측**: 사용량을 가정한 추정. 표에는 넣지 않거나 "예측"으로 명시한다.
  - **미확인**: 원문에서 확인하지 못한 항목. 끝의 "미확인" 목록에 모은다.
- 이 문서의 어떤 수치도 DefenseLoop 환경에서 실측한 값이 아니다.

---

## 0. 결론 요약

| 영역 | 채택 | 대안으로 비교 | 참고만 | 제외 |
|---|---|---|---|---|
| 1. 컴퓨트 | EKS Standard + Managed Node Group(CPU 1, GPU 1, 스케줄 0↔1) | EKS Auto Mode | Karpenter, ECS | k3s/kind on EC2(운영용), Fargate(GPU·NetworkPolicy 불가) |
| 2. WAF | AWS WAF (Internal ALB 연결) | Coraza + OWASP CRS | — | ModSecurity(신규 도입) |
| 3. 내구성 워크플로 | PostgreSQL 상태 테이블 + `FOR UPDATE SKIP LOCKED` 워커 + Spring Modulith Event Publication Registry(outbox) | Temporal, db-scheduler, pgmq | Step Functions, SQS, JobRunr | Kafka/MSK |
| 4. 백엔드/프론트 | Spring Boot, Next.js `output: 'export'`(정적), SSE | FastAPI, React+Vite | — | NestJS, Next.js 서버 런타임(RSC/Server Actions) |
| 5. 검색 | pgvector + PostgreSQL FTS + RRF | Qdrant | ParadeDB pg_search, Milvus | OpenSearch Serverless(비용) |
| 6. Policy | 코드(Java) + JSON Schema + 표 기반 테스트, K8s 쪽은 ValidatingAdmissionPolicy | OPA/Rego, Cedar, Kyverno | — | — |
| 7. IaC/GitOps | Terraform, Argo CD(자체 설치), GitHub Actions OIDC, Infracost | OpenTofu, Flux, EKS Argo CD Capability | Pulumi | AWS CDK |
| 8. 관측성 | kube-prometheus-stack(자체) + CloudWatch(WAF/제어면 로그만) | Amazon Managed Prometheus/Grafana | Container Insights | — |
| 9. NetworkPolicy | Amazon VPC CNI NetworkPolicy(+ClusterNetworkPolicy), netassert로 매트릭스 검증 | Cilium(chaining), Calico | cyclonus / network-policy-api | VPC CNI NP와 Calico 동시 사용 |
| 10. 시크릿/ID | EKS Pod Identity + AWS Secrets Store CSI Provider(ASCP) | IRSA, External Secrets Operator | — | 노드 인스턴스 역할 공유 |

조사 중 발견한 놀라운 사실(자세한 근거는 각 절):

1. **AWS WAF 요금 체계가 2027-02-01에 바뀐다.** 프로젝트 기간(9~10주)이 이 날짜를 걸친다.
2. **WAF는 Internal ALB에 붙일 수 있다(문서상).** 다만 AWS 자체 가이드는 "비용 대비 흔치 않다"고 적는다.
3. **ModSecurity**: Trustwave 지원 종료(2024-07-01) 후 OWASP가 유지 중이며 2026-12-14에도 릴리스가 나왔다. "EOL"은 상용 지원 기준이다.
4. **RDS의 pgvector는 0.8.6**(PostgreSQL 18.7 등)이고 upstream은 1.0.0이다. 1.0에서 기본값이 된 HNSW iterative scan을 RDS에서는 직접 켜야 한다.
5. **React Server Components RCE(CVE-2025-55182, CVSS 10.0)**: Next.js를 서버로 띄우면 관리 콘솔 자체가 공격면이 된다. 정적 export면 해당되지 않는다.
6. **GitHub Actions OIDC `sub` 형식 변경**: 2026-07-15 이후 생성된 저장소는 owner/repo의 불변 ID를 `sub`에 쓴다. IAM 신뢰 정책 조건을 거기에 맞춰야 한다.
7. **ESO(External Secrets Operator)**: 2025-08 유지보수자 부족으로 릴리스를 중단했다가 재개했다(v2.15.0 확인).
8. **OPA**: 2025-08 Styra 핵심 인력이 Apple로 이동했다. CNCF 거버넌스와 라이선스(Apache-2.0)는 그대로이며 2026-12-16에도 릴리스가 나왔다.

---

## 1. 컴퓨트 / 오케스트레이션

### 1.1 서울 리전 공식 단가 (AWS Price List API, 조회 2026-12-18)

| 항목 | 단위 | 단가(USD) | EffectiveDate | 월 환산(계산, 730h) |
|---|---|---|---|---|
| EKS 클러스터(standard support) | 클러스터·시간 | 0.10 | 2026-12-01 | 73.00 |
| EKS extended support 추가분 | 클러스터·시간 | 0.50 (합계 0.60) | 2026-12-01 | 합계 438.00 |
| EKS Auto Mode 관리비 t3.medium | 인스턴스·시간 | 0.00624 | 2026-12-01 | 4.56 |
| EKS Auto Mode 관리비 m7g.large | 인스턴스·시간 | 0.01204 | 2026-12-01 | 8.79 |
| EKS Auto Mode 관리비 g6.xlarge | 인스턴스·시간 | 0.07719 | 2026-12-01 | 56.35 |
| EKS Auto Mode 관리비 g5.xlarge | 인스턴스·시간 | 0.09649 | 2026-12-01 | 70.44 |
| EC2 t3.medium (Linux, On-Demand) | 시간 | 0.052 | 2026-12-01 | 37.96 |
| EC2 t3.large | 시간 | 0.104 | 2026-12-01 | 75.92 |
| EC2 t4g.medium | 시간 | 0.0416 | 2026-12-01 | 30.37 |
| EC2 m7g.large | 시간 | 0.1003 | 2026-12-01 | 73.22 |
| EC2 m6i.large | 시간 | 0.118 | 2026-12-01 | 86.14 |
| EC2 g6.xlarge (L4 24GB, 4vCPU, 16GiB) | 시간 | 0.9896 | 2026-12-01 | 722.41 |
| EC2 g6.2xlarge | 시간 | 1.20208 | 2026-12-01 | 877.52 |
| EC2 g5.xlarge (A10G 24GB) | 시간 | 1.237 | 2026-12-01 | 903.01 |
| EC2 g6e.xlarge | 시간 | 2.288 | 2026-12-01 | 1,670.24 |
| Fargate vCPU / 메모리(EKS) | vCPU·시간 / GB·시간 | 0.04656 / 0.00511 | 2026-12-01 | — |
| NAT Gateway | 시간 / 처리 GB | 0.059 / 0.059 | 2026-12-01 | 43.07 + 트래픽 |
| Interface VPC Endpoint | 엔드포인트·시간(AZ당) | 0.013 | Price List 게시 2026-12-14 | 9.49 |
| Public IPv4 | 주소·시간 | 0.005 | Price List 게시 2026-12-14 | 3.65 |
| ALB | LB·시간 / LCU·시간 | 0.0225 / 0.008 | 2026-11-01 | 16.43 + LCU |

참고 계산(예측 아님, 가정 명시): GPU 노드를 평일 8시간×22일=176시간만 켜면 g6.xlarge On-Demand는 176 × 0.9896 = 174.17 USD. 24시간 상시 가동(722.41)의 약 24%다. Auto Mode를 쓰면 같은 176시간에 관리비 13.59 USD가 더 붙는다.

Auto Mode 관리비 비율(계산): g6.xlarge 0.07719/0.9896 ≈ 7.8%, t3.medium 0.00624/0.052 = 12%. 가격 페이지의 오리건 예시도 12%였다. 인스턴스 유형마다 비율이 다르므로 고정 %로 잡으면 안 된다.

Spot: 서드파티 ec2.shop API(AWS 가격 집계, 공식 아님)는 서울 g5.xlarge Spot을 0.5006 USD/h로, g6.xlarge Spot은 "NA"로 표시했다. g6.xlarge Spot의 서울 가용성·가격은 **미확인**이다.

### 1.2 후보 비교

| 후보 | 라이선스 | 상태(확인일) | 비용 근거 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|---|
| EKS Standard + Managed Node Group | 관리형(AWS) | K8s 1.35~1.37 standard support 중, 1.37 EKS 출시 2026-10-01 (2026-12-18) | 제어면 0.10/h + EC2 단가 | NetworkPolicy(S3), GPU 노드, K8s 역량 증명 모두 충족. 노드·애드온을 직접 다뤄 설명 가능성이 높음 | **채택** |
| EKS Auto Mode | 관리형 | GA. Karpenter 기반, VPC CNI NetworkPolicy·ALB·EBS·GPU 플러그인·Pod Identity 에이전트를 코어로 관리 | 위 + 인스턴스별 관리비(g6.xlarge 0.07719/h) | 1인 운영 부담은 가장 낮음. 노드 최대 수명 21일, SSH/SSM 불가, DNS 기반 정책은 Auto Mode만 지원 | **대안으로 비교** |
| Karpenter(자체 설치) | Apache-2.0(미확인: 페이지에 라이선스 표기 없음) | v1.15 최신, v1.14 LTS (karpenter.sh) | 컨트롤러 자원 | Spot·consolidation 지원. 노드 2~3대 규모에서는 MNG 스케줄 조절로 충분 | **참고만** |
| ECS on EC2 / ECS Managed Instances | 관리형 | ECS 오케스트레이션 자체는 무료, Managed Instances는 인스턴스별 관리비 | EC2만 과금 | Kubernetes NetworkPolicy가 없으므로 S3 시나리오가 성립하지 않음. K8s 역량 증명 목표와도 어긋남 | **참고만** |
| EKS Fargate | 관리형 | — | vCPU 0.04656/h, GB 0.00511/h | VPC CNI NetworkPolicy가 Fargate에 적용되지 않음(문서 명시), GPU 불가 | **제외** |
| k3s on EC2 | Apache-2.0 | Flannel + kube-router(NetworkPolicy) + Traefik 번들 | 제어면 요금 0, EC2만 | 비용은 가장 낮지만 제어면 HA·업그레이드·IAM 연동을 직접 해야 함. "AWS 관리형 클러스터 운영"이라는 포트폴리오 가치가 약해짐 | **제외(운영용)**, 로컬 개발용으로는 가능 |
| kind on EC2 | Apache-2.0 | "testing Kubernetes itself, but may be used for local development or CI" | — | CI에서 NetworkPolicy·매니페스트 테스트용으로 적합, 운영 환경으로는 부적합 | **제외(운영용)**, CI 테스트용 |

### 1.3 선택 이유 / 제외 이유

- **EKS 채택 이유**
  - S3(NetworkPolicy 적용·검증) 시나리오가 Kubernetes를 전제로 한다. ECS에는 같은 개념이 없다.
  - VPC CNI v1.21.0 이상에서 표준 NetworkPolicy와 관리자 정책(ClusterNetworkPolicy)을 모두 쓸 수 있다(9절).
  - 제어면 요금은 0.10 USD/h(월 73 USD, 계산)로 고정비다. 10주를 쓰면 약 168 USD(계산: 0.10×24×70)다.
- **Standard + MNG를 Auto Mode보다 앞에 둔 이유**
  - 관리비가 GPU 노드에서 시간당 0.077 USD 붙는다. 절대액은 작아서 결정적 이유는 아니다.
  - 더 큰 이유는 **설명 가능성**이다. 면접에서 "VPC CNI 애드온의 network policy 활성화", "NVIDIA 가속 AMI와 device plugin", "ASG 스케줄로 GPU 노드 0↔1"을 직접 구성했다고 말할 수 있다. Auto Mode는 이 부분을 AWS가 맡는다(문서: "AWS manages compute autoscaling, Pod networking with network policy enforcement…").
  - Auto Mode 노드는 최대 21일마다 교체된다. vLLM 파드가 모델을 다시 적재하는 시점이 생긴다. S4(모델 서빙 장애) 시나리오에는 오히려 재료가 될 수 있지만 통제 밖의 재시작이다.
  - Auto Mode가 더 나은 경우: 1주차에 노드·애드온 구성으로 일정이 밀리면 Auto Mode로 전환한다. 이 전환 기준을 ADR에 미리 적어 두면 "왜 안 썼나"에 답이 된다.
- **Karpenter 참고만**: 노드가 2~3대이고 GPU는 0 또는 1대다. 빈 팩킹 이득보다 컨트롤러 운영 부담이 크다.
- **비용 절감 수단(채택)**
  - GPU MNG를 desired 0으로 두고 실험 시간에만 1로 올린다(ASG scheduled action 또는 GitHub Actions 수동 워크플로).
  - NAT Gateway(월 43 USD + GB당 0.059, 계산)가 생각보다 크다. ECR·S3·STS·Secrets Manager는 VPC 엔드포인트(Interface AZ당 월 9.49 USD, 계산; S3 Gateway 엔드포인트는 시간·처리 요금 없음)로 우회하는 것과 NAT 1개만 두는 것을 비교한다.
  - 버전은 standard support 구간(1.35~1.37)으로 생성해 extended support 요금(0.60/h)을 피한다. 1.34는 2026-12-02에 standard support가 끝났다.

출처
- https://aws.amazon.com/eks/pricing/
- https://docs.aws.amazon.com/eks/latest/userguide/automode.html
- https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html
- https://aws.amazon.com/ecs/pricing/
- https://karpenter.sh/docs/
- https://github.com/k3s-io/k3s
- https://github.com/kubernetes-sigs/kind
- https://aws.amazon.com/vpc/pricing/
- AWS Price List API 서울: AmazonEKS, AmazonEC2(index.csv 스트리밍 필터), AmazonVPC, AWSELB (`https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/{AmazonEKS|AmazonEC2|AmazonVPC|AWSELB}/current/ap-northeast-2/index.csv`)
- (서드파티, Spot 참고용) https://ec2.shop/?region=ap-northeast-2

---

## 2. WAF

### 2.1 AWS WAF 요금

현재 요금(2027-01-31까지 사용분), 서울 공식 단가(awswaf 오퍼, EffectiveDate 2026-12-01):

| 항목 | 단가(USD) |
|---|---|
| Web ACL | 5.00 / 월 (시간 비례) |
| Rule | 1.00 / 월 (시간 비례) |
| 요청 | 0.60 / 100만 건 |
| Bot Control 관리형 룰 그룹 구독 | 10.00 / 월 |
| Bot Control Common 요청 | 1.00 / 100만 건 (처음 1,000만 건 무료, 가격 페이지) |
| Bot Control Targeted 요청 | 10.00 / 100만 건 (처음 100만 건 무료, 가격 페이지) |
| CAPTCHA | 0.40 / 1,000 시도 |
| Challenge | 0.40 / 100만 응답 |
| 기본 1,500 WCU 초과 | 500 WCU마다 0.20 / 100만 건 (가격 페이지) |
| 관리형 룰 그룹(AWS 무료 그룹) 추가 | 1.00 / 월 (가격 페이지) |

신규 요금(2027-02-01 사용분부터, 가격 페이지 기준, 전 리전 동일):

| 항목 | 단가(USD) |
|---|---|
| 보호 리소스 | 0.01 / 시간 (약 7.30 / 월) |
| 기본 요청 | 0.60 / 100만 건 |
| Premium 요청(Bot Control targeted, Fraud, API/AI Security) | 5.00 / 100만 건 추가 |
| Web ACL·Rule·Rule group·WCU·body inspection·CAPTCHA·Challenge 요금 | 폐지 |
| 로그 | 100만 요청당 CloudWatch Logs/Vended Logs 수집 500MB 포함 |
| WCU | Web ACL당 2,500 WCU 포함 |

계산 예시(가정: Web ACL 1개, 커스텀 룰 10개, AWS 관리형 룰 그룹 1개, 월 요청 100만 건, Bot Control 미사용):
- 현재 요금: 5 + 10 + 1 + 0.60 = 16.60 USD/월
- 신규 요금: 7.30 + 0.60 = 7.90 USD/월

DefenseLoop의 executor는 룰을 추가·삭제한다. 현재 요금에서는 룰 개수가 비용을 바꾸지만 신규 요금에서는 바꾸지 않는다. 비용 산정 ADR에 두 기간을 나눠 적어야 한다.

로그 비용: 서울 CloudWatch 오퍼에 WAF 로그 관련 행(`APN2-VendedLogIA-Bytes-WAFLogs`, 처음 10TB 0.38 USD/GB)과 vended log Standard 수집(처음 10TB 0.76 USD/GB), S3·Firehose 전달(0.25~0.38 USD/GB) 행이 함께 있다. WAF 로그에 실제로 적용되는 행은 로그 클래스·목적지에 따라 다르다. 어느 단가가 적용되는지는 **미확인**이다. 실습 트래픽이 적어 금액 자체는 작을 가능성이 높다(예측).

### 2.2 Internal ALB에 AWS WAF를 붙일 수 있는가

결론: **가능하다고 문서상 확인했다. 비용 대비 흔한 구성은 아니다.**

- WAF 개발자 가이드의 연결 가능 리소스 목록에 "Application Load Balancer"가 있다. 제한으로 명시된 것은 Outposts 위의 ALB 불가와 리소스당 Web ACL 1개뿐이다. internal/internet-facing 구분은 없다.
  - https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-associating-aws-resource.html
- AWS WAF FAQ: 리전 서비스(ALB 등)에서 룰이 리전 안에서 실행되며 "protect internet-facing resources as well as internal resources."라고 적혀 있다.
  - https://aws.amazon.com/waf/faqs/
- AWS 보안 서비스 모범사례 가이드(aws.github.io): "It is uncommon to protect private ALBs with AWS WAF because the risk usually (but not always) does not justify the cost." 사설 ALB가 인터넷 트래픽을 간접적으로 받거나, 내부망 위협에 대한 다른 완화책이 없을 때는 고려하라고 한다.
  - https://aws.github.io/aws-security-services-best-practices/guides/waf/recommended-http-architecture/docs/
- re:Post나 Knowledge Center에서 "internal ALB에서 동작한다"는 명시 문구는 찾지 못했다. 실제 연결 동작은 1주차에 Terraform `aws_wafv2_web_acl_association`으로 확인해야 한다(**미확인 → 실측 필요**).

포트폴리오 서술 포인트: "내부망 지향"이라는 프로젝트 목표와 AWS 가이드의 "흔치 않다" 사이의 긴장을 ADR에 쓴다. 근거는 "내부 공격자 시나리오 재현을 위해 의도적으로 붙였다"는 것이다. 이 관점이 기획 설득력을 높인다.

### 2.3 executor/rollback 설계와 AWS WAF API 적합성

- `UpdateWebACL`은 **전체 교체** 방식이다. 문서: "This operation completely replaces the mutable specifications…". 순서는 `GetWebACL` → 수정 → 전체 사양 제출이다.
  - executor는 변경 전 사양 전체를 스냅샷으로 저장해야 한다. 그 스냅샷이 곧 rollback 대상이다.
- **LockToken 낙관적 잠금**: `GetWebACL`이 준 `LockToken`을 `UpdateWebACL`에 넣는다. 그 사이 다른 변경이 있으면 `WAFOptimisticLockException`(HTTP 400)이 난다. 문서는 "Get the resource again, make any changes you need to make to the new copy, and retry"를 권한다. 응답의 `NextLockToken`은 다음 업데이트에 쓴다.
  - DefenseLoop의 멱등성 설계와 잘 맞는다. 콘솔에서 사람이 동시에 수정한 경우 executor가 덮어쓰지 않고 실패한다. 이때 워크플로를 `MANUAL_REQUIRED`로 보내는 근거가 된다.
- **전파 지연**: 변경 전파에 "from a few seconds to a number of minutes"가 걸린다. 재검증 단계는 즉시 실행하면 안 된다. 일정 시간 대기한 뒤 재시도하는 설계(내구성 job의 지연 실행)가 필요하다.
- **Count 모드**: 연결 문서의 "Production traffic risk" 항목은 "test and tune your rules in count mode with your production traffic before enabling them"이라고 권한다. S1 시나리오의 단계를 "Count로 적용 → 오탐률 확인 → Block 전환"으로 나누면 AWS 권장 절차와 일치한다.
- **로깅 목적지**: CloudWatch Logs, Amazon S3, Firehose 3종(문서 목차). 목적지별 전달 지연·이름 접두사(`aws-waf-logs-`) 요구사항은 이번에 원문으로 확인하지 못했다(**미확인**).

### 2.4 후보 비교

| 후보 | 라이선스 | 상태(확인일 2026-12-18) | 비용 근거 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|---|
| AWS WAF | 관리형 | 2027-02-01 요금 개편 예정 | 위 표 | API(LockToken, 전체 교체, Count)가 executor/rollback 설계와 맞음. ALB에 직접 연결 | **채택** |
| Coraza + OWASP CRS | Apache-2.0 (Coraza 저장소). CRS 라이선스는 이번에 원문 미확인 | Coraza v3.8.2(12-16), OWASP Production Project. CRS v4.31.0(11-23), v4.25.2 LTS | 라이선스 0, 실행 자원만 | Envoy proxy-wasm(stable, 개발 중), Caddy(stable, 유지보수자 필요), HAProxy SPOA(실험적). "클라우드 없는 내부망" 설명에 유리하지만 S1의 "관리형 WAF 정책 자동 변경" 서사가 약해짐 | **대안으로 비교** |
| ModSecurity v3 / v2 | Apache-2.0 | Trustwave 지원 종료 2024-07-01, 2024-01 OWASP로 이관. v3.0.18·v2.9.16 2026-12-14 릴리스 | 0 | 유지보수는 되지만 NGINX ModSecurity WAF는 2024-03-31 EOL. CRS 쪽 관심이 Coraza로 옮겨가는 중(F5 블로그) | **제외(신규 도입)** |

선택 이유 / 제외 이유
- AWS WAF 채택: executor가 다룰 API 계약(LockToken, 전체 교체, 전파 지연)이 문서로 명확하다. 이 계약 자체가 멱등성·롤백 설계를 보여 줄 재료가 된다.
- Coraza는 "AWS WAF 정책을 같은 형식으로 Coraza에도 내보낼 수 있다"는 이식성 실험(선택 과제)으로만 남긴다. 둘 다 운영하면 10주 일정에 맞지 않는다.
- ModSecurity "EOL"은 정확히는 Trustwave의 상용 지원 종료다. 프로젝트 자체는 OWASP에서 릴리스를 계속한다. 기획서에 "ModSecurity는 EOL"이라고 단정하면 틀린다.

출처
- https://aws.amazon.com/waf/pricing/
- AWS Price List API 서울 awswaf: `https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/awswaf/current/ap-northeast-2/index.csv`
- https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateWebACL.html
- https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-associating-aws-resource.html
- https://docs.aws.amazon.com/waf/latest/developerguide/logging-destinations.html
- https://aws.amazon.com/waf/faqs/
- https://aws.github.io/aws-security-services-best-practices/guides/waf/recommended-http-architecture/docs/
- https://github.com/corazawaf/coraza , https://github.com/corazawaf/coraza/releases
- https://github.com/coreruleset/coreruleset/releases
- https://github.com/owasp-modsecurity/ModSecurity , https://github.com/owasp-modsecurity/ModSecurity/releases
- https://trustwave.com/en-us/resources/blogs/spiderlabs-blog/fare-thee-well-modsecurity-end-of-life-and-last-commercial-rules-update-for-june-2024
- https://www.f5.com/fr_fr/company/blog/nginx/f5-nginx-modsecurity-waf-transitioning-to-eol

---

## 3. 내구성 워크플로 / 상태 기계

요구사항: 상태 전이(DETECTED→…→RESOLVED / ROLLING_BACK / MANUAL_REQUIRED), 멱등성, 재시작 후 이어서 처리, 감사 추적, 사람 승인 대기, 지연 재시도(WAF 전파 대기).

### 3.1 후보 비교

| 후보 | 라이선스 | 상태(확인일 2026-12-18) | 비용 근거 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|---|
| PostgreSQL 상태 테이블 + `SELECT … FOR UPDATE SKIP LOCKED` 워커 | PostgreSQL | — | 이미 쓰는 RDS/PG 외 추가 0 | 상태 전이와 job 청구를 한 트랜잭션에 묶어 멱등성·감사를 DB 제약으로 보장. 코드량은 직접 부담 | **채택** |
| Spring Modulith Event Publication Registry | Apache-2.0(Spring 프로젝트, 라이선스 원문 미확인) | 2.2.0 Stable. 상태 PUBLISHED/PROCESSING/COMPLETED/FAILED/RESUBMITTED/ABANDONED, staleness monitor, 재시작 시 재발행 옵션 | 0 | 비즈니스 트랜잭션과 같은 트랜잭션에 이벤트를 기록하는 outbox. SSE 알림·후속 단계 트리거용 | **채택(outbox 용도)** |
| db-scheduler | Apache-2.0 | 17.0.0, Spring Boot 3/4 starter, `lock-and-fetch`(SKIP LOCKED) | 0 | 지연 실행(재검증 대기), 주기 작업(KEV/EPSS 수집)에 적합. README상 "2k - 10k executions / second" 시험 | **대안으로 비교**(직접 구현 대신 쓸 후보) |
| pgmq | PostgreSQL License | v1.10.0(도커 예시), 확장 없이 SQL만으로 설치 가능 | 0 | Python 에이전트 쪽 작업 큐로 적합(가시성 타임아웃 내 exactly-once). RDS 지원 목록 포함 여부는 미확인 | **대안으로 비교** |
| JobRunr | LGPL-3.0(OSS) | Spring Boot 4 starter 존재, Pro 기능 범위는 이번에 원문 미확인 | OSS 0 | 대시보드가 있지만 LGPL·Pro 경계가 불명확 | **참고만** |
| Temporal (self-host) | MIT | 시각화 저장소 PostgreSQL 12+/MySQL 8.0.17+/SQLite/Elasticsearch/OpenSearch 지원 | 서버 서비스 다수 + DB | 내구성 실행의 정석. 사람 승인 대기·타이머·재시도가 1급 기능. 다만 서버(frontend/history/matching/worker) 운영이 10주 1인 범위를 넘음 | **대안으로 비교** |
| Temporal Cloud | 상용 | 종량제 기본료 0, 신규 크레딧 150 USD(90일) | Actions 100만 건당 50 USD(첫 500만), Active 저장 0.042 USD/GBh | 운영 부담은 없지만 "내부망 지향"과 충돌, 외부 SaaS 의존 | **대안으로 비교** |
| AWS Step Functions (Standard) | 관리형 | — | 서울 0.0000271 USD/상태 전이(= 100만 전이당 27.10, 계산), 처음 4,000 전이 무료 | 승인 대기 패턴은 있으나 상태가 AWS와 앱 DB에 나뉘고 로컬 테스트가 어려움. 내부망 이식성 낮음 | **참고만** |
| Amazon SQS | 관리형 | — | 서울 Standard 0.40 USD/100만 요청(Tier1), FIFO 0.50 | 큐는 싸지만 DB 상태 변경과 메시지 발행의 원자성이 없어 outbox가 여전히 필요 | **참고만** |
| Kafka / Amazon MSK | Apache-2.0 / 관리형 | — | 서울 MSK Serverless 0.92 USD/클러스터·시간(월 671.60, 계산), kafka.t3.small 브로커 0.0569/h | 처리량 요구가 없는 규모에서 비용·운영 모두 과함. 측정된 필요가 생길 때만 | **제외** |

### 3.2 선택 이유 / 제외 이유

- **채택 구조**: `incident`, `action_job`, `audit_event` 테이블을 둔다. 상태 전이는 `UPDATE … WHERE state = :expected`(조건부 갱신)로 처리하고, job 청구는 `FOR UPDATE SKIP LOCKED`로 한다. 외부 부작용(WAF 변경)에는 `idempotency_key`를 붙인다. 이벤트 전파(SSE, 다음 단계 트리거)는 Spring Modulith EPR이 같은 트랜잭션에 기록한다.
  - 이유 1: 상태·감사·멱등성이 한 DB 트랜잭션 안에서 성립한다. 분산 트랜잭션이 없다.
  - 이유 2: 추가 인프라 비용이 0이다.
  - 이유 3: 면접에서 "왜 Temporal/Kafka를 안 썼나"에 측정 기준으로 답할 수 있다. 예: "job 처리 지연 p95가 X를 넘거나 워커 경합이 Y를 넘으면 전환."
- **Temporal을 안 쓴 이유**: 기능은 가장 잘 맞는다. 그러나 self-host는 Temporal 서버와 별도 persistence를 운영해야 한다. Cloud는 외부 SaaS라 "내부망 지향"과 충돌한다. ADR의 "재검토 조건"으로 남긴다(예: 워크플로 단계가 10개를 넘고 보상 트랜잭션이 복잡해질 때).
- **Step Functions를 안 쓴 이유**: 비용은 이 규모에서 사실상 0에 가깝다(4,000 전이 무료). 하지만 워크플로 정의가 AWS에 종속된다. 승인·감사 데이터도 앱 DB와 이원화된다.
- **db-scheduler vs 직접 구현**: 재검증 지연·주기 수집에는 db-scheduler를 쓰고, 상태 기계 자체는 직접 구현한다. 둘을 섞으면 경계가 흐려질 수 있으니 ADR에 "db-scheduler는 타이머만"이라고 명시한다.

출처
- https://docs.spring.io/spring-modulith/reference/events.html
- https://github.com/kagkarlsson/db-scheduler
- https://github.com/pgmq/pgmq
- https://github.com/jobrunr/jobrunr
- https://github.com/temporalio/temporal
- https://docs.temporal.io/self-hosted-guide/visibility
- https://temporal.io/pricing
- AWS Price List API 서울: AmazonStates, AWSQueueService, AmazonMSK (`…/offers/v1.0/aws/{AmazonStates|AWSQueueService|AmazonMSK}/current/ap-northeast-2/index.csv`)

---

## 4. 백엔드 · 프론트엔드 · 실시간 전송

| 후보 | 라이선스 | 상태(확인일 2026-12-18) | 비용 근거 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|---|
| Spring Boot (control plane) | Apache-2.0(원문 미확인) | 4.2.1 현재(spring.io) | 0 | Modulith EPR, db-scheduler starter, 강한 타입의 상태 기계. 에이전트(Python)와 프로세스·언어를 분리해 "LLM 출력은 신뢰하지 않는 입력"이라는 경계를 구조로 보여 줌 | **채택** |
| FastAPI | MIT | — | 0 | 에이전트와 같은 언어라 단일 스택. 하지만 control plane과 에이전트가 같은 런타임에 섞이기 쉬움 | **대안으로 비교** |
| NestJS | MIT | — | 0 | 세 번째 언어(TypeScript 서버)가 추가됨. 얻는 것이 없음 | **제외** |
| Next.js `output: 'export'` | MIT(원문 미확인) | 정적 export 문서 2026-12-02 갱신 | S3/정적 호스팅 또는 Spring이 직접 서빙 | 서버 런타임 없음. 내부 콘솔에 충분 | **채택** |
| Next.js 서버 런타임(App Router RSC, Server Actions) | MIT | CVE-2025-55182(CVSS 10.0, RSC 비인증 RCE), 후속 DoS·소스 노출 CVE | Node 서버 운영 | 보안 플랫폼의 관리 콘솔이 추가 공격면을 가짐. BFF가 필요 없는 구조 | **제외** |
| React + Vite SPA | MIT(원문 미확인) | — | 0 | 정적 export와 기능상 동등. 기획서 변경을 최소로 하려면 Next.js 유지 | **대안으로 비교** |
| SSE | 웹 표준 | — | 0 | 서버→클라이언트 단방향 상태 스트림. 승인 등 명령은 REST POST로 분리 | **채택** |
| WebSocket | 웹 표준 | — | 0 | 양방향이 필요 없음. 인증·재연결 처리 코드 증가 | **참고만** |

선택 이유 / 제외 이유
- **Next.js는 정적 export로 제한한다.** React 공식 공지: "If your app's React code does not use a server, your app is not affected by this vulnerability." 정적 export는 Server Actions, Proxy(구 middleware), 요청 기반 Route Handler, cookies 등을 지원하지 않는다(문서의 Unsupported Features). 이 제약 자체가 "콘솔은 정적 자산, 권한은 Spring이 판단"이라는 보안 설계 근거가 된다.
- **SSE 운영 주의점(문서 근거)**
  - HTTP/2가 아니면 브라우저·도메인당 동시 연결이 6개로 제한된다(MDN). ALB가 클라이언트 측 HTTP/2를 지원하는지는 이번에 원문으로 확인하지 못했다(**미확인**).
  - ALB 유휴 타임아웃 기본값은 60초(1~4000초 조정 가능)다. HTTP/2 PING은 유휴 타이머를 리셋하지 않는다. 60초 미만 주기의 heartbeat 이벤트가 필요하다.
  - 재연결 시 브라우저가 `Last-Event-ID`를 보낸다(MDN 및 HTML 명세 설명). outbox 이벤트 ID를 SSE `id:`로 쓰면 재연결 후 누락 없이 이어서 보낼 수 있다.
- **FastAPI를 안 쓴 이유**: 언어 통일 이득은 있다. 그러나 결정적 검증기(validator)와 실행기(executor)는 LLM과 다른 신뢰 경계에 두고 싶다. 이미 Spring으로 계획된 control plane을 바꿀 근거가 측정·요구사항에서 나오지 않았다.

출처
- https://spring.io/projects/spring-boot
- https://github.com/fastapi/fastapi
- https://github.com/nestjs/nest
- https://nextjs.org/docs/app/guides/static-exports
- https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components
- https://nvd.nist.gov/vuln/detail/CVE-2025-55182
- https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events/Using_server-sent_events
- https://docs.aws.amazon.com/elasticloadbalancing/latest/application/edit-load-balancer-attributes.html

---

## 5. 벡터 / 하이브리드 검색

### 5.1 버전 사실

- pgvector upstream: **v1.0.0**(설치 안내 기준). 1.0에서 "enables iterative index scans by default for HNSW". HNSW 인덱스 차원 한도는 `vector` 2,000 / `halfvec` 4,000 / `bit` 64,000. 라이선스는 PostgreSQL License(LICENSE 본문 기준).
- **Amazon RDS for PostgreSQL의 pgvector**(RDS 확장 버전 표, 2026-12-18 조회):
  - PG 18.7 / 17.12 / 16.16 / 15.20 → **0.8.6**
  - 직전 마이너(18.6, 17.11 등) → 0.8.2
  - RDS에서는 iterative scan을 `hnsw.iterative_scan` 설정으로 직접 켜야 한다(README: 1.0 이전은 수동 활성화).
- 하이브리드 검색: README가 PostgreSQL 전문 검색(`tsvector`, `ts_rank_cd`)과 함께 쓰고 RRF 또는 cross-encoder로 결합하라고 안내한다.

### 5.2 서울 단가 (공식)

| 항목 | 단가(USD) | EffectiveDate | 월 환산(계산, 730h) |
|---|---|---|---|
| RDS PostgreSQL db.t4g.micro Single-AZ | 0.025/h | Price List 서울 | 18.25 |
| RDS PostgreSQL db.t4g.small Single-AZ | 0.051/h | 〃 | 37.23 |
| RDS PostgreSQL db.t4g.medium Single-AZ | 0.102/h | 〃 | 74.46 |
| OpenSearch Serverless Search OCU | 0.293/OCU·h | 2026-12-01 | OCU 1개 상시 213.89 |
| OpenSearch Serverless Indexing OCU | 0.293/OCU·h | 2026-12-01 | OCU 1개 상시 213.89 |

(RDS 스토리지·백업 요금은 이번에 조회하지 않았다.)

### 5.3 후보 비교

| 후보 | 라이선스 | 상태 | 비용 근거 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|---|
| pgvector + PostgreSQL FTS + RRF | PostgreSQL License | upstream 1.0.0, RDS 0.8.6 | 기존 DB에 포함 | 문서 수천~수만 건 규모(NVD/KEV/권고문/내부 정책)에서 별도 저장소가 불필요. 트랜잭션·권한·백업을 한 곳에서 처리 | **채택** |
| ParadeDB pg_search (BM25) | AGPL-3.0(Community), Enterprise 상용 | README에 RDS 언급 없음 | — | BM25 품질은 매력적. 그러나 AGPL이고 RDS에서 설치 가능 여부가 확인되지 않음 | **참고만** |
| Qdrant | Apache-2.0 | 하이브리드(RRF/DBSF), sparse vector | 자체 운영 자원 | 필터·멀티 벡터가 많아지면 전환 후보 | **대안으로 비교** |
| Milvus | Apache-2.0 | Standalone 모드, BM25 내장 | 자체 운영 자원 | 분산 구성이 무겁고 규모 대비 과함 | **참고만** |
| OpenSearch Serverless | 관리형 | 컬렉션 그룹 최소 OCU 0 가능(유휴 시 0), 설정 단위 2·4·8·16… | 0.293/OCU·h | k-NN + BM25를 한 번에 제공하지만 최소 0에서는 cold start, 상시 OCU를 두면 월 수백 USD(계산) | **제외** |

선택 이유 / 제외 이유
- pgvector 채택: 데이터량이 작다. 검색 품질의 병목은 엔진보다 청크·메타데이터 설계에 있을 가능성이 높다(예측). 한 DB로 RAG 근거와 감사 기록을 같은 트랜잭션·같은 ID 체계로 묶을 수 있다.
- **전환 조건(ADR에 수치로 남길 것)**: 아래 중 하나를 실측으로 확인하면 Qdrant 등을 다시 검토한다. 임계값은 프로젝트에서 정할 값이며 이 문서의 수치가 아니다.
  - 검색 p95가 목표를 넘음
  - HNSW 빌드 메모리가 DB 인스턴스 메모리를 압박함
  - 필터 조건과 결합한 recall이 iterative scan으로도 목표에 못 미침
- 주의: PostgreSQL 기본 FTS에서 한국어 형태소 분석이 되는지는 이번에 확인하지 못했다(**미확인**). 내부 정책 문서가 한국어라면 BM25 측 품질이 떨어질 수 있다(예측).

출처
- https://github.com/pgvector/pgvector , https://github.com/pgvector/pgvector/blob/master/LICENSE
- https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-extensions.html
- https://github.com/paradedb/paradedb
- https://github.com/qdrant/qdrant
- https://github.com/milvus-io/milvus
- https://docs.aws.amazon.com/opensearch-service/latest/developerguide/serverless-scaling.html
- AWS Price List API 서울: AmazonRDS(스트리밍 필터), AmazonES

---

## 6. Policy-as-code (결정적 검증기)

| 후보 | 라이선스 | 상태(확인일 2026-12-18) | 비용 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|---|
| 코드(Java) + JSON Schema + 표 기반 단위 테스트 | — | — | 0 | 검증 항목(근거 ID 존재, 허용 템플릿, 대상 리소스 소유, 권한 범위, 변경 크기 상한)이 10개 안팎이고 도메인 객체를 직접 다룸. 테스트가 가장 단순 | **채택** |
| Kubernetes ValidatingAdmissionPolicy(CEL) | Kubernetes(Apache-2.0) | Stable since v1.30 | 0 | executor가 만든 NetworkPolicy·Deployment에 클러스터 측 가드레일(라벨, 네임스페이스 제한)을 별도 컴포넌트 없이 적용 | **채택(K8s 쪽)** |
| OPA / Rego | Apache-2.0 | CNCF Graduated. v1.23.3(2026-12-16). 2025-08-20 Styra 인력 Apple 이동, 거버넌스·라이선스 변화 없음(공식 블로그) | 0 + 사이드카/서버 | 정책을 코드와 분리하고 `opa test`로 시험 가능. 언어 하나가 더 늘어남 | **대안으로 비교** |
| AWS Cedar | Apache-2.0 | Rust 구현, cedar-java(4.2.3 예시, JDK17+, Maven Central), 자동 추론 분석(symcc) | 0 | "누가 어떤 리소스에 어떤 액션을 승인할 수 있는가"(승인자 권한)에 잘 맞음. 액션 내용 검증에는 덜 자연스러움 | **대안으로 비교** |
| Kyverno | Apache-2.0 | CNCF Graduated 2026-03-16 | 0 + 컨트롤러 | VAP보다 기능이 많음(mutate, generate). 이 프로젝트의 K8s 가드레일에는 과함 | **대안으로 비교** |

선택 이유 / 제외 이유
- 검증기는 "LLM이 낸 JSON → 허용 목록 대조 → 거부 사유 코드" 흐름이다. 입력 형식은 JSON Schema로 먼저 거르고, 의미 검증은 코드로 한다. 그러면 실패 사유를 테스트에서 정확히 단언할 수 있다.
- OPA를 1순위로 두지 않은 이유: 정책 수가 적고 정책 작성자가 개발자 본인이다. 정책·코드 분리의 이득(비개발자 정책 관리, 다중 서비스 공유)이 이 프로젝트에서는 실현되지 않는다. 대신 "규칙이 30개를 넘거나 두 서비스 이상이 같은 정책을 공유하면 OPA로 옮긴다"는 재검토 조건을 ADR에 둔다.
- Cedar는 승인 권한(RBAC/ABAC) 부분만 떼어 쓰는 선택지로 비교한다.

출처
- https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/
- https://openpolicyagent.org/blog/note-from-teemu-tim-and-torin-to-the-open-policy-agent-community-2dbbfe494371
- https://github.com/open-policy-agent/opa/releases
- https://github.com/cedar-policy/cedar , https://github.com/cedar-policy/cedar-java
- https://www.cncf.io/projects/kyverno/ , https://github.com/kyverno/kyverno

---

## 7. IaC · GitOps · CI

### 7.1 후보 비교

| 후보 | 라이선스 | 상태(확인일 2026-12-18) | 비용 근거 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|---|
| Terraform | BUSL-1.1. Additional Use Grant: 제3자에게 호스팅·임베드 형태로 제공하지 않는 한 운영 사용 허용. Change License MPL 2.0(공개 4년 후) | — | CLI 0 | 자체 인프라 구축 용도는 라이선스상 문제없음. 자료·모듈 생태계 최대 | **채택** |
| OpenTofu | MPL-2.0 | CNCF Sandbox(2025-04-23 수락), v1.13.12(2026-12-17) | 0 | 기술적으로 거의 동등. 오픈소스 라이선스를 중시하면 선택 | **대안으로 비교** |
| Pulumi | Apache-2.0(엔진·CLI) | — | 0(셀프 백엔드 가능 여부는 원문 미확인) | 범용 언어 IaC. 팀 표준 도구가 아님 | **참고만** |
| AWS CDK | Apache-2.0(원문 미확인) | — | 0 | CloudFormation 종속, Helm·K8s 리소스를 함께 관리할 때 이점이 적음 | **제외** |
| Argo CD(자체 설치) | Apache-2.0(원문 미확인) | v3.6.7(2026-12-15), v3.7.0-rc1 | 클러스터 자원 | UI로 sync·rollback 이력을 보여 주기 좋음. S2(GitOps 이미지 패치) 데모에 직접 쓰임 | **채택** |
| EKS Capability for Argo CD(관리형) | 관리형 | Argo CD가 AWS 제어면에서 실행, IAM Identity Center 연동 | 서울: Capability 0.034799 USD/h(월 25.40, 계산) + Application당 0.001726 USD/h(10개면 월 12.60, 계산) | 운영 부담은 줄지만 노드에서 Argo CD를 직접 다루는 경험이 사라짐 | **대안으로 비교** |
| Flux | Apache-2.0(원문 미확인) | v2.10.2(2026-12-10) | 클러스터 자원 | CLI·CRD 중심이라 시연용 UI가 약함 | **대안으로 비교** |
| GitHub Actions + OIDC → AWS | — | 공식 가이드 | 장기 키 없음 | 정적 액세스 키 제거. 보안 프로젝트 CI로 필수 | **채택** |
| Infracost | Apache-2.0 | Infracost 2.0에서 CLI가 `infracost/cli`로 분리 | CLI 무료 여부는 원문 미확인 | PR마다 비용 차이를 보여 줘 "비용 고려"의 근거를 남김 | **채택** |

### 7.2 선택 이유 / 제외 이유와 주의점

- Terraform vs OpenTofu: 이 프로젝트에서 기능 차이로 갈리는 지점은 확인하지 못했다. 결정 근거는 라이선스 성격(BUSL vs MPL)과 자료량이다. 결정 근거를 ADR에 그대로 쓰면 된다.
- **GitHub OIDC 신뢰 정책 주의**
  - `sub` 조건을 브랜치(`repo:ORG/REPO:ref:refs/heads/main`) 또는 environment(`repo:ORG/REPO:environment:prod`)로 좁힌다.
  - **2026-07-15 이후 생성된 저장소(또는 opt-in)는 `sub`에 owner·repo의 불변 ID를 쓴다.** 예전 블로그 예시를 복사하면 AssumeRole이 실패할 수 있다.
  - 워크플로에는 `permissions: id-token: write`가 필요하다.
- Argo CD 자체 설치 시 kube-prometheus-stack CRD가 커서(`crd-prometheuses.yaml` 약 840KiB) Argo CD sync에 `ServerSideApply=true`가 필요하다(차트 README).

출처
- https://github.com/hashicorp/terraform , https://github.com/hashicorp/terraform/blob/main/LICENSE
- https://github.com/opentofu/opentofu , https://github.com/opentofu/opentofu/releases , https://www.cncf.io/projects/opentofu/
- https://github.com/pulumi/pulumi
- https://github.com/argoproj/argo-cd/releases
- https://docs.aws.amazon.com/eks/latest/userguide/argocd.html
- https://github.com/fluxcd/flux2/releases
- https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws
- https://github.com/infracost/infracost
- AWS Price List API 서울 AmazonEKS(Argo CD Capability 행)

---

## 8. 관측성

### 8.1 서울 공식 단가

| 항목 | 단가(USD) | EffectiveDate |
|---|---|---|
| AMP 메트릭 샘플 수집 | 처음 4천만 샘플 0, 이후 20억까지 0.90 / 1,000만 샘플 | 2026-10-01 |
| AMP 저장 | 처음 10GB 0, 이후 0.03 / GB-월 | 2026-10-01 |
| AMP 쿼리 | 처음 2,000억 샘플 0, 이후 0.10 / 10억 샘플 | 2026-10-01 |
| AMP 관리형 수집기 | 0.04 / 수집기·시간 | 2026-10-01 |
| Amazon Managed Grafana | Editor 9 / 월, Viewer 5 / 월 | 2026-01-01 |
| CloudWatch Container Insights(향상된 관측성) | 처음 10억 관측치 0.21 / 100만 관측치 | 2026-12-01 |
| CloudWatch 사용자 정의 메트릭 | 처음 1만 개 0.30 / 메트릭·월 | 서울 오퍼 |
| CloudWatch Logs 사용자 로그 수집(Standard) | 0.76 / GB | 2026-12-01 |
| CloudWatch Logs 저장 | 0.0314 / GB-월 | 2026-12-01 |

Container Insights 공식 예시(가격 페이지): 노드 10, 파드 20, 컨테이너 20 클러스터에서 월 246,412,800 관측치 × 0.21/100만 = **51.75 USD/월**(예시 단가 기준, 리전 표기 없음). 관측치 산정 기준(분당): 클러스터 1,720, 노드 68, 파드 138, 컨테이너 21 등.

AMP 계산 예시(가정: 활성 시계열 5,000개, 15초 스크레이프, 30일): 5,000 × 4 × 60 × 24 × 30 = 8억 6,400만 샘플. (864M − 40M) / 10M × 0.90 ≈ 74.16 USD/월. 예측이 아니라 가정 기반 산술이다. 실제 시계열 수는 vLLM·노드 익스포터 구성에 따라 크게 달라진다.

### 8.2 후보 비교

| 후보 | 라이선스 | 상태 | 비용 근거 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|---|
| kube-prometheus-stack(Prometheus Operator, Prometheus, Alertmanager, Grafana, node-exporter, kube-state-metrics) | Prometheus Apache-2.0(원문 미확인), Grafana AGPL-3.0-only | 차트 활성 | 클러스터 자원만 | vLLM `/metrics`(TTFT, 큐 대기 등)와 애플리케이션 메트릭을 같은 곳에서 수집. 내부망 이식성 높음 | **채택** |
| CloudWatch Logs(WAF 로그, EKS 제어면 로그) | 관리형 | — | 0.76/GB 수집, 0.0314/GB-월 저장 | WAF 로그 목적지로 자연스러움. 메트릭 전부를 보내지는 않음 | **채택(로그 한정)** |
| Amazon Managed Prometheus + Managed Grafana | 관리형 | — | 위 표 | Prometheus 운영(저장소, HA)을 줄임. 시계열이 늘면 비용이 선형 증가 | **대안으로 비교** |
| CloudWatch Container Insights | 관리형 | — | 관측치 0.21/100만 | 인프라 지표는 좋지만 vLLM 커스텀 지표·비교 실험 대시보드에는 Prometheus가 필요 | **참고만** |
| OpenTelemetry | Apache-2.0(원문 미확인) | 버전 미확인 | 0 | 트레이스(Spring→Python 에이전트→vLLM) 연결용 선택 과제 | **대안으로 비교**(범위 여유 시) |

선택 이유 / 제외 이유
- 실험 지표(TTFT, 토큰 처리량, 분석 p95)를 PromQL로 재현 가능하게 남기는 것이 핵심이다. 그래서 Prometheus 계열을 1차로 둔다.
- Grafana가 AGPL-3.0-only라는 점은 내부 사용에는 문제가 되지 않는다(배포·SaaS 제공이 아님). 다만 기획서 기술 스택 표에 라이선스를 적는다면 "Apache"로 쓰면 틀린다.
- self-host는 노드 자원(메모리)을 먹는다. CPU 노드 사이징 시 kube-prometheus-stack 몫을 따로 잡아야 한다. 차트 README에는 CPU·메모리 수치가 없다(**미확인**).

출처
- https://aws.amazon.com/cloudwatch/pricing/
- AWS Price List API 서울: AmazonPrometheus, AmazonGrafana, AmazonCloudWatch
- https://github.com/prometheus-community/helm-charts/tree/main/charts/kube-prometheus-stack
- https://github.com/grafana/grafana

---

## 9. Kubernetes NetworkPolicy 엔진 (EKS)

### 9.1 Amazon VPC CNI NetworkPolicy 사실관계

- 지원: VPC CNI **v1.21.0 이상**에서 표준·관리자 정책 모두 지원(사용자 가이드). What's New(2025-12-15)는 ClusterNetworkPolicy에 **v1.21.1 이상**을 요구한다. 두 문서의 표기가 다르므로 v1.21.1 이상을 쓴다.
- ClusterNetworkPolicy: `networking.k8s.aws/v1alpha1`. Admin tier(Deny → Accept → Pass 순, priority 낮은 숫자 먼저) → 네임스페이스 NetworkPolicy → Baseline tier → 기본 거부 순서로 평가한다. Admin의 Deny/Accept는 네임스페이스 정책이 뒤집을 수 없다.
- DNS(FQDN) 기반 정책은 **EKS Auto Mode가 띄운 EC2 인스턴스에서만** 지원된다.
- 제약(문서 명시)
  - EC2 Linux 노드만 지원. Fargate·Windows 노드는 불가.
  - 클러스터당 IPv4 또는 IPv6 중 하나만 적용.
  - 하나의 CIDR에 대한 포트·프로토콜 조합은 전체 정책을 합쳐 최대 24개.
  - Service 포트와 컨테이너 포트가 같아야 함.
  - 정책 에이전트는 파드를 "네임스페이스 + 이름의 마지막 하이픈 앞부분"으로 식별한다. 직접 만든 파드끼리 접두사가 겹치면 정책이 공유된다.
  - 기본 인터페이스(eth0)에만 적용되며 Multus 같은 체인 플러그인 인터페이스에는 적용되지 않음.
  - 서드파티 정책 엔진과 동시에 쓰면 안 되며, 제거 후 노드 교체를 권장한다.
  - Pod Identity/IRSA를 쓰는 파드는 IMDS에 접근하지 않는다. 인스턴스 역할을 쓰는 파드는 IMDS 차단 정책을 주의해야 한다.

### 9.2 후보 비교

| 후보 | 라이선스 | 상태(확인일 2026-12-18) | 비용 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|---|
| Amazon VPC CNI NetworkPolicy + ClusterNetworkPolicy | Apache-2.0(원문 미확인) | 2025-12 관리자 정책 추가 | 0(EKS 애드온) | S3 시나리오(비인가 통신 차단 + 필수 통신 유지)에 충분. 관리자 tier로 "executor도 못 여는 경계"를 표현 가능 | **채택** |
| Cilium (VPC CNI chaining) | Apache-2.0(원문 미확인) | 문서 예시 1.20.6 | 0 + 에이전트 자원 | L7 정책·Hubble 가시성이 매력. 그러나 chaining 모드에서는 L7 정책과 IPsec 암호화가 "제한적"이라고 문서에 적혀 있음. 기존 파드 재시작 필요 | **대안으로 비교** |
| Calico (VPC CNI + Calico 정책) | 원문 미확인 | 3.33 문서 | 0 + 에이전트 자원 | 문서: VPC CNI의 NetworkPolicy 기능과 "conflicts with Calico" — 둘 중 하나만 | **대안으로 비교** |
| netassert (연결 매트릭스 테스트) | Apache-2.0 | EKS·GKE·Calico에서 e2e, K8s 1.25~1.35 시험 | 0 | YAML 매트릭스(출발지·목적지·포트·기대 결과) → 임시 컨테이너 주입 → TAP 결과. S3 "적용 전/후 매트릭스" 증거로 적합. 단, 주입된 임시 컨테이너가 파드 스펙에 남음 | **채택** |
| cyclonus | 원문 미확인 | README: 공식 도구 개발은 kubernetes-sigs/network-policy-api로 이동 | 0 | 엔진 적합성 퍼징용. 이 프로젝트 목적(우리 정책 검증)과 다름 | **참고만** |

선택 이유 / 제외 이유
- VPC CNI 채택: 추가 컴포넌트가 없다. 관리자 정책으로 "필수 통신은 Admin Accept, 금지 통신은 Admin Deny, 나머지는 executor가 만드는 네임스페이스 정책"이라는 3계층을 만들 수 있다. 이 구조가 "AI가 과도한 권한을 갖지 않는다"는 기획 원칙을 네트워크 레벨에서 보여 준다.
- netassert의 임시 컨테이너 잔존 문제 때문에 검증 대상 파드는 롤링 재시작으로 정리하거나, 테스트 전용 프로브 Deployment를 쓴다.
- Cilium을 안 쓴 이유: L7 정책이 핵심 요구가 아니다. chaining에서는 L7이 제한된다고 문서에 나와 있다. Cilium 단독 CNI로 바꾸면 VPC CNI 기반 구성 전체를 다시 검증해야 한다.

출처
- https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy.html
- https://aws.amazon.com/about-aws/whats-new/2025/12/amazon-eks-enhanced-network-security-policies
- https://docs.cilium.io/en/stable/installation/cni-chaining-aws-cni/
- https://docs.tigera.io/calico/latest/getting-started/kubernetes/managed-public-cloud/eks
- https://github.com/controlplaneio/netassert
- https://github.com/mattfenwick/cyclonus

---

## 10. 시크릿 · 워크로드 ID (executor 최소 권한)

| 후보 | 라이선스 | 상태(확인일 2026-12-18) | 비용 근거 | 이 프로젝트 적합성 | 판정 |
|---|---|---|---|---|---|
| EKS Pod Identity | 관리형 | AWS 문서가 "가능하면 Pod Identity 권장" | 0 | 세션 태그(클러스터·네임스페이스·SA)로 ABAC 가능. STS 쿼터를 파드가 쓰지 않음. 역할 신뢰 정책을 클러스터마다 고칠 필요 없음 | **채택** |
| IRSA | 관리형 | EKS 외 환경(EKS Anywhere, 자체 K8s)도 지원 | 0 | 세션 태그 미지원("every Pod receives all of the permissions of the role"). 신뢰 정책 길이 제한(기본 2,048자, 보통 4개 관계) | **대안으로 비교** |
| AWS Secrets Store CSI Provider(ASCP) | Apache-2.0(원문 미확인) | EKS 애드온 `aws-secrets-store-csi-driver-provider`, Pod Identity(EKS 1.24+) 지원 | Secrets Manager 0.40/시크릿·월, 0.05/1만 API(서울) | 시크릿을 파일로 마운트. Kubernetes Secret 객체를 만들지 않아 etcd에 사본이 남지 않음 | **채택** |
| External Secrets Operator | Apache-2.0(원문 미확인) | 2025-08-13 릴리스 중단 발표 → 재개, v2.15.0(11-10) | 0 + 컨트롤러 | GitOps 친화(ExternalSecret CR). K8s Secret으로 동기화하므로 etcd에 사본 생성 | **대안으로 비교** |

선택 이유 / 제외 이유
- executor 서비스 계정 3개(WAF, GitOps, NetworkPolicy)를 분리한다. 각 SA에 Pod Identity association을 따로 둔다.
  - WAF executor: 특정 Web ACL ARN에만 `wafv2:GetWebACL`/`UpdateWebACL`.
  - GitOps executor: AWS 권한 없이 Git 토큰만.
  - NetworkPolicy executor: AWS 권한 없이 K8s RBAC로 특정 네임스페이스의 `networkpolicies`만.
  - 세션 태그(`kubernetes-namespace`, `kubernetes-service-account`)를 IAM 조건에 쓰면 한 역할을 잘못 공유해도 권한이 넓어지지 않는다.
- ASCP를 ESO보다 앞에 둔 이유: AWS 공식 애드온이라 설치 경로가 짧다. 시크릿이 K8s Secret으로 복제되지 않는다. ESO의 2025년 유지보수 중단 이력도 보수적으로 반영했다(현재는 릴리스 재개 확인).
- 노드 인스턴스 역할에 권한을 주는 방식은 제외한다. 노드의 모든 파드가 같은 권한을 갖게 된다.

출처
- https://docs.aws.amazon.com/eks/latest/userguide/service-accounts.html
- https://docs.aws.amazon.com/secretsmanager/latest/userguide/ascp-eks-installation.html
- https://github.com/external-secrets/external-secrets/releases
- https://infisical.com/blog/external-secrets-operator-paused (중단 경위, 경쟁사 블로그이므로 참고만)
- AWS Price List API 서울: AWSSecretsManager

---

## 11. 고정비 감 잡기 (계산, 사용 패턴은 가정)

가정: EKS 1개, t3.medium 2대 상시, g6.xlarge 월 176시간, NAT 1개, ALB 1개(LCU 제외), RDS db.t4g.small 1대, WAF(현재 요금, ACL 1 + 룰 10 + 관리형 그룹 1 + 요청 100만). 스토리지·데이터 전송·로그·LCU는 제외했다.

| 항목 | 월 금액(USD, 계산) |
|---|---|
| EKS 제어면 | 73.00 |
| t3.medium × 2 | 75.92 |
| g6.xlarge × 176h | 174.17 |
| NAT Gateway(시간분) | 43.07 |
| ALB(시간분) | 16.43 |
| RDS db.t4g.small | 37.23 |
| AWS WAF | 16.60 |
| 합계 | 436.42 |

이 표는 가정에 의존한다. 실제 청구액은 Infracost(PR 단위)와 AWS Cost Explorer(일 단위)로 따로 확인해야 한다. GPU를 24시간 켜 두면 g6.xlarge만 722.41 USD가 되어 합계가 거의 두 배가 된다.

---

## 미확인

1. **Internal ALB + AWS WAF 실제 연결 동작**: 문서상 금지 조항은 없고 FAQ는 내부 리소스 보호를 언급한다. re:Post·Knowledge Center의 명시 사례는 찾지 못했다. 1주차에 Terraform으로 실측해야 한다.
2. WAF 로그에 적용되는 CloudWatch/S3/Firehose 단가 행. 서울 오퍼에 후보 행이 여러 개다(0.25~0.76 USD/GB). 목적지별 전달 지연과 `aws-waf-logs-` 접두사 요구도 원문 미확인.
3. 서울 g6.xlarge Spot 가용성·가격(서드파티 집계에서 "NA").
4. EKS Auto Mode의 ALB(IngressClass)에 WAF를 연결하는 방식과 Auto Mode의 시간당 요금이 리전별로 다른지 여부(서울 값은 Price List에서 확인했으나 가격 페이지는 리전 차이를 언급하지 않음).
5. ALB의 클라이언트 측 HTTP/2 지원 여부(SSE 6연결 제한 회피 여부).
6. PostgreSQL 기본 FTS의 한국어 처리 품질. RDS에서 쓸 수 있는 한국어 형태소 확장이 있는지.
7. pgmq를 RDS에서 SQL-only 방식으로 설치할 때의 제약. ParadeDB pg_search의 RDS 설치 가능 여부.
8. JobRunr OSS와 Pro의 기능 경계.
9. Infracost CLI의 무료 범위와 OpenTofu 지원 여부.
10. EKS Capability for Argo CD 사용 시 IAM Identity Center가 필수인지 여부.
11. Karpenter, Spring Boot, Next.js, React, Prometheus, OpenTelemetry, Argo CD, Flux, AWS CDK, VPC CNI, Cilium, Calico, cyclonus, ASCP, ESO, Spring Modulith, OWASP CRS의 라이선스 원문(이번 조사에서는 저장소 페이지 표기를 확인하지 못했거나 열지 않았다).
12. kube-prometheus-stack 기본 구성의 CPU·메모리 요구량.
13. RDS PostgreSQL 스토리지·백업 단가, EBS gp3 단가(이번 조회 범위 밖).
14. Pulumi의 셀프 관리 백엔드(S3) 사용 가능 여부(문서 미조회).
