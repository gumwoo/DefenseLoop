# DefenseLoop 개발 계획

- 작성일: 2026-12-18
- 전제: 1인 개발, 주 40시간 안팎, 2026-12-21(월) 시작, 10주(2027-02-26 종료)
- 기준 문서: 범위·설계는 [기획서 v0.4](DefenseLoop_프로젝트_기획서_v0.4.md), 기술 선택은 [기술 선택 근거](DefenseLoop_기술선택_근거.md). 이 계획은 두 문서의 15절 로드맵을 날짜와 작업 단위로 풀어 쓴 것이다. 범위가 바뀌면 이 계획이 아니라 기준 문서를 먼저 고친다.
- 비용 숫자는 모두 계산값이다. 실측 비용은 매주 금요일 Cost Explorer 값으로 따로 기록한다.

## 1. 마일스톤

| 마일스톤 | 날짜 | 완료 기준 | 완료 기준 우선순위(기획서 15절) |
|---|---|---|---|
| M1 규칙 기반 S1 루프 | 2027-01-08 (3주 끝) | AI 없이 규칙만으로 S1 루프가 로컬에서 끝까지 돈다(검사 → 사건 → 정책 후보 → 결정적 검증 → 승인 → 적용 → 재검증 → 롤백). AWS 미니 스택에서 WAF executor의 `LockToken` 충돌 처리, 전파 대기, 로그 기준 판정을 실측했다 | 1번의 뼈대 |
| M2 근거 기반 분석 | 2027-01-15 (4주 끝) | RAG와 평가 하네스(근거 ID 유효성·해석 정확도·대응 추천 정확도)가 golden set v1에서 돈다. A2·A3 기준 결과가 나왔다. 워커 강제 종료 시험에서 중복 적용 0건, 유실 0건 | 2번의 기준선 |
| M3 자체 모델 통합·1차 시연 | 2027-01-29 (6주 끝) | EKS 1회차 검증 완료(IAM·NetworkPolicy·GitOps·vLLM 서빙 경로). 자체 모델(로컬은 양자화 모델)로 S1 end-to-end + S2·S3 최소 사례. 1차 시연 녹화 | 1번 완료 |
| M4 파인튜닝 비교 | 2027-02-12 (8주 끝) | bf16 LoRA 어댑터 학습, A4·A5 동일 조건 비교, hold-out 계열 평가, 릴리스 게이트. 채택 여부 결정과 근거 기록 | 2번 완료 |
| M5 최종 측정 | 2027-02-19 (9주 끝) | EKS 2회차에서 실험 B·C 최종 측정(g6·g5 포함), S1~S3 시연 기록 | 3번 |
| M6 마감 | 2027-02-26 (10주 끝) | 실험 아카이브, ADR, README, 포트폴리오 시연 | — |

일정이 밀리면 기획서 15절의 완료 기준 우선순위대로 뒤에서부터 줄인다(4 선택 → 3 권장 순).

## 2. 저장소 구조

단일 저장소(monorepo)로 시작한다. 로컬과 AWS는 같은 코드와 매니페스트를 쓰고 차이는 오버레이와 설정으로만 둔다.

```
defenseloop/
├─ apps/console/            # Next.js 정적 export
├─ services/control-plane/  # Spring Boot: 상태 머신, 작업 큐, 검증기, executor, SSE
├─ services/agent/          # Python: RAG, 모델 호출(OpenAI 호환 API), 구조화 출력
├─ services/collector/      # KEV·EPSS·cvelistV5·NVD 수집 (control-plane 모듈로 시작해도 됨)
├─ deploy/
│  ├─ base/                 # 공통 매니페스트
│  ├─ overlays/local/       # kind, Coraza, Ollama 엔드포인트, 개발용 Secret
│  ├─ overlays/aws/         # EKS, ALB, Pod Identity, ASCP, vLLM + 사이드카 프록시
│  └─ argocd/               # Application 정의
├─ policies/                # ClusterNetworkPolicy, VAP, 허용 템플릿
├─ waf/                     # Coraza·CRS 설정, AWS WAF 규칙 템플릿
├─ infra/terraform/
│  ├─ mini-stack/           # ALB + WAF + 소형 대상 (EKS·NAT·RDS·GPU 없음)
│  ├─ eks-stack/            # 전체 스택
│  └─ gpu-standalone/       # 학습·평가용 GPU 단독 인스턴스
├─ eval/                    # 라벨 기준서, golden set, hold-out, 평가 하네스
├─ experiments/             # 실험 A·B·C 실행기와 결과(환경 필드 포함)
├─ scripts/                 # aws-leftover-check 등 회차 종료 점검
└─ docs/adr/                # ADR
```

## 3. 주차별 계획

각 주의 "완료 기준"을 금요일에 확인하고, 못 끝낸 항목은 다음 주로 넘기지 말고 1절의 우선순위로 판단한다.

### 1주 (12-21 ~ 12-25): 기반과 선행 요청

12-25(성탄절)는 쉬는 날로 잡았다.

| 날짜 | 작업 |
|---|---|
| 12-21 (월) | 저장소(`gumwoo/DefenseLoop`, 공개) 설정: main 보호 규칙(PR·CI 필수, 승인 필수 없음), Dependabot·CodeQL·Secret scanning/push protection 켜기, PR 템플릿, Milestones M1~M6. 2절 골격, CI 골격(Action은 커밋 SHA 고정). GitHub Flow로 첫 PR부터 진행. AWS SSO 재로그인, AWS Budgets 알림, **GPU 쿼터 증가 요청**(G·VT 온디맨드, g6.xlarge·g5.xlarge 동시 사용을 고려해 8 vCPU), NVD API 키 신청 |
| 12-22 (화) | 로컬 환경: `.wslconfig` 메모리 상한 조정, kind 클러스터, NetworkPolicy 동작 확인(허용·차단 1쌍), PostgreSQL + pgvector, Juice Shop, Juice Shop 앞단 Coraza + CRS. Windows에 Ollama 설치, Qwen3-4B-Instruct-2507 양자화 모델로 `response_format`(json_schema) 요청 시험 |
| 12-23 (수) | DB 스키마 v1(Flyway): 자산, 사건, 근거, 정책 버전(사양 스냅샷·해시), 작업(lease 필드 포함), 감사 로그, outbox. 상태 머신 상태·전이 표 |
| 12-24 (목) | 정상/위험 요청 세트 v0(Juice Shop OpenAPI 기반, 시험 ID 헤더, manifest), 라벨 기준서 초안, 초기 평가 데이터 크기 결정. mini-stack Terraform 작성과 `plan` |

- 완료 기준: 로컬 kind에서 Juice Shop + Coraza가 돌고 요청 세트가 실행된다. GPU 쿼터·NVD 키 요청이 제출됐다. 스키마 마이그레이션이 CI에서 통과한다.
- 사용자가 직접 할 일: AWS 콘솔 로그인, 쿼터 증가 요청 제출, NVD 키 수신 메일 확인.

### 2주 (12-28 ~ 01-01): 백엔드 상태 머신·수집·UI

01-01(신정)은 쉬는 날로 잡았다.

- 상태 전이(`UPDATE … WHERE state = :expected`), 작업 청구(`SKIP LOCKED` + lease 기록), outbox(Spring Modulith), SSE(heartbeat, `Last-Event-ID`)
- WAF 로그 수집: 로컬은 Coraza 감사 로그, AWS는 WAF 로그 형식을 같은 내부 이벤트로 정규화
- 콘솔: 사건 목록·타임라인, 승인 화면(REST POST)
- 결정적 검증기 v1(JSON Schema + Java 규칙, 표 기반 테스트)
- 완료 기준: 수동으로 넣은 사건이 상태 머신을 따라 승인까지 가고 콘솔에 실시간으로 보인다. 모든 전이가 감사 로그에 남는다.

### 3주 (01-04 ~ 01-08): WAF executor와 S1 규칙 기반 루프 → M1

- WAF 어댑터 인터페이스(조회·적용·검증·롤백) + Coraza 구현 + AWS 구현(`GetWebACL` → 스냅샷·해시 → `UpdateWebACL` with `LockToken` → `NextLockToken` 기록)
- **AWS 미니 스택 회차**: Internal ALB + WAF 연결 실측, 전파 대기 시간 측정, 콘솔에서 동시 변경을 일으켜 `WAFOptimisticLockException` → `MANUAL_REQUIRED` 경로 확인, 롤백 해시 조건 확인
- 로그 기준 판정기: 시험 ID로 요청-로그 연결, `action`·`terminatingRuleId`·`nonTerminatingMatchingRules` 판정. WAF 로그에 요청 헤더가 남는지 이 회차에서 확인
- 완료 기준: M1

### 4주 (01-11 ~ 01-15): RAG·기준 모델·작업 복구 → M2

- 수집기: KEV, EPSS, cvelistV5(CISA-ADP), NVD 보조. 증분 수집과 출처·수집 시각 기록
- RAG: bge-m3(TEI, 로컬은 CPU 또는 작은 배치로 확인), pgvector + FTS + RRF, 근거 ID 체계
- golden set v1과 평가 하네스(세 지표 + 제한 준수), A2(고정 규칙)·A3(외부 API, 비식별 입력) 기준 결과
- 작업 복구: heartbeat 연장, 만료 재청구, fencing, 외부 호출 전 의도 기록, reconcile. 로컬에서 워커 강제 종료 시험
- 완료 기준: M2

### 5주 (01-18 ~ 01-22): 자체 LLM 서빙과 EKS 1회차

- 로컬: 에이전트를 자체 모델(Ollama) 경로로 연결, 서빙 경로를 확인할 때는 WSL2 vLLM
- vLLM + 사이드카 프록시 매니페스트(루프백 바인딩, 추론·메트릭 포트 분리), 노출 경로 점검 스크립트(릴리스 게이트용)
- **EKS 1회차**(1-20 ~ 1-22 안에서): eks-stack apply → Pod Identity·ASCP, ClusterNetworkPolicy 3계층, VAP, Argo CD sync, GPU 노드 0→1, vLLM bf16 기동과 프록시 경유 호출, `/invocations` 등 비허용 경로 차단 확인 → destroy
- 완료 기준: 위 항목이 EKS에서 확인됐고 결과와 가동 시간이 기록됐다. 노드·애드온 구성이 2일 이상 밀리면 근거 문서 2-1에 따라 Auto Mode 전환을 검토한다.

### 6주 (01-25 ~ 01-29): 플랫폼 통합 → M3

- S1 end-to-end를 자체 모델로 연결, S2(이미지 재검사 → GitOps 패치 → 헬스체크 → 롤백) 최소 사례, S3(netassert 매트릭스 → 정책 후보 → 적용 → 전체 매트릭스 재검증) 최소 사례
- EKS 1회차에서 나온 문제 반영(로컬 재현 가능한 것만)
- 1차 시연 녹화
- 완료 기준: M3

### 7주 (02-01 ~ 02-05): 학습 데이터와 학습 파이프라인

- 학습 데이터 검토·분할(hold-out 계열 분리), 데이터 누출 검사, 모델/데이터 카드
- 로컬 QLoRA(Qwen3-4B-Instruct-2507)로 데이터 형식·학습 루프·어댑터 로드 확인. 실제 VRAM·RAM 사용량 기록
- **GPU 학습 회차**: gpu-standalone(또는 GPU 대여)에서 bf16 LoRA 학습. MLflow에 설정·데이터 버전·결과 기록
- 2-01부터 AWS WAF 요금 체계가 바뀌므로 이후 회차 비용을 새 요금으로 다시 계산한다.
- 완료 기준: bf16 LoRA 어댑터 1개 이상이 학습됐고 vLLM `--lora-modules`로 로드된다.

### 8주 (02-08 ~ 02-12): A4·A5 비교와 릴리스 게이트 → M4

설 연휴가 이 주에 걸칠 수 있다(정확한 날짜는 확인 필요). 연휴를 빼고 일정이 모자라면 10주 버퍼를 먼저 쓴다.

- 같은 GPU·bf16·서빙 설정·평가 데이터로 A4·A5 평가, hold-out 계열 평가
- shadow 평가, 모델 버전 전환·롤백, 릴리스 게이트(제한 준수·근거 지표·노출 경로 점검)
- 완료 기준: M4. A5가 A4보다 나쁘거나 hold-out에서 개선이 없으면 A4를 채택하고 원인을 기록한다.

### 9주 (02-15 ~ 02-19): EKS 2회차와 최종 측정 → M5

- **EKS 2회차**: 실험 B(AWS WAF 방어 효과·오탐·p95·오류율), 실험 C(g6·g5 처리량·TTFT·큐 대기·성공 1건당 비용, 장애 주입: 모델 Pod 종료·OOM·워커 강제 종료), S1~S3 시연 기록 → destroy
- 요청은 기획서 6절의 속도 상한과 총량 안에서만 보낸다.
- 완료 기준: M5

### 10주 (02-22 ~ 02-26): 버퍼와 마감 → M6

- 실패 재현·재측정(필요할 때만 EKS 재회차), 실험 아카이브, ADR 정리, README, 포트폴리오 시연

## 4. AWS 사용 회차와 시간 상한

| 회차 | 날짜 | 구성 | 시간 상한 |
|---|---|---|---|
| 미니 스택 | 12-24 `plan`, 01-04 ~ 01-08 사용 | ALB + WAF + 소형 대상 | 사용하는 날만 apply, 매일 destroy |
| EKS 1회차 | 01-20 ~ 01-22 | 전체 스택 | 전체 스택 48시간, GPU 8시간 |
| GPU 학습·평가 | 02-02 ~ 02-11 | GPU 단독 인스턴스 또는 GPU 대여 | GPU 40시간 |
| EKS 2회차 | 02-15 ~ 02-18 | 전체 스택 + GPU(g6, g5) | 전체 스택 72시간, GPU 24시간(g6 16, g5 8) |

계산(실측 아님): 전체 스택 120시간 기반 43.11 USD + GPU 72시간(g6.xlarge 기준) 71.25 USD = 114.36 USD, g5 8시간 차액 1.98 USD를 더하면 116.34 USD. 미니 스택, 스토리지·전송·로그, GPU 대여 비용, 2-01 이후 WAF 요금 변경은 포함하지 않았다. 기획서 15절의 예산(GPU 48~72시간) 안이다.

회차 규칙:
- 회차 시작 전에 이 표의 상한을 확인하고, 끝나면 실제 가동 시간을 기록한다.
- 종료 절차: Ingress·LoadBalancer Service·PVC 삭제 → `terraform destroy` → `scripts/aws-leftover-check`로 로드밸런서·EBS·NAT·EIP·RDS 스냅샷이 남지 않았는지 확인.
- GPU 쿼터가 EKS 1회차(01-20) 전까지 승인되지 않으면, 1회차는 GPU 없이 진행하고 학습은 GPU 대여로 돌린다.

## 5. 매주 반복

- 월: 이번 주 완료 기준 확인, 필요한 AWS 회차 일정 확정
- 금: 완료 기준 점검, 실측 비용 기록(Cost Explorer), 남은 AWS 리소스 점검, 결정한 것이 있으면 ADR, 근거 문서와 어긋난 결정이 있으면 근거 문서 갱신
- 데이터: 라벨링은 매주 조금씩 계속한다. 7주에 몰아서 만들지 않는다.

## 6. 위험과 대응

| 위험 | 신호 | 대응 |
|---|---|---|
| GPU 쿼터 승인 지연 | 01-15까지 미승인 | EKS 1회차는 GPU 없이, 학습·평가는 GPU 대여 |
| EKS 구성 지연 | 1회차에서 노드·애드온 구성이 2일 이상 지연 | Auto Mode 전환 검토(근거 문서 2-1) |
| RAM 16GB 부족 | WSL 메모리 압박으로 kind·DB·모니터링 동시 실행 불가 | 단계별로 필요한 구성 요소만 실행, kind → k3d 검토 |
| 학습 데이터 부족·품질 미달 | 7주 시작 시 라벨 기준을 통과한 데이터가 목표에 못 미침 | A5를 파일럿 규모로 축소하고 사실과 원인을 기록(기획서 15절 2번) |
| 로컬과 AWS 동작 차이 | EKS 회차에서 로컬과 다른 결과 | 차이를 기록하고 AWS 결과를 기준으로 삼음. 로컬 대응이 필요한 것만 반영 |
| 비용 초과 | 주간 실측 비용이 4절 계산의 해당 주 몫을 넘음 | 다음 회차 상한 축소, 원인(남은 리소스 등) 확인 |

## 7. 아직 정하지 않은 것

- 공개 저장소에 올릴 데이터의 라이선스 확인(CTIBench 등 NC-SA 데이터는 평가 전용이라 저장소에 원본을 올리지 않는다)
- 초기 평가 데이터 크기(1주 차에 결정)
- GPU 대여 서비스를 쓸 경우 어느 서비스인지(가격·데이터 반출 조건 확인 후)
