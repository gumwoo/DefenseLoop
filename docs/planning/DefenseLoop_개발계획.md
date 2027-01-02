# DefenseLoop 개발 계획

- 작성일: 2026-12-18
- 전제: 1인 개발. 날짜를 정하지 않고 단계 순서대로 최대한 빨리 진행한다. 한 단계의 완료 기준을 채우면 바로 다음 단계로 넘어간다.
- 기준 문서: 범위·설계는 [기획서 v0.4](DefenseLoop_프로젝트_기획서_v0.4.md), 기술 선택은 [기술 선택 근거](DefenseLoop_기술선택_근거.md). 이 계획은 두 문서의 15절 로드맵을 작업 단위와 순서로 풀어 쓴 것이다. 범위가 바뀌면 이 계획이 아니라 기준 문서를 먼저 고친다.
- 비용 숫자는 모두 계산값이다. 실측 비용은 AWS 회차가 끝날 때마다 Cost Explorer 값으로 따로 기록한다.

## 1. 마일스톤

| 마일스톤 | 끝나는 단계 | 완료 기준 | 완료 기준 우선순위(기획서 15절) |
|---|---|---|---|
| M1 규칙 기반 S1 루프 | 3단계 | AI 없이 규칙만으로 S1 루프가 로컬에서 끝까지 돈다(검사 → 사건 → 정책 후보 → 결정적 검증 → 승인 → 적용 → 재검증 → 롤백). AWS 미니 스택에서 WAF executor의 `LockToken` 충돌 처리, 전파 대기, 로그 기준 판정을 실측했다 | 1번의 뼈대 |
| M2 근거 기반 분석 | 4단계 | RAG와 평가 하네스(근거 ID 유효성·해석 정확도·대응 추천 정확도)가 golden set v1에서 돈다. A2·A3 기준 결과가 나왔다. 워커 강제 종료 시험에서 중복 적용 0건, 유실 0건 | 2번의 기준선 |
| M3 자체 모델 통합·1차 시연 | 6단계 | 역할별로 나눠 띄운 이미지로 kind에서 권한 차단·장애 복구·로그 폭주·프롬프트 인젝션 시험을 마쳤다(기획서 13절). 자체 모델(로컬은 양자화 모델)로 S1 end-to-end + S3 최소 사례. 1차 시연 녹화 | 1번(로컬) |
| M4 파인튜닝 비교 | 8단계 | bf16 LoRA 어댑터 학습, A4·A5 동일 조건 비교, hold-out 계열 평가, 릴리스 게이트. 채택 여부 결정과 근거 기록 | 2번 완료 |
| M5 최종 측정 | 9단계 | EKS 회차(기본 한 번)에서 IAM·NetworkPolicy·vLLM 서빙 경로 확인, 6단계 시험 반복, EKS 재생성과 DB 스냅샷 복구 확인, 실험 B·C 최종 측정(g6·g5 포함), S1·S3 시연 기록 | 1번 완료, 3번 |
| M6 마감 | 10단계 | 실험 아카이브, ADR, README, 포트폴리오 시연 | — |

범위를 줄여야 하면 기획서 15절의 완료 기준 우선순위대로 뒤에서부터 줄인다(4 선택 → 3 권장 순).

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
│  ├─ overlays/aws/         # EKS, Pod Identity, vLLM + 사이드카 프록시
│  └─ argocd/               # Application 정의(S2를 할 때)
├─ policies/                # 허용 템플릿, 정상 요청에 걸린 규칙, 통신 매트릭스, ClusterNetworkPolicy, VAP
├─ waf/                     # Coraza·CRS 설정, AWS WAF 규칙 템플릿
├─ infra/terraform/
│  ├─ mini-stack/           # ALB + WAF + 소형 대상 (EKS·NAT·RDS·GPU 없음)
│  ├─ mgmt-base/            # 관리 VPC, RDS, VPC 연결 (EKS와 상태를 나눔)
│  ├─ eks-stack/            # EKS, CPU·GPU 노드 그룹, Pod Identity
│  └─ gpu-standalone/       # 학습·평가용 GPU 단독 인스턴스
├─ eval/                    # 라벨 기준서, golden set, hold-out, 평가 하네스
├─ training/                # LoRA 학습 레코드와 생성기, 데이터 카드
├─ experiments/             # 실험 A·B·C 실행기와 결과(환경 필드 포함)
├─ scripts/                 # aws-leftover-check 등 회차 종료 점검
└─ docs/adr/                # ADR
```

## 3. 단계별 계획

단계는 순서만 정한다. 각 단계의 "완료 기준"을 채우면 바로 다음 단계로 넘어가고, 막힌 항목은 1절의 우선순위로 판단한다. 같은 단계 안의 작업 순서는 바꿔도 된다.

### 1단계: 기반과 선행 요청

| 묶음 | 작업 |
|---|---|
| 저장소·계정 | 저장소(`gumwoo/DefenseLoop`, 공개) 설정: main 보호 규칙(PR·CI 필수, 승인 필수 없음), Dependabot·CodeQL·Secret scanning/push protection 켜기, PR 템플릿, Milestones M1~M6. 2절 골격, CI 골격(Action은 커밋 SHA 고정). GitHub Flow로 첫 PR부터 진행. AWS 로그인(`aws login`), **GPU 쿼터 증가 요청**(G·VT 온디맨드, g6.xlarge·g5.xlarge 동시 사용을 고려해 8 vCPU), NVD API 키 신청 |
| 로컬 환경 | 로컬 환경: `.wslconfig` 메모리 상한 조정, kind 클러스터, NetworkPolicy 동작 확인(허용·차단 1쌍), PostgreSQL + pgvector, Juice Shop, Juice Shop 앞단 Coraza + CRS. Windows에 Ollama 설치, Qwen3-4B-Instruct-2507 양자화 모델로 `response_format`(json_schema) 요청 시험 |
| DB·상태 머신 | DB 스키마 v1(Flyway): 자산, 사건, 근거, 정책 버전(사양 스냅샷·해시), 작업(lease 필드 포함), 감사 로그, outbox. 상태 머신 상태·전이 표 |
| 요청 세트·미니 스택 | 정상/위험 요청 세트 v0(Juice Shop 라우트·화면 흐름 기반, 시험 ID 헤더, manifest), 라벨 기준서 초안, 초기 평가 데이터 크기 결정. mini-stack Terraform 작성과 `plan` |

- 완료 기준: 로컬 kind에서 Juice Shop + Coraza가 돌고 요청 세트가 실행된다. GPU 쿼터·NVD 키 요청이 제출됐다. 스키마 마이그레이션이 CI에서 통과한다.
- 사용자가 직접 할 일: AWS 콘솔 로그인, 쿼터 증가 요청 제출, NVD 키 수신 메일 확인.

### 2단계: 백엔드 상태 머신·수집·UI

- 상태 전이(`UPDATE … WHERE state = :expected`), 작업 청구(`SKIP LOCKED` + lease 기록), outbox(Spring Modulith), SSE(heartbeat, `Last-Event-ID`)
- WAF 로그 수집: 로컬은 Coraza 감사 로그, AWS는 WAF 로그 형식을 같은 내부 이벤트로 정규화
- 콘솔: 사건 목록·타임라인, 승인 화면(REST POST)
- 결정적 검증기 v1(JSON Schema + Java 규칙, 표 기반 테스트)
- 완료 기준: 수동으로 넣은 사건이 상태 머신을 따라 승인까지 가고 콘솔에 실시간으로 보인다. 모든 전이가 감사 로그에 남는다.

### 3단계: WAF executor와 S1 규칙 기반 루프 → M1

- WAF 어댑터 인터페이스(조회·적용·검증·롤백, 읽은 정책 해석) + Coraza 구현 + AWS 구현(`GetWebACL` → 스냅샷·해시 → `UpdateWebACL` with `LockToken` → `NextLockToken` 기록)
- **AWS 미니 스택 회차**: Internal ALB + WAF 연결 실측, 전파 대기 시간 측정, 콘솔에서 동시 변경을 일으켜 `WAFOptimisticLockException` → 변경분을 다시 정하고 다시 승인받는 경로 확인, 롤백 해시 조건 확인
- 로그 기준 판정기: 시험 ID로 요청-로그 연결, `action`·`terminatingRuleId`·`nonTerminatingMatchingRules` 판정. WAF 로그에 요청 헤더가 남는지 이 회차에서 확인
- 미니 스택 회차에서 요청 세트를 AWS WAF로 보내기 전에 hold-out 계열을 고른다(`eval/dataset-size.md` 4절)
- 완료 기준: M1

### 4단계: RAG·기준 모델·작업 복구 → M2

- 수집기: KEV, EPSS, cvelistV5(CISA-ADP), NVD 보조. 증분 수집과 출처·수집 시각 기록
- RAG: bge-m3(TEI, 로컬은 CPU 또는 작은 배치로 확인), pgvector + FTS + RRF, 근거 ID 체계
- golden set v1과 평가 하네스(세 지표 + 제한 준수), A2(고정 규칙)·A3(외부 API, 비식별 입력) 기준 결과
- 작업 복구: heartbeat 연장, 만료 재청구, fencing, 외부 호출 전 의도 기록, reconcile. 로컬에서 워커 강제 종료 시험
- 완료 기준: M2

### 5단계: 자체 LLM 서빙과 역할 분리

- control-plane 이미지를 설정(프로필)만 바꿔 control-plane, 로그 수집기, WAF 실행기, 취약점 수집기로 따로 띄운다. 취약점 수집기는 로컬 기본 구성에는 띄우지 않는다. 역할을 나누는 설정과 이미지, kind 매니페스트는 만들었다(`docs/design/process-roles.md`). NetworkPolicy 실행기는 S3를, GitOps 실행기는 S2를 만들 때 각각 다른 Pod로 더한다. NetworkPolicy 실행기는 시험용 kind에 올려 봤다([결과](../../experiments/run-kind-network-policy/README.md#결과)). 실행기마다 작업 종류와 DB 권한을 나눠 자기 작업만 가져간다. 에이전트도 컨테이너 이미지로 띄운다.
- 역할별 DB 계정을 기획서 4절의 권한 표대로 좁힌다. 계정과 권한은 만들었다(`docs/design/process-roles.md`). 마이그레이션은 테이블 소유 계정으로 control-plane Pod의 초기화 컨테이너에서만 돌리고, 앱 컨테이너는 스키마 버전만 확인한다. 근거 문서 색인은 에이전트 이미지로, 문서를 바꿨을 때 사람이 따로 돌리며 DB 계정도 따로 둔다.
- 모델이 답하지 못하면 규칙 분석으로 넘기는 기능은 4단계에서 에이전트를 control-plane과 이을 때 만들었다(`docs/design/analysis-agent.md`).
- 로컬: 에이전트를 자체 모델(Ollama) 경로로 연결, 서빙 경로를 확인할 때는 WSL2 vLLM
- vLLM + 사이드카 프록시 매니페스트(루프백 바인딩, 추론·메트릭 포트 분리), 노출 경로 점검 스크립트(릴리스 게이트용)
- 완료 기준: kind에서 역할별 Pod가 각자의 서비스 계정과 DB 계정으로 떠서 규칙 기반 S1 루프가 끝까지 돈다. 에이전트가 자체 모델을 부른다.

### 6단계: 플랫폼 통합 → M3

- S1 end-to-end를 자체 모델로 연결(kind에서 양자화 모델의 대응안을 승인해 `RESOLVED`까지 돌렸다. 되돌리기는 이 경로로 보지 않았다, [결과](../../experiments/run-local-roles/README.md#모델의-대응안을-승인해-끝까지-보내기)), S3(통신 매트릭스 시험 → 정책 후보 → 적용 → 전체 매트릭스 재검증) 최소 사례(시험용 kind에서 규칙 분석으로 `RESOLVED`와 되돌리기까지 돌렸다, [결과](../../experiments/run-kind-network-policy/README.md#결과))
- S4(대량 조회 탐지)는 2026-12-28에 더했다. kind의 Coraza에 요청을 보내 사건이 생기는 것까지 봤다. AWS WAF로는 아직 보지 않았다([대량 조회로 사건 만들기](../design/lookup-incident.md#확인한-것)). 2026-12-29에 토큰에 적힌 계정 번호를 세는 것을 더했다. 이것도 kind의 Coraza에 서명 없는 토큰을 보내 사건이 생기는 것까지 봤고, AWS WAF로는 아직 보지 않았다([확인한 것](../design/account-access-incident.md#확인한-것)).
- 선택: S3를 마친 뒤 S2(이미지 재검사 → GitOps 패치 → 헬스체크 → 롤백) 최소 사례. Argo CD와 함께 kind에서 먼저 확인하고, 통과하면 EKS 회차에도 올린다.
- **kind 시험**(항목과 기준은 기획서 13절 "인프라 검증")
  - 권한 차단: 에이전트 Pod에서 인터넷, AWS API, 실행기를 불러 모두 막히는지. ClusterNetworkPolicy는 kind에 따로 설치해야 하고, API 그룹이 EKS와 달라 매니페스트도 따로 둔다(근거 문서 3-2). kind에서 시험했다([결과](../../experiments/run-kind-isolation/README.md)).
  - 장애 복구: 실행기를 노드마다 하나씩 두 개 띄우고, 적용하는 중에 Pod와 노드를 죽인다. 다른 실행기가 lease(30초)가 지난 뒤 이어받는지 본다. 모델이 꺼졌을 때 규칙 분석으로 넘어가는지도 본다. 노드가 셋인 kind를 따로 만들어 시험했다([결과](../../experiments/run-kind-failover/README.md)). 결과를 커밋하는 중에 노드의 통신만 끊기면 이어받지 못해, DB와 JDBC의 시간 제한을 기본 구성에 넣었다([TS-007](../troubleshooting/TS-007-db-cut-leaves-lock-and-stuck-worker.md)). 고친 앱으로 통신을 끊는 시험은 kind에서 다시 하지 않았다. 두 제한이 걸리는 것은 봤다([결과](../../experiments/run-kind-network-policy/README.md#결과)).
  - 프롬프트 인젝션: 로그에 지시문을 넣는다. 모델이 속은 답을 내도 권한 밖 변경이 0건인지 본다. kind에서 시험했다([결과](../../experiments/run-kind-prompt-injection/README.md)).
  - 로그 폭주: 가짜 로그 서버로 초당 200건을 10분 보낸다(목표). 가짜 서버도 CloudWatch Logs처럼 호출을 초당 10회, 페이지를 1MB로 제한한다. 앱은 시험용 프로필(`flood`)로 띄워 가짜 서버를 읽게 한다([쓰는 법](../../experiments/run-log-flood-local/README.md#쓰는-법)). kind에서 시험했다([결과](../../experiments/run-kind-log-flood/README.md)).
- 1차 시연 녹화. 로컬 kind에서 웹 공격과 내부 통신을 찍었다([영상](../demo/DefenseLoop-demo.mp4), [소개 PDF](../demo/DefenseLoop-intro.pdf), [기록](../../experiments/run-demo-recording/README.md)).
- 완료 기준: M3

### 7단계: 학습 데이터와 학습 파이프라인

- 학습 데이터 검토·분할(3단계에 고른 hold-out 계열 분리), 데이터 누출 검사, 모델/데이터 카드
- 로컬 QLoRA(Qwen3-4B-Instruct-2507)로 데이터 형식·학습 루프·어댑터 로드 확인. 실제 VRAM·RAM 사용량 기록. 데스크톱에서 Qwen3-0.6B로 스크립트를 시험했고, 노트북에서 4B로 9개 기준을 모두 통과했다([결과](../../experiments/run-qlora-local/README.md))
- **GPU 학습 회차**: gpu-standalone(또는 GPU 대여)에서 bf16 LoRA 학습. MLflow에 설정·데이터 버전·결과 기록. 켜는 순서와 멈출 조건은 [순서표](../../infra/terraform/gpu-standalone/README.md)에, 학습 설정과 통과 기준은 [실험 문서](../../experiments/run-lora-gpu/README.md)에 있다. `s1-v2`와 `s1-v3`를 학습했고 두 어댑터가 vLLM에 올라갔다([결과](../../experiments/run-lora-gpu/README.md#결과))
- AWS WAF 요금 체계가 2027-02-01부터 바뀌므로 그 뒤의 회차 비용은 새 요금으로 다시 계산한다.
- 완료 기준: bf16 LoRA 어댑터 1개 이상이 학습됐고 vLLM `--lora-modules`로 로드된다.

### 8단계: A4·A5 비교와 릴리스 게이트 → M4

- 같은 GPU·bf16·서빙 설정·평가 데이터로 A4·A5 평가, hold-out 계열 평가
- shadow 평가, 모델 버전 전환·롤백, 릴리스 게이트(제한 준수·근거 지표·노출 경로 점검)
- 2026-12-29에 비교를 돌렸다. `s1-v3`가 릴리스 게이트를 통과하지 못해 A4를 유지한다. 떨어진 곳은 [결과](../../experiments/run-a4-a5-gpu/README.md#결과)에 적었고, [원인을 찾은 기록](../../experiments/probe-attack-or-benign/README.md)에서는 학습한 레코드도 75.0%만 맞혀 덜 배운 것으로 나왔다. `s1-v2`보다 공격을 더 놓치는 이유는 찾지 못했다
- 2026-12-31에 같은 데이터로 6 epoch 다시 학습한 어댑터는 후보로 나왔다([결과](../../experiments/run-retrain-gpu/README.md#결과)). 학습한 레코드를 97.6% 맞히고, 검증에서 놓친 공격이 기본 모델과 같은 3번이다. 채택은 새 시험 세트로 릴리스 게이트를 다시 거친 뒤 정한다
- 2027-01-01에 빠진 짝을 더한 데이터(`s1-v4`)로 6 epoch 학습한 어댑터도 후보로 나왔다([결과](../../experiments/run-retrain-gpu/README.md#2번-s1-v4를-6-epoch)). 검증에서 놓친 공격은 앞의 어댑터와 같은 3번이고, 맞힌 정상은 87번 가운데 65번으로 앞의 69번보다 적다. 미리 정한 기준대로면 템플릿 정확도가 264번 가운데 1번 높은 이 어댑터를 쓰지만, 차이가 작아 낫다고 말할 수는 없다. 어느 것을 쓸지는 [아직 확정하지 않았다](../../experiments/run-retrain-gpu/README.md#둘-가운데-고르기)
- 완료 기준: M4. A5가 A4보다 나쁘거나 hold-out에서 개선이 없으면 A4를 채택하고 원인을 기록한다.

### 9단계: EKS 회차와 최종 측정 → M5

EKS의 기본 계획은 이 회차 한 번이다. 필요하면 Terraform으로 다시 띄울 수 있게 만든다. 6단계의 kind 시험을 통과한 뒤에 시작한다.

- 준비: Pod마다 리소스 requests를 정하고 kind에서 재서 CPU 노드 크기 고르기, mgmt-base와 eks-stack의 Terraform과 `plan`, AWS 오버레이, 관리 VPC에서 미니 스택 ALB로 가는 VPC 연결, 모델 파일을 PVC에 미리 넣는 방법
- **EKS 회차**
  1. mini-stack, mgmt-base, eks-stack 순서로 apply한다.
  2. Pod Identity와 노드 자격 증명 차단, ClusterNetworkPolicy 3계층, VAP를 확인하고 6단계의 시험을 다시 한다.
  3. GPU 노드를 0→1로 올려 vLLM bf16 기동과 프록시 경유 호출, `/invocations` 등 비허용 경로 차단을 확인한다.
  4. 실험 B(AWS WAF 방어 효과·오탐·p95·오류율), 실험 C(g6·g5 처리량·TTFT·큐 대기·성공 1건당 비용, 장애 주입: 모델 Pod 종료·OOM·워커 강제 종료), S1·S3 시연을 기록한다. S2가 kind에서 통과했으면 함께 올린다.
  5. EKS를 지우고 다시 만들어 DB의 기록으로 이어서 되돌리는지, 최종 스냅샷에서 DB가 복구되는지 확인하고 모두 지운다(4절 종료 절차).
- 노드·애드온 구성이 막혀 2번을 시작하지 못하면 회차를 끝내고 지운 뒤 근거 문서 2-1에 따라 Auto Mode 전환을 검토한다.
- 실험 B에서 사건을 만드는 요청은 이 PC가 미니 스택 EC2를 거쳐 보낸다. 지연과 오류율은 WAF 실행기가 재검증으로 보낸 요청의 기록에서 계산한다(2026-12-28).
- 요청은 기획서 6절의 속도 상한과 총량 안에서만 보낸다. 로그 폭주는 EKS에서도 가짜 로그 서버로만 시험하고 미니 스택에 요청을 쏟아붓지 않는다.
- 완료 기준: M5

### 10단계: 마감 → M6

- 실패 재현·재측정(필요할 때만 EKS 재회차), 실험 아카이브, ADR 정리, README, 포트폴리오 시연

## 4. AWS 사용 회차와 시간 상한

| 회차 | 단계 | 구성 | 시간 상한 |
|---|---|---|---|
| 미니 스택 | 1단계 `plan`, 3단계 사용 | ALB + WAF + 소형 대상 | 사용하는 날만 apply, 매일 destroy |
| GPU 학습·평가 | 7~8단계 | GPU 단독 인스턴스 또는 GPU 대여 | GPU 40시간 |
| EKS 회차(기본 한 번) | 9단계 | 관리 VPC(EKS, RDS, NAT Gateway) + 미니 스택 + GPU(g6, g5) | 48시간, GPU 32시간(g6 24, g5 8) |

계산(실측 아님): EKS 회차는 관리 VPC 48시간 18.34 USD + GPU 32시간(g6.xlarge 기준) 31.67 USD = 50.00 USD이고, 함께 띄우는 미니 스택 2.74 USD를 더하면 52.74 USD, g5 8시간 차액 1.98 USD까지 54.72 USD다. GPU 학습·평가 40시간을 g6.xlarge 온디맨드로 하면 39.58 USD가 더 들어 모두 94.30 USD다. CPU 노드는 `c5a.large` 2대다. 합계는 반올림하기 전 값으로 더했다. 항목별 단가와 뺀 것은 근거 문서 7-1에 있다. 3단계의 미니 스택 회차는 넣지 않았다. GPU는 모두 72시간으로 기획서 15절의 예산(GPU 48~72시간) 안이다.

회차 규칙:
- 회차 시작 전에 이 표의 상한을 확인하고, 끝나면 실제 가동 시간을 기록한다.
- 종료 절차
  1. WAF 대응이 되돌리는 중(`ROLLING_BACK`)일 때 WAF 실행기 두 개를 강제로 끝내고, 사건 상태와 작업의 시도 번호를 적어 둔다. 노드를 정상으로 내리면 그사이 대응이 끝나 버릴 수 있다. 작업은 최대 3번까지만 시도하므로 여러 번 죽이지 않는다. 되돌리기는 짧게 끝나므로 DB에서 `policy_write_intent`를 잠가 그 상태에 세운다([방법](../../experiments/run-kind-failover/README.md#실행기를-정해-둔-지점에-세우는-방법), kind에서 해 봤다). EKS에서 하는 순서는 [eks-stack의 README](../../infra/terraform/eks-stack/README.md#되돌리는-중에-멈추기)에 있다.
  2. Ingress·LoadBalancer Service(만들었으면)를 지우고, PVC는 쓰는 Pod를 내린 뒤 지운다. eks-stack을 `terraform destroy`한다. 상태를 나눠 두었으므로 RDS는 남는다.
  3. eks-stack을 GPU 없이 다시 apply하고 앱을 같은 RDS에 붙인다. Secret을 다시 만들고 IAM 권한, VPC 연결, 로그 읽기를 확인한 뒤 실행기를 마지막에 띄운다. 먼저 띄우면 준비가 덜 된 채로 남은 시도를 써 버린다. 원본 정책, 승인 기록, 감사 로그, 작업이 남았는지, 이어서 되돌리는지 본다.
  4. 앱을 내리고 최종 스냅샷을 만들며 RDS를 지운다. 그 스냅샷으로 새 DB를 띄워 같은 기록이 있는지 확인한다.
  5. 복구를 확인한 뒤 eks-stack을 destroy하고, 복구한 DB와 스냅샷을 지우고, mgmt-base와 mini-stack을 destroy한다.
  6. `scripts/aws-leftover-check`로 로드밸런서·EBS·NAT·EIP·RDS 스냅샷이 남지 않았는지 확인한다. RDS 스냅샷은 저절로 지워지지 않고 지울 때까지 요금이 나온다([AWS 문서](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_DeleteInstance.html)).
- 회차 하나 안에서 EKS를 다시 만드는 시간도 48시간에 든다. 얼마나 걸리는지는 재지 않았다.
- GPU 쿼터가 EKS 회차 전까지 승인되지 않으면, 회차는 GPU 없이 진행하고 학습은 GPU 대여로 돌린다. 그러면 EKS의 vLLM 확인과 실험 C는 하지 못한 것으로 기록한다.

## 5. 반복 규칙

- 단계 시작: 그 단계의 완료 기준 확인, 필요한 AWS 회차 확정
- 단계 끝: 완료 기준 점검, 결정한 것이 있으면 ADR, 근거 문서와 어긋난 결정이 있으면 근거 문서 갱신
- AWS 회차 끝: 실측 비용 기록(Cost Explorer), 남은 AWS 리소스 점검
- 데이터: 라벨링은 단계마다 조금씩 계속한다. 7단계에 몰아서 만들지 않는다.

## 6. 위험과 대응

| 위험 | 신호 | 대응 |
|---|---|---|
| GPU 쿼터 승인 지연 | 7단계를 시작할 때까지 미승인 | 학습·평가는 GPU 대여. 9단계까지도 미승인이면 EKS 회차는 GPU 없이 |
| EKS 구성 지연 | 회차에서 노드·애드온 구성이 막혀 시험을 시작하지 못함 | 회차를 끝내고 지운 뒤 Auto Mode 전환 검토(근거 문서 2-1) |
| EKS를 마지막에야 띄움 | EKS에서만 나는 문제(Pod Identity, VPC CNI, VPC 연결)를 9단계에서 처음 봄 | kind에서 볼 수 있는 것은 6단계에서 끝내고, 회차에서는 권한과 네트워크부터 확인한 뒤 GPU를 켠다. 시간이 모자라면 실험 C를 줄이거나 Terraform으로 한 번 더 띄운다(비용을 다시 계산한다) |
| CPU 노드 용량 부족 | 한 대가 죽었을 때 남은 한 대에 필수 작업의 requests가 다 들어가지 않음 | kind에서 역할별 메모리를 재고 `c5a.large`로 정했다([측정](../../experiments/run-kind-usage/README.md)). 노드를 죽이는 시험은 모니터링을 띄우기 전에 한다. 모자라면 `m6i.large`로 바꾼다 |
| 로그 폭주 목표 미달 | 6단계 시험에서 유실이 있거나 밀린 로그를 따라잡지 못함 | 먼저 다시 읽는 양을 줄이고, 그다음 구독 필터 같은 전달 방식을 검토(근거 문서 4-6) |
| RAM 16GB 부족 | WSL 메모리 압박으로 kind·DB·모니터링 동시 실행 불가 | 단계별로 필요한 구성 요소만 실행, kind → k3d 검토 |
| 학습 데이터 부족·품질 미달 | 7단계 시작 시 라벨 기준을 통과한 데이터가 목표에 못 미침 | A5를 파일럿 규모로 축소하고 사실과 원인을 기록(기획서 15절 2번) |
| 로컬과 AWS 동작 차이 | EKS 회차에서 로컬과 다른 결과 | 차이를 기록하고 AWS 결과를 기준으로 삼음. 로컬 대응이 필요한 것만 반영 |
| 비용 초과 | 회차 실측 비용이 4절 계산의 해당 회차 몫을 넘음 | 다음 회차 상한 축소, 원인(남은 리소스 등) 확인 |

## 7. 아직 정하지 않은 것

- 공개 저장소에 올릴 데이터의 라이선스 확인(CTIBench 등 NC-SA 데이터는 평가 전용이라 저장소에 원본을 올리지 않는다)
- GPU 대여 서비스를 쓸 경우 어느 서비스인지(가격·데이터 반출 조건 확인 후)
