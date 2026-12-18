# DefenseLoop 보안 오픈소스·데이터 소스 조사

> **결정 기준 안내(2026-12-18 추가)**: 이 문서는 조사 자료다. 최종 기술 선택은 [../DefenseLoop_기술선택_근거.md](../DefenseLoop_기술선택_근거.md)가 단일 기준이며, 이 문서의 "채택" 표기와 다르면 근거 문서를 따른다.

- 조사일: 2026-12-18
- 범위: **방어 목적**. 직접 소유한 격리 AWS 랩(Internal ALB + AWS WAF + EKS 샘플 앱)에서 자기 통제(WAF·패치·NetworkPolicy)를 검증하는 데 쓸 도구와 데이터만 다룬다. 공격 페이로드 내용이나 우회 기법은 다루지 않는다.
- 상태 열의 버전·날짜는 2026-12-18에 GitHub API(`/repos/{owner}/{repo}`)와 `releases.atom`을 직접 조회한 값이다. "최근 push"는 저장소 활동 여부, "최신 릴리스"는 atom 피드 첫 항목이다.
- 판정: **채택** / **대안으로 비교** / **참고만** / **제외**
- 크기·건수 중 "실측"이라고 쓴 것은 이번 조사에서 직접 다운로드하거나 HTTP 헤더로 확인한 값이다. 그 외 수치는 출처 문서의 주장이다.
- 원문을 직접 열지 못하고 검색 결과 요약으로만 확인한 내용은 "(검색 요약)"으로 표시했다.

---

## 0. 결론 요약

| 영역 | 판정 | 한 줄 이유 |
|---|---|---|
| 1. S1 대상 앱 | Juice Shop 채택, crAPI 대안 | Juice Shop은 MIT·단일 컨테이너·활발한 유지보수. crAPI는 API 표면이 넓지만 마이크로서비스·LLM 챗봇 의존으로 무겁다 |
| 2. WAF 테스트·오탐 코퍼스 | go-ftw 채택(러너), GoTestWAF 대안(외부 기준선), 정상 요청 세트는 자체 구축 | AWS WAF는 CRS가 아니므로 CRS 회귀 테스트를 그대로 쓸 수 없다. 공개 정상 HTTP 코퍼스 중 라이선스·대표성 둘 다 충족하는 것은 찾지 못했다 |
| 3. 스캐너 | ZAP·Trivy(버전 고정)·Checkov 채택, Grype/Syft 대안, Prowler·Kubescape 선택 | Trivy는 2026-03 공급망 침해 이력이 있어 digest 고정·서명 검증이 전제다 |
| 4. 공격 에뮬레이션 | 전부 MVP 제외(Stratus Red Team만 참고) | DefenseLoop 시나리오는 탐지 검증이 아니라 통제 검증이고, 이 도구들은 범위·위험을 키운다 |
| 5. NetworkPolicy 검증 | netassert 채택(실측 매트릭스) + Policy Assistant 채택(정적 기대값) | 기대값과 실측값을 비교하면 드리프트 판정이 결정적으로 된다 |
| 6. 런타임·어드미션 | Kyverno(CLI 중심) 채택, Falco 선택, Gatekeeper 대안, Tetragon 제외 | Kyverno CLI는 "결정적 검증기" 역할에 바로 들어간다 |
| 7. 취약점 데이터 | KEV·EPSS·cvelistV5(CISA ADP 포함) 핵심, NVD 2.0·GHSA·Trivy DB 보조, OSV는 생태계별로만 | 라이선스·크기·갱신 주기가 확인된 것만 오프라인 스냅샷에 넣는다 |
| 8. 케이스·SOAR | 직접 구현(최소 인시던트 모델), DefectDojo만 대안으로 비교 | 포트폴리오의 가치가 "안전한 자동 대응 루프" 자체이고, 후보 다수가 AGPL·상용 EE·무거운 스택이다 |
| 9. 보안 데이터셋 | 자체 라벨 평가셋이 주, CTIBench는 평가 전용 참고 | 공개 벤치마크는 대부분 지식 MCQ이거나 NC-SA 라이선스다 |

---

## 1. S1 대상 앱 (취약 앱·테스트 앱)

| 후보 | 라이선스 | 상태 (2026-12-18) | DefenseLoop 활용 방식 | 판정 |
|---|---|---|---|---|
| OWASP Juice Shop | MIT | 최신 릴리스 v20.5.0 (2026-11-28), 최근 push 2026-12-17 | EKS에 단일 Deployment로 올리고 Internal ALB + AWS WAF 뒤에 둔다. 루트의 `swagger.yml`로 API 엔드포인트 목록을 잡아 정상 요청 세트 생성에 쓴다 | **채택** |
| OWASP crAPI | Apache-2.0 | 최신 릴리스 1.1.6 (2025-09-30), 최근 push 2026-12-16 | API 중심 시나리오가 필요하면 비교 대상. `openapi-spec`, `postman_collections` 디렉터리가 있어 정상 API 호출 시드로 쓸 수 있다. `deploy/` 아래 `docker`, `helm`, `k8s`, `vagrant` 존재 | **대안으로 비교** |
| DVWA | GPL-3.0 | 최신 릴리스 "Vulnerable APIs" (2025-01-29), 최근 push 2026-12-11 | 쓰지 않음 | **제외** |
| WebGoat | GPL-2.0-or-later (LICENSE.txt의 SPDX 표기) | 최신 릴리스 v2026.5 (2026-10-12) | 쓰지 않음 | **제외** |
| 자체 랩 앱 (Spring Boot 샘플) | 자체 | - | 정상 업무 트래픽 정의를 완전히 통제하고 싶을 때. Juice Shop과 병행하거나 2차 대상으로 | **대안으로 비교** |

**선택 이유**
- Juice Shop은 라이선스 제약이 가장 적고(MIT), 단일 컨테이너라 EKS 배포·롤백 실험이 단순하다. 릴리스 주기도 가장 짧다.
- OWASP Top Ten 전체를 다룬다고 README가 밝힌다. S1의 "승인된 테스트 요청 세트"를 카테고리별로 나누기 쉽다.

**제외·보류 이유**
- crAPI: README 기준 마이크로서비스 구조이고 MailHog를 포함하며, 챗봇이 LLM 제공자 설정을 요구한다. 노드 자원과 외부 LLM 호출이 늘어 "내부망 모드" 목표와 충돌한다. API 보안(BOLA 등) 시나리오를 따로 보여주고 싶을 때만 비교 대상으로 둔다.
- DVWA·WebGoat: 교육용 실습 랩으로, 페이지 단위 실습 구조라 "정상 업무 트래픽 대비 오탐" 측정에 쓸 현실적인 API 표면이 약하다. GPL 자체는 실행만 하면 문제되지 않지만 이점이 없다.
- 주의: Juice Shop README는 "일부 챌린지는 AI/LLM 제공자가 필요하다"고 적고 있다. 내부망 모드에서는 해당 챌린지를 테스트 세트에서 빼야 한다.
- 운영 원칙(설계 제안): 취약 앱은 Internal ALB 뒤에만 두고 퍼블릭 노출 경로를 만들지 않는다. Juice Shop README는 공개 데모 인스턴스가 해킹 연습용이 아니라고 명시한다.

**출처**
- https://github.com/juice-shop/juice-shop (README, releases.atom)
- https://github.com/OWASP/crAPI (README), https://api.github.com/repos/OWASP/crAPI/contents/deploy?ref=develop
- https://github.com/digininja/DVWA
- https://github.com/WebGoat/WebGoat , https://raw.githubusercontent.com/WebGoat/WebGoat/main/LICENSE.txt

---

## 2. WAF 테스트 프레임워크와 오탐(정상 요청) 코퍼스

| 후보 | 라이선스 | 상태 | DefenseLoop 활용 방식 | 판정 |
|---|---|---|---|---|
| go-ftw (CRS 프로젝트) | Apache-2.0 | v2.8.0 (2026-12-13) | **cloud mode**(로그 없이 HTTP 상태 코드로 판정)로 AWS WAF 앞단 테스트 러너로 사용. 테스트는 YAML(`input`/`output.status`)로 정의. 출력 `json`·`github`·`markdown` 지원 | **채택** (러너) |
| OWASP CRS 회귀 테스트 | Apache-2.0 | CRS v4.31.0 (2026-11-23) | YAML 작성 형식·구성 방식을 참고. 그대로 실행하지는 않는다 | **참고만** |
| go-ftw `quantitative` 모드 + Leipzig Corpora | go-ftw Apache-2.0 / 코퍼스는 아래 참고 | - | 정상 문장을 페이로드로 보내 오탐률을 규칙·paranoia level별로 측정하는 모드. CRS 트리(`-C`)를 가리키는 방식이라 AWS WAF에 바로 적용되는지는 미확인. 정상 텍스트 소스로만 참고 | **참고만** |
| Wallarm GoTestWAF | MIT | v0.5.11 (2026-10-28) | 고정 버전으로 1회성 외부 기준선 측정. `owasp`, `owasp-api`, `community`(차단 기대)와 `false-pos`(통과 기대) 세트로 TP·TN 점수를 낸다. `--blockStatusCodes`, `--passStatusCodes`, `--blockRegex`로 AWS WAF 차단 응답에 맞춘다 | **대안으로 비교** |
| CSIC 2010 HTTP Dataset | 미확인 (공식 페이지에서 라이선스 문구 확인 못 함) | 2010년 데이터 | 다른 앱(전자상거래)의 트래픽이라 우리 앱의 오탐 측정을 대표하지 못한다 | **참고만** |
| Leipzig Corpora Collection | 다운로드 코퍼스 CC BY라는 설명과 CC BY-NC라는 설명이 섞여 있음 (검색 요약, 원문은 봇 차단으로 미열람) | - | 검색창·게시글 같은 자유 텍스트 필드에 넣을 정상 문장 소스 | **참고만** (라이선스 확인 후) |

**선택 이유**
- go-ftw: CI 친화적이고, 테스트 정의가 YAML이라 "승인된 요청 세트"를 버전 관리하기 좋다. cloud mode가 정확히 AWS WAF 같은 관리형 WAF용 판정 방식(차단 시 403 등, 비차단 시 2XX)이다. JSON 출력이 있어 DefenseLoop 백엔드가 결과를 그대로 수집할 수 있다.
- GoTestWAF: "차단해야 할 요청"과 "통과시켜야 할 요청"을 모두 점수화하는 공개 도구라서, 자체 세트와 별개인 외부 기준선을 한 번 제시하는 데 유용하다. REST·GraphQL·gRPC·SOAP·XMLRPC를 지원한다고 README가 밝힌다.

**제외·보류 이유**
- CRS 회귀 테스트를 그대로 쓰지 않는 이유(분석): CRS 테스트는 CRS 규칙 ID별 기대값(`expect_ids`, `no_expect_ids`)으로 짜여 있다. AWS WAF 관리형 규칙은 CRS가 아니므로 기대 결과가 1:1로 맞지 않는다. 그대로 돌리면 "AWS WAF가 CRS와 다르다"는 사실만 측정하게 된다.
- GoTestWAF를 주 러너로 쓰지 않는 이유: 테스트 세트를 도구가 정하므로 우리 앱의 정상 업무 흐름을 대표하지 않는다. 결과도 요약 점수 중심이라 인시던트·정책 단위로 추적하기 어렵다. 기준선 용도로만 버전을 고정해 쓴다.
- 공개 정상 HTTP 코퍼스: 이번 조사에서 "라이선스가 명확하고 우리 앱을 대표하는" 공개 정상 트래픽 코퍼스는 찾지 못했다.

**S1 정상 요청 세트 구성안 (설계 제안, 근거가 남는 방식)**
1. **업무 흐름 세트**: 앱의 OpenAPI(`swagger.yml`)와 E2E 사용자 여정(로그인→검색→장바구니→주문 등)을 녹화·생성한 요청. 생성 규칙과 시드를 저장해서 재현할 수 있게 한다.
2. **오탐 유발형 정상 세트(hard negative)**: 공격 키워드와 겉모양이 비슷한 정상 입력. 예: SQL 예약어가 섞인 검색어, 한글·이모지·특수문자 텍스트, 큰 JSON 본문, 파일명이 긴 업로드. GoTestWAF `false-pos` 세트와 Leipzig 문장을 자유 텍스트 필드 값으로 쓰되 라이선스를 확인한 뒤 사용한다.
3. **라벨은 구성 방식으로 확정**: "정상"은 생성 규칙으로 정의되므로 사후 라벨링 논란이 없다. 세트마다 건수, 생성 시드, SHA-256, 사용 소스 라이선스를 manifest로 남긴다.
4. **보고**: Count 모드에서 먼저 돌려 "Block 전환 시 차단될 정상 요청 수"를 측정하고, 오탐률은 건수와 신뢰구간을 함께 낸다. AWS WAF 로그의 매칭 규칙 필드명은 이번 조사에서 확인하지 않았다(미확인).

**출처**
- https://github.com/coreruleset/go-ftw (README: cloud mode, quantitative, 출력 형식)
- https://github.com/coreruleset/coreruleset
- https://github.com/wallarm/gotestwaf , https://github.com/wallarm/gotestwaf/tree/master/testcases
- https://www.tic.itefi.csic.es/dataset/ (검색 요약. 직접 요청 시 본문 0바이트로 열람 실패)
- https://wortschatz.uni-leipzig.de/en/usage (검색 요약. 직접 열람 시 Anubis 봇 차단)

---

## 3. 스캐너 (DAST·이미지·SBOM·K8s/AWS 자세·IaC)

| 후보 | 라이선스 | 상태 | DefenseLoop 활용 방식 | 판정 |
|---|---|---|---|---|
| ZAP (현재 명칭 "ZAP by Checkmarx") | Apache-2.0 | 안정판 v2.17.1 (2026-11-29), 주간 빌드 w2026-12-14 | S1 재검사: 승인된 Automation Framework 계획(YAML)으로 랩 앱만 스캔. OpenAPI 애드온으로 API 정의 import | **채택** |
| Nuclei | MIT (엔진) | v3.11.1 (2026-08-08) | 쓰지 않음 | **참고만** |
| Nikto | 코드 GPL-3.0, **DB 파일은 GPL 아님** | 2.6.1 (2026-07-31) | 쓰지 않음 | **제외** |
| Trivy | Apache-2.0 | v0.77.0 (2026-12-01) | S2 이미지 스캔, 재검사, SBOM. 내부망 모드에서는 DB를 자체 OCI 레지스트리에 미러링 | **채택** (조건부: 아래 공급망 주의) |
| Grype + Syft | Apache-2.0 | Grype v0.124.0 (2026-12-17), Syft v1.58.0 (2026-12-16) | S2에서 Trivy 결과 교차 검증. Syft SBOM → Grype 스캔. EPSS·KEV 기반 우선순위, OpenVEX 지원 | **대안으로 비교** |
| Docker Scout | 상용 (Free 플랜: 로컬 분석 무제한, Scout 활성 저장소 3개) | - | 쓰지 않음 | **제외** |
| Kubescape | Apache-2.0, CNCF incubating | v4.0.23 (2026-12-17) | 클러스터·매니페스트·Helm 자세 점검(NSA-CISA, MITRE, CIS). JSON/SARIF 출력 | **대안으로 비교** (선택) |
| kube-bench | Apache-2.0 | v0.17.0 (2026-11-30) | `job-eks.yaml`로 1회 점검 결과만 증거로 첨부 | **참고만** |
| Prowler | Apache-2.0 | 5.55.0 (2026-12-11) | AWS 계정 기준선 점검(IAM·WAF·로깅 설정). AWS 662개 체크, OCSF JSON·SARIF 출력 | **대안으로 비교** (선택, 후반부) |
| Checkov | Apache-2.0 (Prisma Cloud 유지보수) | 3.4.15 (2026-12-13) | Terraform 및 **Terraform plan** 스캔을 CI 게이트로. SARIF·JUnit 출력 | **채택** |
| tfsec | MIT | 마지막 릴리스 v1.28.14 (2025-05-02) | 쓰지 않음 | **제외** |

**선택 이유**
- ZAP: 2024-09부터 핵심 메인테이너 3명이 Checkmarx 소속으로 일하며 이름이 "ZAP by Checkmarx"가 되었지만 라이선스는 Apache-2.0 그대로다. 2026년 계획에 Automation Framework 개선, OpenAPI 3.1 초기 지원이 있다. 승인된 스캔 계획을 YAML로 고정해 감사 가능한 재검사를 만들기 좋다.
- Trivy: 이미지·파일시스템·IaC·SBOM을 한 바이너리로 처리하고, 에어갭 문서가 공식으로 있다. DB가 OCI 아티팩트(`ghcr.io/aquasecurity/trivy-db:2`, 6시간마다 빌드)라 내부 레지스트리 미러링이 쉽다.
- Checkov: Terraform plan 파일 스캔을 README에서 명시한다. IaC 변경 게이트(적용 전 검증)에 바로 맞는다.

**제외·보류 이유**
- Nuclei: 템플릿 대부분이 외부 연구자가 기여한 취약점 확인용이라 S1의 "승인된 요청 세트" 범위를 넘기 쉽다. ZAP와 기능이 겹친다. Kubernetes 연동은 유료 Pro/Enterprise 쪽이다.
- Nikto: COPYING에 "DB 파일은 GPL이 아니며 공식 Nikto 패키지로만 배포 가능"이라고 적혀 있다. 컨테이너 이미지로 재배포하거나 스냅샷으로 묶기 어렵다.
- Docker Scout: 상용 SaaS 중심이고 무료 플랜이 저장소 3개로 제한된다. 내부망 모드와 맞지 않는다.
- tfsec: README가 Trivy로 옮기라고 권한다. 마지막 릴리스가 2025-05.
- kube-bench: EKS는 컨트롤 플레인을 AWS가 관리하므로 점검 의미가 노드 쪽에 한정될 가능성이 크다(추론, 범위 미확인). 1회 증거용으로만.
- Kubescape·Prowler: 가치는 있지만 10주 안에서는 S1~S3 루프가 우선이다. Kubescape 오퍼레이터는 런타임 탐지와 NetworkPolicy 생성까지 포함해서 무겁다. CLI 1회 실행 결과만 첨부하는 수준을 권장한다.

**Trivy 공급망 주의 (중요)**
- GHSA-69fq-xp46-6x23 / CVE-2026-33634 (Critical, 2026-03-21 공개): Trivy v0.69.4 바이너리·이미지, Docker Hub의 v0.69.5·v0.69.6, `trivy-action` 0.0.1~0.34.2 태그, `setup-trivy` 전체 태그가 일정 시간 악성 코드로 바뀌었다. digest로 참조한 이미지와 소스 빌드는 영향이 없었다.
- DefenseLoop 대응(설계 제안): GitHub Actions는 전체 커밋 SHA로 고정, 이미지는 digest로 고정, cosign 서명 검증, 위 버전 사용 금지. 이 사건을 ADR에 "보안 도구 자체의 공급망 리스크" 사례로 남기면 좋다.

**출처**
- https://www.zaproxy.org/docs/zap-ownership , https://www.zaproxy.org/blog/2026-02-02-zap-updates-2025-highlights-2026-plans/ , https://github.com/zaproxy/zaproxy/releases.atom
- https://github.com/projectdiscovery/nuclei
- https://raw.githubusercontent.com/sullo/nikto/master/COPYING
- https://github.com/aquasecurity/trivy , https://github.com/aquasecurity/trivy-db , https://trivy.dev/latest/docs/advanced/air-gap/
- https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23
- https://github.com/anchore/grype , https://github.com/anchore/syft
- https://docs.docker.com/subscription/scout-details (검색 요약)
- https://github.com/kubescape/kubescape , https://github.com/aquasecurity/kube-bench
- https://github.com/prowler-cloud/prowler , https://github.com/bridgecrewio/checkov , https://github.com/aquasecurity/tfsec

---

## 4. 자기 클라우드 통제 검증·에뮬레이션 도구

| 후보 | 라이선스 | 상태 | DefenseLoop 활용 방식 | 판정 |
|---|---|---|---|---|
| Stratus Red Team (Datadog) | Apache-2.0 | v2.39.0 (2026-12-14) | 향후 "CloudTrail 탐지 검증"을 추가할 때의 참고 설계(warmup → detonate → revert → cleanup 수명주기) | **참고만** |
| Atomic Red Team (Red Canary) | MIT | 활발(2026-12 push) | 쓰지 않음 | **제외** |
| Caldera (현재 **Apache Caldera, Incubating**) | Apache-2.0 | `mitre/caldera` → `apache/caldera`로 이전(301), 2025-12-19부터 ASF 인큐베이팅, 최근 push 2026-12-13 | 쓰지 않음 | **제외** |

**선택·제외 이유**
- DefenseLoop의 S1~S3는 "통제가 의도대로 동작하는지"를 검증한다. 공격 기법을 재현해 SIEM 탐지를 검증하는 도구와는 목적이 다르다.
- Stratus Red Team: 수명주기 모델(사전조건을 Terraform으로 만들고, revert로 부작용을 되돌리고, cleanup으로 제거)은 DefenseLoop의 "적용 → 재검증 → 롤백" 상태 머신 설계에 참고할 가치가 있다. 다만 공식 문서 예시(EBS 스냅샷을 외부 계정과 공유)처럼 계정 밖으로 영향이 나가는 기법이 있고, 문서도 "운영 워크로드가 없는 샌드박스 계정에서만" 쓰라고 한다. MVP에서는 실행하지 않는다.
- Atomic Red Team: 엔드포인트(OS) 중심 테스트 라이브러리라 EKS·WAF 시나리오와 맞지 않는다.
- Caldera: 에이전트를 심어 행위를 실행하는 플랫폼이라 운영 위험과 범위가 가장 크다. ASF로 이전 중이라 거버넌스도 바뀌는 중이다.

**출처**
- https://github.com/DataDog/stratus-red-team , https://stratus-red-team.cloud/user-guide/getting-started/
- https://github.com/redcanaryco/atomic-red-team
- https://github.com/apache/caldera (API 301 리다이렉트로 확인), https://incubator.apache.org/projects/caldera.html (검색 요약)

---

## 5. NetworkPolicy 연결성 검증 (S3)

| 후보 | 라이선스 | 상태 | DefenseLoop 활용 방식 | 판정 |
|---|---|---|---|---|
| netassert v2 (ControlPlane) | Apache-2.0 | v2.1.8, 최근 push 2026-12-03 | **실측 매트릭스**. YAML로 src→dst·포트·프로토콜·기대 `exitCode`(0=연결 기대, 1=차단 기대)를 정의. 에페메럴 컨테이너로 실제 연결 시도. 결과는 TAP v14 | **채택** |
| Policy Assistant (kubernetes-sigs/network-policy-api) | Apache-2.0 | 저장소 v0.3.1 (2026-11-19), CLI는 `v0.0.1-policy-assistant` 릴리스로 배포 | **정적 기대값**. 클러스터 없이 정책 파일과 traffic.json만으로 Allowed/Denied를 시뮬레이션(`analyze --mode walkthrough`, `explain`) | **채택** (보조) |
| cyclonus | MIT | 마지막 push 2024-07-11 | README가 활성 개발이 kubernetes-sigs/network-policy-api로 옮겨갔다고 명시 | **제외** |
| kubectl-np-viewer | Apache-2.0 | 마지막 릴리스 v1.0.8 (2024-02) | 정책 조회용 플러그인. 매트릭스 생성 기능 없음 | **제외** |
| Cilium connectivity test (cilium-cli) | Apache-2.0 | v0.20.3 (2026-11-12) | EKS 기본 VPC CNI 환경에서는 대상이 아님(추론: Cilium CNI 설치 검증용) | **제외** |

**선택 이유**
- 드리프트 판정을 결정적으로 만드는 조합: **Policy Assistant 결과(정책상 기대) vs netassert 결과(실제 측정)**. 둘이 다르면 CNI 미적용·정책 오작성·드리프트 중 하나로 원인을 좁힐 수 있다.
- netassert는 README에서 EKS 1.34+ (AWS VPC CNI 또는 Calico 3.26+) E2E 결과를 문서화했고, Kubernetes 1.25~1.35에서 테스트했다고 밝힌다. TCP 테스트는 권한이나 capability가 필요 없다.

**주의**
- EKS VPC CNI의 NetworkPolicy는 기본 꺼짐이다. 애드온 설정 `enableNetworkPolicy: "true"`가 필요하다. `NETWORK_POLICY_ENFORCING_MODE=strict`면 기본 거부로 시작한다(AWS 문서, 검색 요약).
- netassert: UDP 테스트는 목적지 쪽 스니퍼에 `NET_RAW`가 필요하다. 주입된 에페메럴 컨테이너는 실행 후에도 pod spec에 남는다. 서비스 메시는 지원하지 않는다. 테스트 대상 Deployment는 재시작해서 정리하는 절차가 필요하다.
- Policy Assistant는 README에 상태(알파 여부)가 명시돼 있지 않다. CLI 릴리스 태그가 v0.0.1이라 초기 단계로 보는 것이 안전하다.

**출처**
- https://github.com/controlplaneio/netassert
- https://raw.githubusercontent.com/kubernetes-sigs/network-policy-api/main/cmd/policy-assistant/README.md
- https://github.com/mattfenwick/cyclonus , https://github.com/runoncloud/kubectl-np-viewer , https://github.com/cilium/cilium-cli
- https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy-configure.html (검색 요약)

---

## 6. 런타임 탐지·어드미션 제어

| 후보 | 라이선스 | 상태 | DefenseLoop 활용 방식 | 판정 |
|---|---|---|---|---|
| Kyverno | Apache-2.0 | v1.20.0 (2026-11-11) | (1) **결정적 검증기**: AI가 고른 템플릿의 렌더링 결과를 `kyverno apply`/`kyverno test`로 적용 전에 검사. (2) 클러스터에서 DefenseLoop가 만든 리소스만 허용하는 어드미션 가드(라벨·네임스페이스·이미지 출처) | **채택** |
| OPA Gatekeeper | Apache-2.0 | v3.24.0 (2026-12-09) | 같은 역할을 Rego로 | **대안으로 비교** |
| Falco | Apache-2.0 | 0.45.2 (2026-10-29) | S4 또는 추가 이벤트 소스(컨테이너 내 셸 실행 등)로 선택 도입. 기본 드라이버는 modern eBPF | **대안으로 비교** (선택, 9주차 이후) |
| Tetragon | Apache-2.0 | 최신 정식 v1.8.0, 피드 최상단은 v1.9.0-pre.0 | 쓰지 않음 | **제외** |

**선택 이유**
- Kyverno는 YAML·CEL로 정책을 쓰고 CLI 테스트 도구가 있다. "AI 제안 → 결정적 검증 → 사람 승인 → 적용"에서 결정적 검증 단계를 직접 만들지 않고 검증된 엔진에 맡길 수 있다. 같은 정책을 CI(오프라인 검사)와 클러스터(어드미션) 양쪽에 쓴다.
- Gatekeeper 대신 Kyverno를 고르는 이유: 정책이 Kubernetes YAML과 같은 형태라 학습 비용이 낮고, 템플릿 저장소와 같은 리뷰 흐름에 넣기 쉽다. Rego 경험이 있다면 Gatekeeper도 동등한 선택이다.

**제외·보류 이유**
- Falco: DaemonSet 운영, 규칙 튜닝, 이벤트 노이즈가 추가된다. 10주 안에서는 S1~S3 루프 완성이 먼저다.
- Tetragon: 정책 기반 차단(enforcement)까지 가능해서 "AI가 인프라를 직접 제어하지 않는다"는 설계 원칙과 경계가 모호해지고, Falco와 탐지 역할이 겹친다.

**출처**
- https://kyverno.io/docs/introduction/ , https://github.com/kyverno/kyverno
- https://github.com/open-policy-agent/gatekeeper
- https://falco.org/docs/ , https://github.com/falcosecurity/falco
- https://github.com/cilium/tetragon/releases.atom

---

## 7. 오프라인 RAG 스냅샷용 취약점 데이터 소스

| 소스 | 라이선스·이용조건 | 갱신 주기 | 벌크 크기 | DefenseLoop 활용 방식 | 판정 |
|---|---|---|---|---|---|
| CISA KEV JSON | **CC0 1.0** (CISA 로고 사용 불가) | 수시. 조회 시점 `catalogVersion` 2026.12.17 | **실측** 1,986,309 bytes, 1,853건 | 실제 악용 여부, `dateAdded`, 필수 조치. 매 스냅샷에 통째로 포함 | **채택** |
| FIRST EPSS 일일 CSV | 공식 오픈 라이선스 명시는 확인 못 함. FAQ: 등록 없이 무료 공개, **출판·제품 사용 시 출처 표기 요청** | 매일 | **실측** 2026-12-17 파일 3,007,203 bytes(gz). 헤더 `model_version:v2026.06.15` | 30일 내 악용 관측 확률. 날짜별 CSV를 그대로 스냅샷 | **채택** |
| CVEProject/cvelistV5 | CVE Program Terms of Use (OSS 라이선스 아님) | 약 7분 간격 갱신, 매일 자정 baseline zip, 매시 delta zip | 미확인 ("quite large"라고만 기재) | CVE 원문 + **CISA-ADP 컨테이너(SSVC, KEV, 보강 CVSS/CWE)**. baseline zip을 스냅샷 단위로 | **채택** |
| CISA Vulnrichment | **CC0-1.0** | 고정 주기 명시 없음 | - | cvelistV5의 CISA-ADP 컨테이너로 이미 들어오므로 별도 수집 불필요. SSVC 결정 트리 버전(2.0.3) 확인용 | **참고만** |
| NVD 2.0 JSON 피드 | 미확인 (원문 페이지가 봇 차단) | 검색 요약: 연도 피드는 하루 1회, modified/recent는 2시간마다 | **실측** `nvdcve-2.0-modified.json.gz` 4,304,975 bytes, `nvdcve-2.0-2025.json.gz` 25,986,250 bytes. 1.1 피드 URL은 403 | CVSS·CPE 보조. 최초 연도별 전체 import 후 modified로 갱신 | **대안으로 비교** |
| GitHub Advisory Database | **CC-BY-4.0** | 명시 없음 | 미확인 | 오픈소스 패키지 권고(OSV 형식). S2 언어 패키지 근거 | **대안으로 비교** |
| OSV.dev 벌크 | **소스별 라이선스 상이**: CC0, CC-BY 4.0, CC-BY-SA 4.0, MIT, Apache-2.0, **Chainguard/Wolfi는 CC-BY-NC-ND 4.0** | "continuously" export | **실측** 전체 `all.zip` 3,401,275,160 bytes(약 3.4 GB) | 전체가 아니라 **우리 이미지에 있는 생태계 zip만**. `modified_id.csv`로 증분 | **대안으로 비교** (생태계 한정) |
| Trivy DB | 저장소 Apache-2.0. 하위 데이터 소스별 재배포 조건은 미확인 | 6시간마다 빌드 | 미확인 | 스캐너 전용. 내부 OCI 레지스트리로 미러링해 S2 스캔에 사용. RAG 근거 문서로는 쓰지 않음 | **채택** (스캐너용) |
| 벤더 권고 CSAF / VEX | 벤더별 | 벤더별 | - | Trivy `--vex`(repo, 로컬 파일, OCI, sbom-ref; experimental), Grype OpenVEX. 우리 앱 VEX(영향 없음 판정)를 직접 작성해 오탐 처리 근거로 저장 | **대안으로 비교** |

**선택 이유**
- KEV·EPSS·cvelistV5 세 가지로 "실제 악용됨 / 악용 확률 / CVE 원문+CISA SSVC"가 갖춰진다. 세 소스 모두 단일 파일·zip으로 받을 수 있어 내부망 스냅샷(승인 → 반입 → 해시 검증)에 맞는다.
- cvelistV5를 vulnrichment보다 우선하는 이유: CISA-ADP 컨테이너가 이미 CVE 레코드 안에 포함되므로 한 소스로 두 가지를 얻는다.
- EPSS는 반드시 날짜별 파일로 저장한다. 같은 CVE의 점수가 매일 바뀌므로 분석 결과에 "어느 날짜 점수였는지"를 남겨야 재현할 수 있다.

**제외·보류 이유**
- OSV 전체 zip: 3.4 GB이고, NC-ND 라이선스 소스가 섞여 있어 그대로 묶어 배포하면 조건을 위반할 수 있다.
- NVD: 피드 크기는 작지만 원문 이용조건을 이번에 직접 확인하지 못했다. CVSS·CPE가 꼭 필요할 때만 보조로 쓴다.
- Trivy DB를 RAG에 쓰지 않는 이유: 스캐너 내부 포맷이고 하위 소스 라이선스가 정리돼 있지 않다.

**스냅샷 manifest 권장 필드(설계 제안)**: `source`, `url`, `fetched_at`, `sha256`, `bytes`, `record_count`, `license`, `model_version`(EPSS), `catalogVersion`(KEV), `approved_by`.

**출처**
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog , https://www.cisa.gov/sites/default/files/licenses/kev/license.txt , https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- https://www.first.org/epss/ , https://www.first.org/epss/faq , https://epss.empiricalsecurity.com/epss_scores-current.csv.gz , https://api.first.org/data/v1/epss
- https://github.com/CVEProject/cvelistV5 , https://github.com/cisagov/vulnrichment
- https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz (HTTP 헤더), https://nvd.nist.gov/vuln/data-feeds (봇 차단으로 원문 미열람, 검색 요약)
- https://github.com/github/advisory-database
- https://google.github.io/osv.dev/data/ , https://storage.googleapis.com/osv-vulnerabilities/all.zip (HTTP 헤더)
- https://github.com/aquasecurity/trivy-db , https://trivy.dev/latest/docs/supply-chain/vex/ , https://github.com/anchore/grype

---

## 8. 케이스 관리·SOAR·취약점 관리: 재사용 vs 직접 구현

| 후보 | 라이선스 | 상태 | DefenseLoop 관점 | 판정 |
|---|---|---|---|---|
| DefectDojo | BSD-3-Clause (Pro는 상용) | 매일 nightly, 활발 | 스캐너 결과 중복 제거·추적의 참고 모델. 필요하면 Trivy/ZAP 결과 저장소로 연동(파서 지원 여부는 미확인). OSS판은 로컬 계정만, SSO·MFA는 Pro | **대안으로 비교** |
| TheHive | OSS 4.x: AGPL-3.0, **저장소 archived**(마지막 릴리스 4.1.24, 2022-09). 5.x: StrangeBee 라이선스. Community는 무료지만 등록 필요, 기본 2 사용자·1 조직, 1년 갱신 | 4.x 중단 | 라이선스·사용자 제한 때문에 포트폴리오 데모·공개 저장소와 맞지 않음 | **제외** |
| Shuffle | 백엔드 AGPL-3.0, 앱·SDK·워크플로 MIT | 활발 (nightly) | 범용 SOAR 워크플로. DefenseLoop의 핵심 루프와 겹친다 | **제외** |
| Tracecat | AGPL-3.0, **`packages/tracecat-ee`는 상용 EE 라이선스** | 1.6.0 (2026-12-15) | AI 에이전트+케이스+워크플로라 개념이 가장 가깝다. 다만 **민감 도구 호출에 대한 human-in-the-loop 승인은 EE 기능**이다 | **참고만** |
| Wazuh | GPL-2.0 + 엔진(`src/engine/`)은 **AGPL-3.0**, 일부 공유 라이브러리는 GPL-2.0 또는 AGPL-3.0 | v5.0.0 릴리스 존재, 4.x 유지보수 병행 | SIEM/XDR 전체 스택. EKS 랩 규모 대비 과함 | **제외** |
| OpenCTI | Community Apache-2.0 / **Enterprise Edition 별도 라이선스**(플레이북, AI 기능 등) | 7.261215.0 (2026-12-15) | CTI 지식 그래프. 취약점 RAG에는 과함 | **제외** |
| DFIR-IRIS | LGPL-3.0 | 피드 최상단 v3.0.0-beta.28 (2026-12-15). 최신 안정판은 미확인 | 사고 조사 협업 도구. 화면·데이터 모델 참고용 | **참고만** |

**결론: 직접 구현 (최소 인시던트 모델)**
- 이 프로젝트의 차별점은 "AI 제안 → 결정적 검증 → 사람 승인 → 적용 → 재검증 → 롤백"이라는 안전한 루프 자체다. SOAR를 가져오면 그 루프가 외부 제품 안으로 들어가 설계 의도를 보여주기 어렵다.
- 라이선스 측면: Shuffle·Tracecat·Wazuh 엔진은 AGPL이다. 수정해서 네트워크 서비스로 제공하면 소스 공개 의무가 생긴다. TheHive 5, OpenCTI EE, Tracecat EE는 상용 조건이다.
- 구현 범위는 작게 잡는다: `Incident`, `Evidence`, `Proposal(templateId, params)`, `ValidationResult`, `Approval`, `Execution`, `Verification`, `Rollback` 정도와 상태 전이, 감사 로그.
- DefectDojo를 비교 대상으로 남기는 이유: 스캐너 결과 dedup·추적은 직접 만들면 시간이 들고 핵심 가치도 아니다. S2 결과가 많아지면 DefectDojo를 "Finding 저장소"로 두고 DefenseLoop은 대응 루프만 맡는 분리안을 ADR로 비교할 수 있다.

**출처**
- https://github.com/DefectDojo/django-DefectDojo
- https://github.com/TheHive-Project/TheHive (API: archived=true), https://docs.strangebee.com/thehive/installation/licenses/about-licenses/ (검색 요약), https://blog.strangebee.com/thehive5-3_release_blogpost (검색 요약)
- https://github.com/Shuffle/Shuffle , https://github.com/TracecatHQ/tracecat
- https://raw.githubusercontent.com/wazuh/wazuh/main/LICENSE , https://github.com/wazuh/wazuh/releases.atom
- https://github.com/OpenCTI-Platform/opencti , https://raw.githubusercontent.com/OpenCTI-Platform/opencti/master/LICENSE
- https://github.com/dfir-iris/iris-web/releases.atom

---

## 9. 방어용 트리아지 모델 평가에 쓸 데이터셋·벤치마크

| 후보 | 라이선스 | 상태 | DefenseLoop 적합성 | 판정 |
|---|---|---|---|---|
| CTIBench (NeurIPS 2024) | **CC BY-NC-SA 4.0** (LICENSE.txt, HF 태그 일치) | HF `AI4Sec/cti-bench` | CTI-RCM(CVE→CWE 1,000건), CTI-VSP(CVSS v3.1 벡터 예측 1,000건)는 취약점 트리아지와 직접 관련. 평가 전용으로만 | **참고만** (평가 보조) |
| SecEval (XuanwuAI) | 데이터 **CC BY-NC-SA 4.0**, 코드 MIT (README) | 마지막 push 2024-04 | 보안 지식 객관식. GPT-4로 생성한 문항. 트리아지 능력과 거리가 있다 | **참고만** |
| CyberMetric | HF `tihanyin/CyberMetric` 태그 apache-2.0. GitHub 저장소에는 라이선스 파일 미검출 | HF 수정 2025-01 | 보안 지식 객관식. 기본 모델 지식 회귀 확인용 정도 | **참고만** |
| SECURE (ACSAC'24) | 미확인 | 마지막 push 2024-08 | 산업제어시스템(ICS) 권고문 중심 6개 과제. 클라우드·웹 트리아지와 도메인이 다르다 | **제외** |
| CSIC 2010 HTTP | 미확인 | 2010 | 정상·이상 HTTP 요청. 다른 앱 트래픽이고 라이선스를 확인하지 못해 학습에 쓰지 않음. 정상/이상 분류 기준선 실험에만 고려 | **참고만** |
| 자체 라벨 평가셋 (DefenseLoop 인시던트) | 자체 | - | 실제 S1~S3 이벤트, 근거 문서 ID, 정답 템플릿, 보류 정답. 학습셋과 평가셋을 시나리오·시간 기준으로 분리 | **채택** (주 평가셋) |

**선택·제외 이유**
- DefenseLoop 모델의 일은 "이벤트 분류, 근거 선택, 사전 승인 템플릿 추천, 근거 부족 시 보류"다. 공개 벤치마크는 대부분 보안 지식 객관식이라 이 능력을 직접 재지 못한다. 주 평가셋은 자체 구축해야 한다.
- CTIBench의 RCM·VSP는 RAG 근거(CWE·CVSS) 해석 능력과 가까워 보조 지표로 쓸 수 있다. 다만 **NC-SA**라서 이것으로 학습한 어댑터나 변형 데이터는 같은 조건을 따라야 할 수 있다. 평가에만 쓰고 학습 데이터에는 섞지 않는다.
- 공격 수행형 벤치마크(CTF 풀이, 익스플로잇 작성 능력 평가 등)는 방어 트리아지 범위를 벗어나므로 제외한다. 이번 조사에서는 개별 이름과 라이선스를 확인하지 않았다.

**출처**
- https://github.com/xashru/cti-bench (현재 리다이렉트), https://raw.githubusercontent.com/xashru/cti-bench/main/LICENSE.txt , https://huggingface.co/api/datasets/AI4Sec/cti-bench
- https://github.com/XuanwuAI/SecEval (README Licenses 절)
- https://huggingface.co/api/datasets/tihanyin/CyberMetric , https://github.com/cybermetric/CyberMetric
- https://github.com/aiforsec/SECURE (README), https://arxiv.org/abs/2405.20441v3
- https://www.tic.itefi.csic.es/dataset/ (검색 요약)

---

## 10. 라이선스·운영 함정 모음

1. **Nikto DB**: 코드는 GPL-3.0이지만 DB 파일은 공식 패키지로만 배포 가능하다. 이미지로 묶어 재배포하기 어렵다.
2. **TheHive**: OSS 4.x는 archived. 5.x Community는 등록제이고 기본 2 사용자·1 조직, 1년 갱신이다.
3. **Tracecat**: AGPL 본체 + 상용 EE. DefenseLoop 핵심인 HITL 승인 기능이 EE 쪽에 있다.
4. **OpenCTI**: Community Apache-2.0, 플레이북·AI 기능은 EE 라이선스.
5. **Wazuh**: GPL-2.0 + 엔진은 AGPL-3.0. Shuffle 백엔드도 AGPL-3.0.
6. **OSV 벌크**: 소스별 라이선스. Chainguard/Wolfi는 CC-BY-NC-ND 4.0이고 상용 스캐너용 별도 라이선스가 있다. 전체 zip을 그대로 재배포하지 않는다.
7. **CVE 리스트**: OSS 라이선스가 아니라 CVE Program Terms of Use를 따른다.
8. **EPSS**: 무료 공개, 출처 표기 요청. 공식 오픈 데이터 라이선스는 확인하지 못했다.
9. **CTIBench·SecEval**: CC BY-NC-SA 4.0. 학습에 쓰면 결과물에 SA 조건이 따라올 수 있으므로 평가 전용으로.
10. **Docker Scout**: 상용. 무료 플랜은 Scout 활성 저장소 3개까지.
11. **Trivy (라이선스가 아니라 신뢰 문제)**: 2026-03 공급망 침해(CVE-2026-33634). Action은 SHA 고정, 이미지는 digest 고정, cosign 검증.

---

## 미확인

1. go-ftw `quantitative` 모드가 실행 중인 외부 WAF(AWS WAF)를 대상으로 동작하는지, 아니면 CRS 트리와 내장 엔진 전용인지.
2. Leipzig Corpora 다운로드 코퍼스의 정확한 라이선스(CC BY / CC BY-NC). 공식 페이지가 봇 차단으로 열리지 않았다.
3. CSIC 2010 데이터셋 이용조건. 공식 페이지 본문을 받지 못했다.
4. GoTestWAF `false-pos` 세트의 하위 구성과 건수.
5. NVD 데이터 피드 이용조건과 공식 갱신 주기 원문(검색 요약만 확인). 1.1 피드는 실측으로 403 확인.
6. cvelistV5 baseline zip 크기, GitHub Advisory Database 전체 크기, Trivy DB 크기.
7. Trivy DB 하위 데이터 소스의 재배포 조건.
8. EPSS 점수 파일의 공식 라이선스(현재는 "무료 공개, 출처 표기 요청"만 확인). 검색 결과에 EPSS 모델 세대명(v4/v5)이 엇갈린다. 실측 헤더 값은 `model_version:v2026.06.15`.
9. DefectDojo가 Trivy·ZAP 결과 파서를 지원하는지(README에 이름 없음, 파서 문서 미열람).
10. Trivy의 CSAF VEX 지원 여부(문서에 포맷 목록 없음). CSAF 2.0 표준 자체도 이번에 원문을 열지 않았다.
11. kube-bench `job-eks.yaml`의 점검 범위(노드 한정 여부).
12. Policy Assistant의 공식 성숙도 표기(알파 여부).
13. DFIR-IRIS 최신 안정판 버전.
14. TheHive 5 Community 조건의 2025~2026 변경 여부(확인한 자료는 5.3 시기).
15. CyberMetric GitHub 저장소의 라이선스(HF 태그만 apache-2.0).
16. SECURE 데이터셋 라이선스.
17. AWS WAF 로그에서 Count 모드 매칭 규칙을 나타내는 필드명(정상 요청 세트 집계 설계에 필요).
18. EKS VPC CNI NetworkPolicy의 세부 제약(검색 요약에 "Deployment로 만든 pod에만 적용" 같은 문구가 있었으나 원문 대조를 하지 못해 본문에 넣지 않음).
