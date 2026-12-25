# DefenseLoop 개발 하네스 설계

- 작성일: 2026-12-18
- 범위: Claude Code와 사람이 같은 규칙으로 개발하도록 하는 장치 전체. 작업 규칙, 자동 검사, 코드 생성, 중복 탐지, 파일 구성, 가독성 기준을 다룬다. 모델 평가 코드("평가 하네스")는 기획서 13절 소관이라 여기서 다루지 않는다.
- 일정은 고려하지 않았다. 도입 순서만 6절에 둔다.
- 출처는 2026-12-18에 원문을 열어 확인했다(7절). 원문에서 확인하지 못한 내용은 "미확인"으로 표시했다.

## 0. 설계 원칙

조사한 자료에서 나온 원칙 다섯 가지다.

1. **반드시 지켜야 하는 규칙은 기계가 집행한다.** Claude Code 문서는 지시를 두 종류로 나눈다. CLAUDE.md·프롬프트·스킬은 모델이 읽고 판단하는 "비결정적" 지시이고, hook·deny 규칙·설정은 하네스가 매번 실행하는 "결정적" 지시다. 강조 표시를 붙여도 계속 놓치는 규칙은 hook으로 옮기라고 한다. 반대로 예외가 있는 선호는 hook으로 만들지 않는다.
2. **CLAUDE.md는 코드에서 알아낼 수 없는 것만, 짧게 쓴다.** 문서가 권하는 내용은 검사 명령, 코드가 오해를 부르는 곳, 저장소에 없는 결정, 두 번 이상 바로잡은 것이다. 파일당 200줄 미만을 권한다. 일부 경로에만 필요한 규칙은 `paths`가 있는 `.claude/rules/`로, 가끔 쓰는 절차는 필요할 때만 읽히는 스킬로 뺀다.
3. **명령은 한 곳에 정의하고 모두가 그것을 부른다.** 사람, Claude, git hook, CI가 각자 명령을 적으면 그것부터 중복이 된다. 작업 실행기(`just`) 한 곳에 정의하고 나머지는 그 레시피만 호출한다.
4. **중복은 생성으로 없애고, 남은 중복은 "새로 생긴 것"만 막는다.** 언어 사이의 같은 타입 정의는 계약 파일 하나에서 생성한다. 코드 중복은 탐지기로 보되, 기존 중복이 아니라 새로 생긴 중복만 CI에서 막는다.
5. **집행하는 규칙은 적게 유지한다.** Claude Code 문서는 hook과 deny 규칙이 마흔 개쯤 되면 대부분 선호일 것이라고 경고한다. 규칙은 같은 실수가 두 번 나왔을 때 추가하고, 주기적으로 지운다.

## 1. 계층 구조

| 계층 | 하는 일 | 수단 | 결정성 |
|---|---|---|---|
| L1 단일 진입점 | 모든 검사·생성·실행 명령 정의 | `justfile` | — |
| L2 포맷·린트 | 스타일 논쟁 제거 | Spotless(palantir-java-format), ruff·mypy, Prettier·typescript-eslint·`tsc`, `terraform fmt` | 결정적 |
| L3 구조 경계 | 모듈 의존 방향 강제 | Spring Modulith `verify()` + `allowedDependencies` | 결정적(테스트) |
| L4 계약 단일화 | 언어 사이 타입 중복 제거 | JSON Schema·OpenAPI → 코드 생성 | 결정적(생성 + 최신성 검사) |
| L5 중복 탐지 | 새 코드 중복 차단 | jscpd(baseline + 새 중복만 실패) | 결정적(CI) |
| L6 가독성 기준 | 사람이 읽기 쉬운 코드 | CLAUDE.md·`.claude/rules/`, 리뷰 서브에이전트 | 비결정적 |
| L7 Claude Code 집행 | 편집 직후 포맷, 위험 명령 차단, 종료 전 검사 | `.claude/settings.json` hook·deny | 결정적 |
| L8 커밋·CI | 마지막 관문 | lefthook(로컬), GitHub Actions(필수 검사) | 결정적 |

## 2. 계층별 설계

### L1. 단일 진입점: `just`

- **결정**: 저장소 루트의 `justfile`에 레시피를 정의한다. CLAUDE.md, lefthook, CI는 모두 이 레시피만 부른다.
- **레시피 초안**

| 레시피 | 하는 일 |
|---|---|
| `just setup` | 도구 설치 확인, git hook 설치 |
| `just fmt` / `just fmt-check` | 전 언어 포맷 적용 / 검사 |
| `just lint` | ruff, mypy, typescript-eslint, `tsc`, Spotless check |
| `just test` / `just test-one <경로>` | 전체 / 파일 하나(Claude가 자기 작업을 확인할 때) |
| `just arch` | Spring Modulith `verify()` 테스트 |
| `just gen` / `just gen-check` | 계약 → 코드 생성 / 생성물이 최신인지 검사 |
| `just gen-api` | control-plane 코드로 콘솔 API 문서(OpenAPI)를 다시 쓰고 콘솔 타입을 만든다. Docker 필요 |
| `just dup` | jscpd(새 중복만 실패) |
| `just check` | 위 검사 전부. CI 필수 검사와 같은 내용 |
| `just check-changed` | 바뀐 파일 범위만 빠르게. Stop hook용 |
| `just local-up` / `just local-down` | kind·DB·Juice Shop·Coraza·관측 구성 |
| `just aws-plan <stack>` | `terraform plan`만. apply·destroy 레시피는 두지 않는다(L7 참고) |

- **이유**: `just`는 빌드 시스템이 아니라 명령 실행기라서 make의 `.PHONY` 같은 특이점이 없고, Linux·macOS·Windows를 추가 의존성 없이 지원한다(확인, just README). 라이선스는 CC0-1.0(확인).
- **대안**: make. WSL2에 이미 있어 설치가 필요 없다. 레시피가 단순하게 유지되면 make로 바꿔도 된다.

### L2. 포맷·린트

| 언어 | 포매터 | 린터·타입 | 비고 |
|---|---|---|---|
| Java | Spotless + palantir-java-format | 컴파일러 경고 | Spotless는 Apache-2.0, Gradle·Maven 통합, `ratchetFrom`으로 바뀐 파일만 검사 가능(확인) |
| Python | ruff format | ruff check, mypy | src 레이아웃(L6) |
| TypeScript | Prettier | typescript-eslint, `tsc --noEmit` | |
| Terraform | `terraform fmt` | `terraform validate` | |
| YAML·JSON·Markdown | Prettier | — | |

- 포매터가 정하는 것은 문서에 쓰지 않는다. 스타일을 문장으로 적으면 CLAUDE.md만 길어지고 지켜진다는 보장도 없다.
- google-java-format과 palantir-java-format은 둘 다 Spotless가 지원한다. palantir 쪽이 줄 폭이 넓어(120) Spring 코드가 덜 줄바뀜된다는 이유로 골랐다(palantir 줄 폭 수치는 원문 미확인, 도입 시 확인).

### L3. 구조 경계: Spring Modulith

- **결정**: control-plane을 기능 단위 패키지(application module)로 나누고 `ApplicationModules.of(Application.class).verify()` 테스트를 CI 필수 검사에 넣는다.
- **검증 내용(확인, Spring Modulith 문서)**
  - 모듈 사이 순환 의존 금지
  - 다른 모듈의 내부 패키지 참조 금지(API 패키지로만 접근)
  - `@ApplicationModule(allowedDependencies = …)`를 쓰면 허용한 모듈 외 의존 금지
- **모듈 초안과 허용 의존**

| 모듈 | 책임 | 허용 의존 |
|---|---|---|
| `incident` | 사건, 상태 머신, 승인 | `audit`, `validation`, `contract` |
| `evidence` | 근거 저장, 검색 결과 ID 체계, WAF 규칙 ID의 종류 | — |
| `analysis` | 규칙으로 하는 분석, 분석 에이전트 호출, LLM 출력 수신·저장, 검증기 호출과 전이 | `incident`, `evidence`, `jobs`, `validation`, `contract` |
| `validation` | 결정적 검증기, 허용 템플릿 | `evidence`, `contract`(계약에서 생성한 타입) |
| `execution` | WAF·GitOps·NetworkPolicy 어댑터, 되돌리기 전에 지금 정책과 대조(reconcile) | `validation::approved-plan`(named interface), `kubernetes`, `aws` |
| `response` | 바꿀 규칙과 출발지 계산, 적용·재검증·롤백 워커, 적용 전에 지금 정책과 대조(reconcile), 작업 완료와 사건 전이를 한 트랜잭션에 묶기(ADR-001) | `jobs`, `incident`, `evidence`, `waflog`, `connectivity`, `execution`, `validation`, `audit` |
| `jobs` | 작업 큐, lease, heartbeat | — |
| `collector` | KEV·EPSS·cvelistV5·NVD 수집 | `evidence` |
| `waflog` | WAF 로그(Coraza, AWS WAF) 가져오기·정규화·저장 | `kubernetes`, `aws` |
| `connectivity` | 통신 매트릭스 읽기, 프로브로 연결 시험, 결과 저장 | — |
| `detection` | WAF 로그를 사건으로 묶고 근거로 붙이기, 허용하지 않은 통신이 열려 있으면 사건 만들기 | `connectivity`, `evidence`, `incident`, `waflog` |
| `kubernetes` | Kubernetes API에 붙는 HTTP 클라이언트. 계정(토큰)은 부르는 모듈이 정한다 | — |
| `aws` | AWS API에 서명해 붙는 HTTP 클라이언트. 자격 증명은 부르는 모듈이 정한다 | — |
| `audit` | 감사 기록 | — |
| `auth` | 콘솔 로그인, 역할, 콘솔 주소 제한 | — |

- **이 구조가 하는 일**: `analysis`(LLM 쪽)에서 `execution`으로 가는 의존 자체가 테스트에서 실패한다. "AI는 실행 권한이 없다"는 기획서의 핵심 원칙이 문서가 아니라 빌드에서 지켜진다. `execution`은 검증기를 통과한 계획 타입(named interface)만 받을 수 있다.
- **ArchUnit**: Spring Modulith가 모듈 경계를 이미 검사하므로 따로 쓰지 않는다. 모듈 안의 세부 규칙(예: 특정 패키지에서 AWS SDK 직접 호출 금지)이 필요해지면 그때 추가한다.
- Python(agent)은 패키지가 작아 경계 검사 도구를 두지 않는다.

### L4. 계약 단일화: 같은 타입을 두 번 쓰지 않는다

언어가 셋(Java, Python, TypeScript)이라 가장 큰 중복은 "같은 데이터 구조를 언어마다 손으로 다시 쓰는 것"이다. 계약 파일 하나를 기준으로 생성한다.

| 계약 | 기준 파일 | 생성·검증 |
|---|---|---|
| LLM 분석 결과(에이전트 → control-plane) | `contracts/analysis-result.schema.json`(JSON Schema 2020-12) | Python: datamodel-code-generator로 Pydantic v2 모델 생성(MIT, 결정적 생성, 확인). Java: networknt json-schema-validator로 수신 JSON을 같은 스키마로 검증(Apache-2.0, Draft 2020-12 지원, 확인) 후 jsonschema2pojo로 생성한 타입에 매핑(Apache-2.0, Jackson 3 지원, 확인). vLLM·Ollama에 보내는 `response_format`도 같은 파일을 쓴다 |
| 콘솔 REST API(control-plane → 콘솔) | Spring 코드에서 springdoc-openapi가 만든 OpenAPI. 테스트(`ConsoleApiDocumentTest`)가 `apps/console/src/generated/openapi.json`으로 써서 커밋한다 | openapi-typescript로 TS 타입 생성(MIT, OpenAPI 3.0·3.1, 런타임 의존 없음, 확인). springdoc v3.x는 Spring Boot 4 계열 대응(확인). springdoc은 테스트 의존성이라 실행 jar에 들어가지 않는다 |
| DB 스키마 | Flyway 마이그레이션 | 코드 생성 없음 |

- **생성물 처리**: 생성 코드는 `generated/` 폴더에 커밋한다. 읽기 쉽고 Claude가 바로 참조할 수 있다. `just gen-check`(CI에서는 바뀐 영역에 따라 `just gen-agent-check`, `just gen-console-check`)가 "다시 생성했을 때 차이가 없는지"를 검사한다. 콘솔 API 문서는 원본이 Java 코드라, 문서가 코드와 같은지는 control-plane 테스트(`ConsoleApiDocumentTest`)가 검사한다. 생성물은 포맷·린트·중복 검사에서 제외하고, 손으로 고치지 못하게 L7 hook으로 막는다.
- **LLM 출력 스키마 하나로 세 곳을 묶는 효과**: 모델에 강제하는 형식(구조화 출력), Python이 파싱하는 타입, Java 검증기가 받는 타입이 항상 같다. 기획서의 "형식은 디코딩에서 강제, 의미는 Java 검증기"가 같은 파일 위에서 동작한다.
- **미확인**: jsonschema2pojo가 Java record를 생성하는지는 확인하지 못했다. record가 안 되면 생성 클래스를 그대로 쓰고, 도메인 로직은 생성 타입에 넣지 않는다.

### L5. 중복 탐지: jscpd

- **결정**: jscpd를 CI에서 돌리되 기준선(baseline) 대비 **새로 생긴 중복만** 실패시킨다(`--baseline`, `--fail-on-new-clones`). 결과는 SARIF로 GitHub Code Scanning에 올린다.
- **이유(확인, jscpd README)**: MIT, Rust 엔진 단일 바이너리, 220개 이상 언어를 한 도구로 본다(Java·Python·TS를 따로 다른 도구로 볼 필요 없음). 기준선 기능으로 "이미 있는 중복은 허용, 늘어나면 실패"가 된다. MCP 서버도 내장해서 Claude가 작성 중인 코드 조각이 기존 코드와 중복인지 물어볼 수 있다.
- **대안**: PMD CPD는 Java에 강하고 `--ignore-identifiers`로 이름만 다른 구조 중복도 잡지만(확인), Python·TS를 위해 결국 다른 도구가 필요하다.
- **중복을 어떻게 판단할지(사람 규칙)**
  - 같은 지식(규칙·계산·형식)이 두 곳에 있으면 하나로 모은다. 모양만 비슷하고 바뀌는 이유가 다르면 그대로 둔다.
  - 한 번만 쓰는 헬퍼·유틸·추상화는 만들지 않는다. 세 번째로 같은 코드를 쓸 때 추출을 검토한다.
  - 테스트 코드의 반복은 읽기 쉬우면 허용한다. 표 기반 테스트로 줄인다.
- 생성 코드(`generated/`)와 마이그레이션은 검사에서 제외한다.
- Java `import` 문은 비교에서 뺀다(`.jscpd.json`의 `ignorePattern`). 같은 Spring 타입을 쓰는 클래스끼리 import 묶음이 50토큰을 넘어 중복으로 잡혔기 때문이다(작업 큐 PR에서 2건). 같은 지식이 두 곳에 있는 것이 아니다. import를 빼도 메서드 본문 중복은 그대로 잡는 것을 확인했다.

### L6. 가독성과 파일 구성

#### 파일 구성

| 영역 | 구성 | 근거 |
|---|---|---|
| control-plane(Java) | 기능 단위 패키지(L3 모듈). `controller/`·`service/`·`repository/`를 앱 전체에 가로로 두지 않는다 | Spring Modulith가 패키지 구조로 모듈을 인식(확인) |
| agent(Python) | src 레이아웃(`src/defenseloop_agent/`) | 설치된 패키지로만 실행되어 "로컬 폴더라서 우연히 import되는" 문제를 막는다(확인, Python Packaging Guide) |
| console(Next.js) | `app/`에는 라우트만, 화면 전용 컴포넌트는 라우트 옆 `_components/`(private folder), 여러 화면이 쓰는 것만 `src/components/` | Next.js는 구성 방식을 강제하지 않고 colocation과 `_` private folder를 제공(확인) |
| 인프라 | `infra/terraform/<stack>/`, `deploy/base` + `overlays/{local,aws}` | 개발 계획 2절 |

- 파일 하나는 한 가지 이유로 바뀌어야 한다. 파일 이름만 보고 무엇이 들어 있는지 알 수 있어야 한다.
- 용어 사전(`docs/glossary.md`)을 둔다. Incident, Evidence, Plan, ApprovedPlan, Lease, Reconcile 같은 도메인 용어를 Java·Python·TS·DB에서 같은 단어로 쓴다. 같은 것을 두 이름으로 부르는 것이 읽기 어려움의 큰 원인이다.

#### "사람이 짠 것 같은" 코드 기준

Google 코드 리뷰 가이드와 Anthropic의 Claude 프롬프팅 문서에서 나온 기준이다. Anthropic 문서는 최신 Claude 모델이 요청하지 않은 파일·추상화·유연성을 덧붙이는 경향이 있다고 직접 적고 있다.

| 기준 | 하지 않는 것 | 하는 것 |
|---|---|---|
| 복잡도 | 지금 필요 없는 일반화, 요청하지 않은 설정 가능성 | 지금 문제를 푸는 최소 구조. "읽는 사람이 빨리 이해할 수 없으면 복잡한 것"(Google) |
| 주석 | 코드가 하는 일을 다시 말하는 주석, 섹션 구분 배너, 바꾸지 않은 코드에 주석·docstring 추가 | 왜 이렇게 했는지만 쓴다(Google). 공개 API의 목적과 사용법은 문서 주석으로 |
| 방어 코드 | 일어날 수 없는 상황의 예외 처리·대체 경로, 내부 코드 재검증 | 시스템 경계에서만 검증한다: HTTP 입력, LLM 출력, 외부 API 응답(Anthropic 문서의 권고와 기획서 설계가 같음) |
| 추상화 | 구현이 하나뿐인 인터페이스, 한 번 쓰는 헬퍼 | 구현이 둘 이상일 때 인터페이스(예: WAF 어댑터는 AWS·Coraza 두 구현이라 둠) |
| 이름 | `Manager`, `Helper`, `Util`, `Processor`처럼 뜻이 없는 이름, 축약어 | 용어 사전의 도메인 단어. 무엇을 하는지 알 만큼 길고, 읽기 어려울 만큼 길지 않게(Google) |
| 범위 | 버그 수정 김에 주변 정리, 관련 없는 리팩터링 | 요청한 변경만. 정리가 필요하면 별도 PR |
| 테스트 | 테스트를 통과시키려는 하드코딩, 일어날 수 없는 경우의 테스트 | 동작을 설명하는 테스트 이름, 표 기반 테스트. 테스트도 유지보수할 코드다(Google) |
| 일관성 | 주변 코드와 다른 패턴을 새로 도입 | 기존 코드의 방식을 따른다(Google: 다른 규칙이 없으면 기존 코드와 일관성) |

이 표는 L7의 리뷰 서브에이전트와 `/code-review`의 기준으로도 쓴다. 다만 "스타일"은 리뷰에서 빼라고 한 Claude Code 문서의 권고를 따른다. 리뷰어는 무언가를 찾으라고 하면 항상 찾아내고, 그걸 다 고치면 추상화와 불필요한 테스트가 늘어난다.

### L7. Claude Code 하네스 파일

```
CLAUDE.md                      # 전체 공통, 짧게
.claude/
├─ settings.json               # hook, deny 규칙 (저장소에 커밋)
├─ rules/
│  ├─ java.md                  # paths: services/control-plane/**
│  ├─ python.md                # paths: services/agent/**
│  ├─ frontend.md              # paths: apps/console/**
│  ├─ infra.md                 # paths: infra/**, deploy/**
│  └─ experiments.md           # paths: experiments/**, eval/**
├─ agents/
│  └─ reviewer.md              # 읽기 전용 리뷰 서브에이전트
└─ skills/
   └─ aws-session/SKILL.md     # AWS 회차 시작·종료 절차 (사용자만 실행)
CLAUDE.local.md                # 개인 설정, .gitignore
```

#### CLAUDE.md에 들어갈 것 (목표 80줄 이내)

- **명령**: `just check`, `just test-one <경로>`, `just gen`, `just local-up`
- **기준 문서**: 범위는 기획서 v0.4, 기술은 기술 선택 근거 문서. 근거 문서에 없는 라이브러리·도구를 추가하려면 근거 문서부터 고친다.
- **안전 경계**: LLM 출력은 신뢰하지 않는 입력이다. 검증기를 거치지 않는 실행 경로를 만들지 않는다(빌드에서는 L3가 막음).
- **오해를 부르는 곳**: `generated/`는 손으로 고치지 않고 `just gen`으로 만든다. 로컬 Coraza·양자화 모델 결과는 실험 수치가 아니다.
- **저장소에 없는 결정**: 공개 저장소라 시크릿·계정 ID·NC-SA 데이터 원본은 커밋하지 않는다. AWS 리소스는 회차 계획이 있을 때만 만든다.
- **가독성**: L6 표의 "하지 않는 것" 열을 다섯 줄 정도로 압축한 것

전역 `~/.claude/CLAUDE.md`에 이미 있는 내용(한국어, 최소 변경, 증거, 예측/실측 구분, 커밋 공동작업자 표기 금지)은 반복하지 않는다.

#### 경로별 규칙(`.claude/rules/`)

- `java.md`: 모듈 추가 시 `allowedDependencies` 지정, 예외 처리 방식(control-plane 공통 오류 응답 하나), 트랜잭션 경계는 서비스 메서드에서
- `python.md`: 생성된 Pydantic 모델만 사용, 모델 호출은 OpenAI 호환 API + `response_format` 하나로
- `frontend.md`: 서버 런타임 없음(정적 export), API 타입은 생성물만 사용
- `infra.md`: Terraform 밖 리소스 정리 순서, 회차별 시간 상한, `plan` 결과 검토 후에만 적용
- `experiments.md`: 실험 기록의 환경 필드 필수, 로컬 결과를 비교표에 섞지 않음, 예측·실측 표기

이 규칙들은 해당 경로의 파일을 다룰 때만 읽혀서 다른 작업의 문맥을 차지하지 않는다(확인, Claude Code 메모리 문서).

#### hook과 deny 규칙 (예외가 없는 것만)

| 종류 | 시점 | 내용 |
|---|---|---|
| PostToolUse | Edit·Write 후 | 편집한 파일 언어에 맞는 포매터 실행 |
| PreToolUse | Edit·Write 전 | `generated/`, `**/db/migration/` 기존 파일, `.env*` 편집 차단(종료 코드 2) |
| PreToolUse | Bash 전 | `terraform apply/destroy`, `kubectl apply/delete`(AWS 컨텍스트), 리소스를 바꾸는 `aws` 명령 차단. 전역 스킬 `infra-change-guard`의 차단 hook 설치 기능을 쓴다 |
| Stop | 턴 종료 시 | `just check-changed` 실패 시 종료 코드 2로 계속 작업하게 함. 8회 연속 차단되면 Claude Code가 종료를 허용한다(확인) |
| deny | 항상 | `Read(./.env*)`, 시크릿 파일 경로 |

- AWS 회차의 apply·destroy는 Claude가 실행하지 않는다. `aws-session` 스킬이 절차와 명령을 보여 주고, 사람이 `plan`을 보고 직접 실행한다.
- 각 hook은 만든 직후 일부러 어겨 보는 방식으로 동작을 확인한다(문서 권장).

#### 리뷰 서브에이전트(`.claude/agents/reviewer.md`)

- 읽기 전용 도구만 갖는다. PR 전 diff를 기획서·근거 문서·L6 기준과 대조해 정확성·안전 경계 위반·요구 누락만 보고하고, 스타일은 보고하지 않는다.
- 비용: 사용 중인 Claude 플랜 안에서 돈다. 유료 리뷰 봇이나 API 키가 필요 없다.
- 전역 스킬과 역할 분담: `/code-review`(일반 정확성 리뷰), `race-check`(lease·`LockToken`·승인 같은 동시성 시험), `engineering-records`(ADR·트러블슈팅 기록), `review-verify`(외부 리뷰 지적 검증)

#### AGENTS.md는 두지 않는다

AGENTS.md는 여러 코딩 에이전트가 함께 읽는 공개 형식이고, Claude Code도 읽을 수 있다(확인). 지금은 Claude Code만 쓰므로 CLAUDE.md 하나로 둔다. 다른 에이전트를 쓰게 되면 내용을 AGENTS.md로 옮긴다.

### L8. 커밋·CI

- **git hook: lefthook**(MIT, Go 단일 바이너리, 확인). pre-commit 단계에서 `just fmt-check`와 바뀐 파일 린트만 실행한다. 사람이 직접 커밋할 때도 같은 검사를 거친다.
  - 대안 pre-commit 프레임워크는 hook 도구 설치까지 관리해 주는 것이 장점이다(확인). 이 저장소의 도구는 Gradle·npm·uv가 이미 설치하므로 그 장점이 작고, Python 의존이 하나 늘어난다.
- **CI 필수 검사**: `just check`(포맷, 린트, 타입, 테스트, Modulith 검증, 생성물 최신성, 새 중복), Trivy, `terraform validate`, CodeQL. Dependabot·Secret scanning은 저장소 설정으로 켠다(근거 문서 2-6-2).
- CI는 로컬 hook과 같은 레시피를 부르므로, 로컬에서 통과하면 CI에서도 통과한다.
- PR에서는 바뀐 경로에 해당하는 작업만 돈다(`scripts/ci-changes.sh`). 여러 작업이 함께 쓰는 파일(`contracts/`, `justfile`, CI 설정)이 바뀌거나 판정이 실패하면 전부 돈다. Trivy·중복·prettier와 `main` 푸시는 항상 전부 돈다. CodeQL은 문서만 바꾼 PR에서 건너뛴다. 필수 검사 작업은 건너뛰면 통과로 처리되므로, 워크플로 단위 `paths` 필터 대신 작업 단위 조건으로 거른다.

## 3. 규칙의 수명

- **추가**: 같은 실수를 두 번 바로잡았을 때 추가한다(Claude Code 문서의 기준). 예외가 없으면 hook, 있으면 CLAUDE.md나 rules.
- **점검**: 마일스톤마다 `/doctor prompt-audit`로 오래되거나 서로 모순되는 지시, 없는 파일을 가리키는 지시를 찾는다(확인, 기능 존재). 모순된 두 지시가 있으면 Claude가 아무거나 고를 수 있다(확인).
- **삭제**: Claude가 코드에서 스스로 알아낼 수 있게 된 내용, 한 번도 걸리지 않은 hook은 지운다.

## 4. 이 설계가 막는 것과 못 막는 것

| 막는 것 | 수단 |
|---|---|
| LLM 쪽 코드가 실행기로 직접 가는 경로 | L3 Modulith 검증 |
| Java·Python·TS 타입 불일치, 손으로 고친 생성물 | L4 생성 + 최신성 검사 + 편집 차단 hook |
| 새로 늘어나는 복붙 코드 | L5 jscpd 새 중복 실패 |
| 포맷 차이로 생기는 diff 소음 | L2 + PostToolUse hook |
| Claude가 인프라를 직접 바꾸는 것 | L7 PreToolUse 차단 |
| 끝나지 않은 작업을 "완료"로 보고하는 것 | L7 Stop hook + L8 CI |

| 못 막는 것 | 대응 |
|---|---|
| 과한 추상화, 불필요한 주석, 어색한 이름 | L6 기준 + 리뷰 서브에이전트 + 사람의 PR 템플릿 점검. 도구로 판정할 수 없는 영역이다 |
| 모양은 다르지만 같은 지식이 두 곳에 있는 중복 | 용어 사전과 리뷰. jscpd는 텍스트·토큰 유사도 기준이다 |
| 잘못된 설계 결정 | ADR과 근거 문서 갱신 |

## 5. 기술 선택 근거 문서에 추가할 것

새로 고른 도구는 기준 문서 원칙에 따라 근거 문서에 올린다: `just`, Spotless(palantir-java-format), ruff, mypy, typescript-eslint, Prettier, Spring Modulith 검증, datamodel-code-generator, networknt json-schema-validator, jsonschema2pojo, springdoc-openapi, openapi-typescript, jscpd, lefthook.

## 6. 도입 순서

골격을 만들 때 아래 순서로 넣는다. 앞 단계가 뒤 단계의 전제다.

1. `justfile`, 포매터·린터 설정, CLAUDE.md 초안(명령과 기준 문서만)
2. lefthook, CI 필수 검사(`just check`)
3. PostToolUse 포맷 hook, PreToolUse 차단 hook(`infra-change-guard`), deny 규칙
4. control-plane 모듈 패키지와 Modulith 검증 테스트
5. `contracts/`와 코드 생성, `gen-check`
6. jscpd 기준선
7. `.claude/rules/`, 리뷰 서브에이전트, Stop hook. 실제로 코드가 생겨 규칙이 필요해질 때
8. `aws-session` 스킬. 첫 AWS 회차 전

## 7. 출처 (2026-12-18 확인)

- Claude Code best practices(CLAUDE.md 짧게, 결정적/비결정적 지시, Stop·PostToolUse hook, 리뷰 서브에이전트 "skip style"): https://code.claude.com/docs/en/best-practices
- Claude Code 메모리(200줄 권장, `.claude/rules/` `paths`, import, CLAUDE.local.md, AGENTS.md): https://code.claude.com/docs/en/memory
- Claude Code hooks 가이드: https://code.claude.com/docs/en/hooks-guide
- Claude Code skills(`disable-model-invocation`, 필요할 때만 로드): https://code.claude.com/docs/en/skills
- Claude Code subagents: https://code.claude.com/docs/en/sub-agents
- Claude Code settings: https://code.claude.com/docs/en/settings
- Claude 프롬프팅 모범사례(과잉 설계 경향과 억제 지침): https://platform.claude.com/docs/en/build-with-claude/prompt-engineering/claude-prompting-best-practices
- AGENTS.md: https://agents.md/
- Google Engineering Practices, What to look for in a code review: https://google.github.io/eng-practices/review/reviewer/looking-for.html
- Spring Modulith fundamentals / verification: https://docs.spring.io/spring-modulith/reference/fundamentals.html , https://docs.spring.io/spring-modulith/reference/verification.html
- jscpd: https://github.com/kucherenko/jscpd
- PMD CPD: https://pmd.github.io/pmd/pmd_userdocs_cpd.html
- datamodel-code-generator: https://github.com/koxudaxi/datamodel-code-generator
- networknt json-schema-validator: https://github.com/networknt/json-schema-validator
- jsonschema2pojo: https://github.com/joelittlejohn/jsonschema2pojo
- springdoc-openapi: https://springdoc.org/
- openapi-typescript: https://openapi-ts.dev/introduction
- Python src layout vs flat layout: https://packaging.python.org/en/latest/discussions/src-layout-vs-flat-layout/
- Next.js project structure: https://nextjs.org/docs/app/getting-started/project-structure
- Spotless: https://github.com/diffplug/spotless
- just: https://github.com/casey/just
- lefthook: https://github.com/evilmartians/lefthook
- pre-commit: https://pre-commit.com/
- 미확인: palantir-java-format 줄 폭, jsonschema2pojo의 record 생성 지원, Taskfile 문서(페이지 로드 실패로 비교에서 제외)
