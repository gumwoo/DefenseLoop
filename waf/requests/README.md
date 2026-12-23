# 정상·위험 요청 세트

WAF 규칙을 바꾸기 전과 후에 같은 요청을 보내서, 정상 요청이 막히는지(오탐)와 위험 요청이 통과하는지(미탐)를 본다.
형식은 go-ftw v2.8.0 시험 파일(ftw-tests-schema v3)이다.

- 생성기: [`generate.py`](generate.py). 표준 라이브러리만 쓰고 시드를 고정한다. `just reqset`으로 만들고 `just reqset-check`로 검사한다.
- 생성물: [`generated/`](generated/). 세트별 YAML과 [`manifest.json`](generated/manifest.json)(시드, 생성기·파일 SHA-256, 건수, 분포, 대상 앱 이미지, 출처). 손으로 고치지 않는다.
- go-ftw 설정: [`ftw-coraza-local.yaml`](ftw-coraza-local.yaml)(로컬 Coraza 경유), [`ftw-app-local.yaml`](ftw-app-local.yaml)(WAF 없이 앱 직접)
- 재검증: control-plane이 이 세트를 빌드할 때 넣고, 승인된 대응마다 정책을 바꾸기 전과 켜진 뒤에 한 번씩 보낸다([재검증](../../docs/design/reverification.md)). 상태 코드가 아니라 WAF 로그로 판정한다.
- 실행 기록: [`experiments/smoke-coraza-crs-request-set-v0`](../../experiments/smoke-coraza-crs-request-set-v0/README.md)

## 세트 (v0, seed 2026)

| 세트          | 라벨 | rule_id | 건수 | 내용                                                                                                                               |
| ------------- | ---- | ------- | ---- | ---------------------------------------------------------------------------------------------------------------------------------- |
| benign-flow   | 정상 | 100     | 88   | 화면 첫 호출, 상품 검색·상세·리뷰 조회·이미지, 리뷰 작성, 로그인 실패, 비밀번호 찾기 질문, 주문 추적, 로그인 만료 뒤 장바구니 조회 |
| hard-negative | 정상 | 200     | 106  | 공격 문법의 일부가 섞인 정상 입력을 검색어·리뷰·로그인에 넣은 것(오탐 유발형)                                                      |
| attack        | 위험 | 300     | 48   | SQL 인젝션, XSS, 명령 주입, 경로 조작, 스캐너 User-Agent, JNDI 조회 문자열, NoSQL 연산자 주입                                      |

요청 대상은 Juice Shop v20.5.0의 라우트(`server.ts`)와 화면 흐름에서 골랐다.
v20.5.0의 `swagger.yml`에는 B2B 주문 `POST /orders` 하나만 있어서 OpenAPI로는 세트를 만들 수 없었다.

## 라벨 규칙

라벨은 세트가 정한다. 생성 규칙이 곧 라벨이다.

- 정상: Juice Shop 화면에서 사람이 보낼 만한 요청.
  hard-negative 값에는 SQL 예약어, 따옴표, 기호, 경로처럼 보이는 문자열, 명령어 이름, 한글·이모지·전각 문자가 들어간다.
  다만 값이 들어가는 자리의 쿼리·마크업·명령 구조를 바꾸는 구문은 넣지 않는다.
  예: 따옴표를 닫은 뒤 조건·주석 붙이기, 태그나 이벤트 속성, `javascript:` URL, 명령 구분자나 명령 치환 뒤의 명령.
  작은따옴표 하나처럼 구문을 깨뜨리기만 하는 문자는 넣는다.
  경로 조작(`../`, null byte), 알려진 스캐너의 User-Agent, JNDI 조회 문자열도 넣지 않는다.
- 위험: 위의 구조를 바꾸는 구문, 경로 조작, 스캐너 User-Agent, JNDI 조회 문자열 가운데 하나를 담은 요청. 직접 작성한 페이로드만 쓰고, 이 저장소의 실습 앱(로컬 kind의 Juice Shop)에만 보낸다.
  JNDI 문자열의 호스트는 해석되지 않는 예약 도메인(`.invalid`)이다.

## 기대 상태 코드

go-ftw cloud mode는 `output.status`가 없는 시험을 무조건 통과로 본다(go-ftw `runner/check_status.go`). 그래서 모든 시험에 기대 상태 코드를 적었다.

- 정상 요청: WAF 없이 앱이 돌려주는 코드. 200만 있는 것은 아니다.
  로그인 실패는 401, 리뷰 작성은 201이다. 작은따옴표가 든 검색어·이메일은 500이다(Juice Shop이 입력을 SQL 문자열에 이어 붙이는 의도된 취약점).
- 위험 요청: 403(차단). 지금 로컬 Coraza는 모든 규칙이 관측인 상태로 시작하므로([WAF 어댑터](../../docs/design/waf-adapter.md)), 차단으로 올린 규칙이 없으면 위험 세트는 이 기대값과 맞지 않는다.
- 정상 세트의 기대값은 앱에 직접 보내서 확인한다(`ftw-app-local.yaml`). 모두 맞아야 한다.

## 정상 요청에 걸린 규칙

[`normal_request_rules.py`](normal_request_rules.py)는 정상 세트를 보내 잰 기록에서 "정상 요청에 걸린 규칙" 목록([`policies/coraza-crs-normal-request-rules.json`](../../policies/coraza-crs-normal-request-rules.json))을 만든다. control-plane은 이 규칙을 차단으로 바꾸지 않는다([바꿀 규칙 정하기](../../docs/design/rule-planning.md)).

- 지금 목록은 [`probe-coraza-policy-reload`](../../experiments/probe-coraza-policy-reload/README.md)의 기록에서 나왔다. `just normal-request-rules`로 다시 만들고, `just reqset-check`가 커밋된 파일과 같은지 본다.
- 정상 세트나 WAF 이미지를 바꾸면 검사가 실패한다. 모든 규칙이 관측인 WAF에 세트를 다시 보내 재고, 스크립트의 기록 경로와 세트 해시를 바꾼다.
- AWS WAF의 목록은 [`probe-aws-waf-request-set`](../../experiments/probe-aws-waf-request-set/README.md)의 기록에서 만든다. 기록이 없으면 건너뛴다. 이 기록에는 세트 해시가 들어 있어 스크립트를 고치지 않아도 된다.

## 실행

```sh
just reqset
kubectl --context kind-defenseloop -n lab port-forward svc/coraza 18080:8080
ftw run --config waf/requests/ftw-coraza-local.yaml -d waf/requests/generated
```

- 모든 요청에 `Host: juice-shop.lab`과 시험 ID 헤더 `X-DefenseLoop-Test-Id: <세트>-<번호>`가 붙는다. WAF 로그와 요청을 이 헤더로 잇는다.
- 리뷰 작성(PUT)은 앱 데이터를 바꾼다. 앱에 직접 보내면 리뷰가 쌓인다.
- go-ftw 실행 파일은 저장소에 넣지 않는다. [v2.8.0 릴리스](https://github.com/coreruleset/go-ftw/releases/tag/v2.8.0)에서 받아 `ftw-checksums.txt`로 SHA-256을 확인하고 쓴다.

## 한계 (v0)

- 건수가 적다(정상 194, 위험 48). 평가용 정상 세트는 가능하면 1,000건 이상으로 늘린다(기획서 13절 정량 검증 계획).
- 로그인한 사용자의 흐름(장바구니, 주문, 결제, 주소)이 없다. 토큰을 받아 이어 보내는 단계가 필요하다.
- go-ftw의 상태 코드 판정은 1차 확인이다. 왜 막혔는지는 WAF 로그의 규칙 ID로 본다.
