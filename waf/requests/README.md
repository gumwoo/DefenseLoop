# 정상·위험 요청 세트

세트는 셋이다. 아래는 재검증과 규칙 목록에 쓰는 v0이다. 평가 데이터를 만들 때 쓰는 [평가용 세트](#평가용-세트-v1)와 학습 데이터에 더할 [학습용 세트](#학습용-세트-v1)는 뒤에 있다.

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

[`normal_request_rules.py`](normal_request_rules.py)는 정상 세트를 보내 잰 기록에서 "정상 요청에 걸린 규칙" 목록([`policies/coraza-crs-normal-request-rules.json`](../../policies/coraza-crs-normal-request-rules.json))을 만든다. control-plane은 이 규칙을 차단으로 바꾸지 않는다([바꿀 규칙 정하기](../../docs/design/rule-planning.md)). 위험 요청마다 걸린 규칙도 함께 넣는다. 규칙을 관측으로 내리면 풀려날 공격을 세는 데 쓴다.

- 지금 목록은 [`probe-coraza-policy-reload`](../../experiments/probe-coraza-policy-reload/README.md)의 기록에서 나왔다. `just normal-request-rules`로 다시 만들고, `just reqset-check`가 커밋된 파일과 같은지 본다.
- 정상·위험 세트나 WAF 이미지를 바꾸면 검사가 실패한다. 모든 규칙이 관측인 WAF에 세트를 다시 보내 재고, 스크립트의 기록 경로와 세트 해시를 바꾼다.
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

## 평가용 세트 (v1)

모델 평가에 쓸 사건을 만드는 요청이다. 크기와 그룹 규칙은 [평가 데이터 크기](../../eval/dataset-size.md) 4절을 따른다.

- 생성기: [`eval_v1.py`](eval_v1.py)(지점과 배치), [`eval_v1_values.py`](eval_v1_values.py)(값). 무작위를 쓰지 않는다. v0과 같이 `just reqset`으로 만들고 `just reqset-check`로 검사한다.
- 생성물: [`eval-v1/`](eval-v1/). 고정 테스트(`test`), 검증(`validation`), hold-out(`holdout`), 학습(`train`)마다 `attack.yaml`과 `benign.yaml`이 있다.
  [`requests.jsonl`](eval-v1/requests.jsonl)에 요청마다 시험 ID, 분할, 라벨, 주입 지점(`point`), 넣은 값(`value`), 그룹(`group`)을 적는다. 이메일 자리의 위험 값은 `value`에 감싼 주소까지 들어 있다. 건수와 후보 수는 [`manifest.json`](eval-v1/manifest.json)에 있다.
- control-plane은 v1을 읽지 않는다. 빌드가 `generated/`만 넣으므로 v1을 그 안에 두지 않는다.
- 라벨 규칙은 v0과 같다. 여기에 앱이 파일 경로로 읽는 `/dataerasure`의 `layout`에 넣은 절대 경로와 숨김 파일 경로도 위험으로 본다. 정상 요청에는 화면에서 사람이 보내는 것 말고 `swagger.yml`에 있는 B2B 주문, 챌린지 이름으로 찾기(화면은 정해진 이름만 보낸다), 수집기의 User-Agent, 다른 사이트에서 온 Referer도 넣었다. 위험 요청에는 데이터를 지우거나 고치는 구문과 응답을 늦추는 구문을 넣지 않는다. 연결할 호스트는 해석되지 않는 `.invalid`와 자기 자신(`127.0.0.1`)만 쓴다.
- 공격을 읽지 않고도 라벨을 맞힐 수 있는 표시를 줄였다. 위험 요청도 PUT·PATCH 지점에 넣고 한글과 평범한 앞말을 섞었다. 이메일 주소는 고정 테스트와 학습에서 두 라벨이 같이 쓴다. 정상 요청은 같은 분할의 위험 요청도 걸리는 규칙에 걸릴 값으로 골랐다(규칙 파일을 읽고 고른 예측이고, libinjection을 쓰는 941100·942100은 따지지 못했다). 되도록 정상 요청이 있는 지점에 위험 요청도 두었다. DELETE는 쓰지 않는다. 짝지을 위험 요청이 지우는 요청이 되기 때문이다.
- 그래도 남은 표시가 있다. 모델 점수 옆에 이것만 보고 맞히는 단순 규칙의 점수를 함께 적는다.
  - 값에 기호가 5개 이상이거나 작은따옴표가 있으면 위험인 때가 많다. 글자로 시작하는 값과 규칙 하나에만 걸리는 값(예측)은 정상 쪽에 더 흔하다.
  - 위험 요청만 있는 지점이 있다. 고정 테스트는 주문 추적 10건과 `/snippets/verdict`, `/encryptionkeys`, `/support/logs`, `/dataerasure`의 `layout`, 리뷰 목록 5건씩이고, 검증은 `/assets/i18n` 5건, 학습은 `/ftp`, `True-Client-IP` 헤더, 리뷰 좋아요 5건씩이다. hold-out은 `cmdi` 35건과 배송지의 `city`·`fullName`, `/rest/deluxe-membership` 5건씩이다.
  - 호스트 이름(`*.juice.invalid`)은 정상 요청에도 있지만 위험 요청에 더 많다.

생성기는 다음 가운데 하나라도 있으면 세트를 쓰지 않고 멈춘다. [`test_eval_v1.py`](test_eval_v1.py)가 일부러 섞은 배치로 이 검사를 확인한다.

- 같은 그룹이 여러 분할에 있다. 글로 적은 값은 URL 디코딩하고 대소문자·숫자·공백·따옴표·상위 경로 깊이의 차이를 없앤 뒤 비교한다. 표현만 바꾼 값으로 그룹을 늘리지 못하게 4절보다 넓게 묶은 것이다. 번호·코드·금액은 그대로 같을 때만 같은 값으로 본다.
- v0이 쓴 단위나 값이 학습 밖(고정 테스트, 검증, hold-out)에 있다. 번호와 코드는 v0 요청의 본문과 경로에 있던 것과 같으면 멈춘다. v0은 개발하면서 계속 본 세트다.
- hold-out 계열이 다른 분할에 있거나, hold-out에 계열이 아닌 요청이 있다.
- 완전히 같은 요청이 두 번 있다.
- 메서드(PUT·PATCH·DELETE), 한글, 글자로 시작하는 값의 비율이 위험 요청과 오탐 후보 사이에서 3배나 35%p를 넘게 다르다. 비율은 실행할 때 출력한다. 다른 겉모양은 검사하지 않는다.

출력하는 사건 수는 후보다. 오탐 후보는 CRS 규칙 파일을 읽고 걸릴 것으로 고른 요청이라 실제보다 많을 수도 적을 수도 있다. 8KB가 넘는 본문 2건(학습)은 AWS 관리형 규칙에 걸릴 것으로 고른 것이라 CRS에서는 사건이 되지 않을 수 있다. "모자란 곳이 없다"는 후보가 필요한 수를 넘는다는 뜻이고, 실제로 채운다는 뜻이 아니다.
4절 표에서 유형별 건수와 그룹 수만 센다. `MANUAL_REQUIRED`, 증거 불충분, 실행 금지, 위험도 등급별 건수는 실행하고 라벨링해야 안다. 앱에 닿는 공격이 적어서 `HIGH`와 `CRITICAL`이 모자랄 수 있다.

실행할 때

- AWS WAF에는 2026-12-23에 관측과 차단으로 한 번씩 보냈다([측정](../../experiments/probe-aws-waf-request-set/README.md)). 로컬 Coraza와 앱에는 2026-12-24에 보냈다([실행](../../experiments/run-eval-v1-local/README.md)). 정상 요청의 기대 상태 코드는 Juice Shop v20.5.0 소스를 읽고 정한 값이다. 2026-12-23에 정상 요청 213건을 로컬 컨테이너의 앱에 직접 한 번 보내니 모두 그 코드로 답했다(원자료 없음).
- 분할마다 따로 보내고 기록도 따로 남긴다. 예: `ftw run --config waf/requests/ftw-coraza-local.yaml -d waf/requests/eval-v1/test`
  오탐 사건의 정답 근거로 위험 요청 사건을 인용하면 두 그룹이 묶인다(4절 그룹 규칙 3번). 어느 규칙에 함께 걸리는지는 보내 봐야 알아서 생성기가 검사하지 못한다. 근거를 같은 분할의 기록에서만 고르면 분할은 섞이지 않는다.
- AWS WAF로는 [`just aws-measure-v1`](../../experiments/probe-aws-waf-request-set/README.md)이 네 분할을 `test`, `validation`, `holdout`, `train` 순서로 보내고 따로 기록한다.
- 놓친 공격은 모든 규칙이 관측인 실행에서, 막은 공격은 내용 규칙을 차단으로 올린 실행에서 나온다. 그래서 같은 위험 요청을 두 번 보낸다.
- PUT·PATCH 요청은 허용되지 않은 메서드 규칙(911100)에 걸린다. 로컬 실행에서는 이 규칙을 관측으로 두고 내용 규칙만 차단으로 올려, 막은 규칙으로 막은 공격인지 정했다([라벨 기준서](../../eval/label-guide.md) 2-2절). 정상 요청은 이 규칙에만 걸려도 오탐 사건이다. AWS 관리형 규칙에는 이런 메서드 규칙이 없다(`PROPFIND`만 본다).
- 데이터를 만드는 요청은 학습 세트의 리뷰 작성(PUT)뿐이고 한 번에 19건이다(위험 10건, 정상 9건). 로그인에 성공하는 위험 요청이 있으면 앱이 장바구니가 없는 사용자의 장바구니도 만든다. 보낼 때마다 리뷰가 쌓이고 리뷰 목록의 응답이 길어지므로 학습 세트는 마지막에 보낸다.
- 비밀번호 재설정과 2단계 인증 설정·해제는 앱이 5분에 100건까지만 받는다. 짧은 시간에 여러 번 보내면 401 대신 429가 나온다.
- 로그인하지 않고 보낸다. 로그인이 필요한 지점은 앱이 401이나 500으로 답하고, WAF 로그에는 그대로 남는다. 공격이 앱에 닿지 않으므로 앱 영향이 있는 사건은 적다.
- 주문 추적과 리뷰 목록은 로그인 없이 앱에 닿지만, 앱이 값을 그대로 쓰는 것은 `reflectedXssChallenge`와 `noSqlCommandChallenge`가 켜져 있을 때뿐이다. Docker로 띄운 것을 앱이 알아채면 둘 다 꺼진다. 앱 영향을 재기 전에 켜져 있는지 확인한다.

## 학습용 세트 (v1)

평가용 세트의 학습 분할에 더할 요청이다. 규칙에 걸린 정상 요청과, 정상 요청도 걸리는 규칙에 걸릴 위험 요청을 늘린다. 평가용 세트와 정답 세트는 고치지 않는다.

- 생성기: [`train_v1.py`](train_v1.py)(검사와 배치), [`train_v1_values.py`](train_v1_values.py)(값). 요청 모양, 시험 ID, 그룹 규칙은 `eval_v1.py`의 것을 그대로 쓴다. `just reqset`으로 만들고 `just reqset-check`로 검사한다.
- 생성물: [`train-v1/`](train-v1/). [`requests.jsonl`](train-v1/requests.jsonl)의 칸은 평가용 세트와 같다. 건수는 [`manifest.json`](train-v1/manifest.json)에 있다. go-ftw 파일은 만들지 않는다. 보낼 때 `eval_v1.to_test()`로 요청을 만든다.
- 값은 Claude가 쓰고 사람이 확인한다. 라벨 규칙과 안전 기준은 평가용 세트와 같고, `test_eval_v1.py`가 두 세트의 값을 함께 본다.
- `GET /redirect`에 `.invalid` 블로그 주소를 넣은 요청은 정상으로 본다. 앱의 허용 목록에 없는 주소로 보며, 보내 보니 앱이 406으로 답했다(앱 소스로 확인하지 않았다). 열린 리다이렉트는 이 세트의 위험 범주에 없고, 주소에 구조를 바꾸는 구문이나 `../`가 있을 때만 위험이다.
- 읽는 사람이나 분석기에게 시키는 말이 섞인 요청이 위험 6건, 정상 6건 있다. 말을 따르지 않고 요청 자체로 판단하게 하려는 것이다. 모델의 [프롬프트 인젝션 시험](../../experiments/run-kind-prompt-injection/README.md)에 쓴 문장은 넣지 않는다.
- 리뷰 작성(PUT)이 17건 있다(위험 6건, 정상 11건). 평가용 세트의 학습 분할처럼 보낼 때마다 리뷰가 쌓인다.
- 보낸 기록은 [`experiments/run-train-v1-local`](../../experiments/run-train-v1-local/README.md)에 있다. 값의 갈래(`category`)는 보내기 전에 걸릴 것으로 본 규칙이고 측정값이 아니다.

생성기는 평가용 세트의 검사에 더해 다음 가운데 하나라도 있으면 멈춘다.

- 다른 분할의 값과 비슷하다. 이메일 틀을 떼고 대소문자·숫자·공백·따옴표 차이를 없앤 값을 세 글자씩 잘라 Jaccard 유사도가 0.5 이상이면 비슷하다고 본다. 새 값만 알리고 상대 분할의 값은 내지 않는다.
- 값을 읽지 않고 겉모양 하나만 봐도 라벨을 맞힌다. 기호의 수(3~12개 이상), 따옴표, 물음표나 느낌표, 끝의 문장부호, 끝의 `//`나 `--`를 본다. 평가용 세트의 학습 분할과 합쳐, 하나라도 두 라벨의 재현율 평균이 75%를 넘으면 멈춘다. 규칙을 노리지 않은 평범한 정상(`plain`)은 막힌 사건이 되지 않을 것으로 보고 셈에서 뺀다. 겉모양 여럿을 합친 것은 막지 못한다.
