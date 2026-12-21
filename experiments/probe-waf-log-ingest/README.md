# WAF 로그 수집 동작 확인 (로컬 Docker)

[WAF 로그 수집 설계](../../docs/design/waf-log-ingest.md)가 기대는 Coraza 감사 로그 설정과 PostgreSQL 한도를 로컬 Docker로 한 번 확인한 기록이다.
**동작 확인용이다.** 한 번 돌린 결과이고 성능·탐지 수치로 쓰지 않는다.

- 실행: 저장소 루트에서 `python experiments/probe-waf-log-ingest/run.py experiments/probe-waf-log-ingest/results`. Docker만 있으면 된다.
- 환경: [`results/env.json`](results/env.json). 이미지는 local 오버레이·base 매니페스트와 같은 digest를 쓴다.
- 원자료
  - [`results/coraza-default.log`](results/coraza-default.log), [`results/coraza-on-abfhkz.log`](results/coraza-on-abfhkz.log): Coraza 컨테이너 표준 출력 그대로
  - [`results/summary.json`](results/summary.json): 위 로그에서 시험 ID별로 뽑은 응답 코드, 감사 기록 유무, 규칙 ID, 줄 바이트 수
  - [`results/postgres-limits.txt`](results/postgres-limits.txt): psql 출력 그대로

## 방법

1. Juice Shop과 coraza-crs를 같은 Docker 네트워크에 띄운다. Coraza는 매니페스트와 같게 uid 1000, `--cap-drop ALL --cap-add NET_BIND_SERVICE`로 띄운다.
2. 감사 로그 설정 두 가지(이미지 기본값, `CORAZA_AUDIT_ENGINE=On` + `CORAZA_AUDIT_LOG_PARTS=ABFHKZ`)마다 같은 요청 7건을 보내고 표준 출력을 남긴다.
3. On + ABFHKZ에서는 이름이 1,000·12,000·16,000·24,000자인 헤더를 붙인 SQL 인젝션 요청도 보낸다.
4. PostgreSQL에서 인덱스가 걸린 TEXT 열에 3,000자 값 두 가지를 넣고, NUL이 든 바이트를 UTF-8 문자열로 바꿔 본다.

## 결과

요청 7건 (`summary.json`의 `requests`)

| 시험 ID           | 요청                                     | 응답 | 기본값 감사 기록   | On + ABFHKZ 감사 기록                  |
| ----------------- | ---------------------------------------- | ---- | ------------------ | -------------------------------------- |
| benign-flow-001   | 상품 검색 `apple`                        | 200  | 없음               | 있음                                   |
| benign-flow-002   | 상품 1 리뷰 조회                         | 200  | 없음               | 있음                                   |
| attack-sqli-001   | 상품 검색 `' OR 1=1--`                   | 403  | 있음(규칙 ID 없음) | 942100, 949110                         |
| attack-xss-001    | 로그인 email `<script>alert(1)</script>` | 403  | 있음(규칙 ID 없음) | 941100, 941110, 941160, 941390, 949110 |
| hard-negative-001 | 상품 검색 `select`                       | 200  | 없음               | 있음                                   |
| hard-negative-002 | 로그인 email `o'brien@example.com`       | 500  | 있음               | 있음                                   |
| missing-001       | 없는 경로 `/rest/no-such-endpoint`       | 500  | 있음               | 있음                                   |

- 기본값(`RelevantOnly`)은 7건 중 4건(403 2건, 500 2건)만 남겼다. 부분 K가 없어 규칙 메시지의 `data`가 `null`이었고, 500 응답 기록에는 응답 본문(E)이 들어 있었다.
- On + ABFHKZ는 7건을 모두 남겼다(로그의 감사 기록 11건은 준비 확인 요청 1건과 헤더 길이 요청 3건을 더한 수). K의 `data`에 `Matched Data: … found within ARGS:q: ' OR 1=1--`처럼 규칙에 걸린 인자 값이 남았다.
- 차단된 요청은 클라이언트가 403을 받았는데 감사 기록의 `response.status`는 0이었다.
- 가장 긴 감사 줄은 attack-xss-001의 15,334바이트였다.

헤더 이름 길이 (`summary.json`의 `headerNameLength`)

| 헤더 이름 길이 | 응답 | 감사 줄 바이트 수 |
| -------------- | ---- | ----------------- |
| 1,000자        | 403  | 5,079             |
| 12,000자       | 403  | 16,079            |
| 16,000자       | 403  | 20,079            |
| 24,000자       | 431  | 기록 없음         |

- Caddy는 24,000자 헤더 이름을 431로 돌려보냈고 Coraza 감사 기록은 없었다. 16,000자와 24,000자 사이의 정확한 경계는 재지 않았다.
- 요청을 보낸 쪽이 감사 줄을 containerd의 기본 줄 한도(16,384바이트)보다 길게 만들 수 있다.

PostgreSQL (`postgres-limits.txt`)

- `repeat('a', 3000)`은 저장됐고 `pg_column_size`는 44였다(압축).
- 무작위 영숫자 3,000자는 `index row size 3016 exceeds btree version 4 maximum 2704`로 실패했다.
- NUL이 든 바이트는 `invalid byte sequence for encoding "UTF8": 0x00`으로 실패했다.

## 한계

- kind가 아니라 Docker에서 돌렸다. CRI 로그 파일의 줄 나눔은 보지 않았다.
- 요청 7건의 구성은 설계 확인용이다. 요청 세트 v0와 다르다.
