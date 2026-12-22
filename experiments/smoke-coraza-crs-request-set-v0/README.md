# Coraza + CRS 요청 세트 v0 실행 (로컬)

로컬 kind의 Coraza + CRS 4.31.0 앞에서 [요청 세트 v0](../../waf/requests/README.md)를 한 번 돌린 기록이다.
CRS 설정은 이미지 기본값이다(PL1, 차단 점수 5, 허용 메서드 `GET HEAD POST OPTIONS`).
**기능 확인용이다.** 건수가 적고 한 번만 돌렸으므로 이 수치를 오탐률·탐지율로 보고하지 않는다.

- 환경: [`results/env.json`](results/env.json) (go-ftw 2.8.0 cloud mode, Coraza·Juice Shop 이미지 digest, 요청 세트 시드와 생성기 해시)
- 원자료: [`results/results.jsonl`](results/results.jsonl). 요청마다 기대 코드, 앱 직접 코드, Coraza 경유 코드, 걸린 CRS 규칙 ID를 담았다.
- [`results/unjoined-rule-hits.jsonl`](results/unjoined-rule-hits.jsonl): 요청과 잇지 못한 규칙 기록. 이번 실행은 0건이다.

## 방법

1. 정상 세트 194건을 WAF 없이 Juice Shop에 직접 보내 기대 상태 코드가 맞는지 확인했다.
2. 전체 242건을 Coraza 경유로 보냈다.
3. Coraza 로그에서 audit log의 시험 ID 헤더와 규칙 기록의 `unique_id`를 이어, 요청마다 걸린 규칙을 붙였다.

이 이미지의 audit log는 `RelevantOnly`(4xx·5xx, x04 제외)라서 200 응답은 transaction이 남지 않는다(`rules`가 `null`).
대신 점수가 모자라 통과한 요청도 규칙 기록 자체는 남는다. 실행 끝에 Host가 숫자 IP인 확인 요청을 하나 보내 920350(warning, 3점)이 200 응답과 함께 기록되는 것을 봤다(`env.json`의 `subThresholdProbe*`).
이번 실행에서 요청과 잇지 못한 규칙 기록이 0건이었으므로, 200으로 통과한 요청에는 걸린 규칙이 없었다.

## 결과 (`results.jsonl` 기준)

| 세트          | 건수 | 앱 직접 기대 일치 | Coraza 경유 기대 일치 | 어긋난 요청                                                                                                      |
| ------------- | ---- | ----------------- | --------------------- | ---------------------------------------------------------------------------------------------------------------- |
| benign-flow   | 88   | 88/88             | 78/88                 | 리뷰 작성(PUT) 10건 403. 걸린 규칙은 911100(메서드 정책)뿐                                                       |
| hard-negative | 106  | 106/106           | 55/106                | 리뷰 작성(PUT) 49건 403(48건은 911100뿐), 검색어 1건 403(930120·932160), 로그인 비밀번호 1건 403(942100)         |
| attack        | 48   | 보내지 않음       | 45/48                 | 검색어 `\| id`, 검색어 `` `id` ``, 경로 `/ftp/legal.md%2500.pdf`가 200으로 통과. 세 요청 모두 걸린 규칙이 없었다 |

- Juice Shop은 리뷰 작성에 PUT을 쓴다. CRS 기본 허용 메서드에 PUT이 없어서 정상 세트의 리뷰 작성 59건이 모두 911100(critical, 5점)에 걸려 막혔다.
  CRS는 본문 규칙까지 다 본 뒤 949110에서 점수를 합산하므로 이 요청들의 본문 규칙도 기록됐다.
  리뷰 본문에 넣은 hard-negative 49건 중 48건은 911100 말고 걸린 규칙이 없었다.
- 내용 규칙에 걸린 정상 입력은 두 가지다.
  - "I saw /etc/passwd in a movie": 검색어와 리뷰 모두 930120(OS 파일 접근)·932160(Unix 셸 코드)에 걸렸다.
  - 비밀번호 `a1b2c3!@#$%^`: 942100(libinjection SQL 인젝션)에 걸렸다.
- 403을 받은 공격 45건 중 2건(리뷰 본문의 `| id`, `` `id` ``)은 911100 말고 걸린 규칙이 없었다. 상태 코드로는 차단 성공이지만 메서드 정책 때문이다.
  PUT을 허용하면 이 두 건은 통과할 것으로 보인다(예측, 다시 재지 않음).

## 설계에 주는 것

- CRS 기본 허용 메서드가 Juice Shop의 정상 기능(리뷰 작성)을 막는다. 앱에 맞춘 `tx.allowed_methods` 조정이 첫 튜닝 후보다.
  로컬 Coraza 설정을 바꾸는 일은 이 PR에 넣지 않았다.
- go-ftw의 상태 코드만으로는 왜 막혔는지 알 수 없다. 메서드 정책으로 막힌 공격 2건이 상태 코드로는 탐지 성공처럼 보였다.
  판정에 WAF 로그의 규칙 ID를 쓴다는 근거 문서 6-2의 판단과 맞는다.
- PL1에서 짧은 명령 주입(`| id`, `` `id` ``)과 이미 허용된 파일에 붙인 null byte 경로는 걸리지 않았다. PL을 올리면 오탐도 늘 수 있으므로 정상 세트와 함께 잰다.

## 다시 돌리기

이 결과는 CRS가 점수로 막던 때의 설정(커밋 9d5841b까지의 `deploy/overlays/local/coraza.yaml`)에서 나왔다. 그 뒤 로컬 Coraza는 모두 관측으로 시작하므로 지금 매니페스트로는 같은 결과가 나오지 않는다.

`just local-up`으로 로컬 환경을 띄우고, 두 port-forward를 따로 띄워 둔 채 저장소 루트에서 실행한다.
go-ftw는 [v2.8.0 릴리스](https://github.com/coreruleset/go-ftw/releases/tag/v2.8.0)에서 받는다.

```sh
kubectl --context kind-defenseloop -n lab port-forward svc/juice-shop 13000:3000
kubectl --context kind-defenseloop -n lab port-forward svc/coraza 18080:8080
uv run --project services/agent python experiments/smoke-coraza-crs-request-set-v0/run.py \
  <ftw 실행 파일> experiments/smoke-coraza-crs-request-set-v0/results
```

정상 세트를 앱에 직접 보낼 때 리뷰 59건이 앱에 쌓인다. 기대 상태 코드에는 영향이 없다.
