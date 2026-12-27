# 1차 시연 예행연습

녹화하기 전에 로컬 kind에서 S1(웹 공격)과 S3(내부 통신)를 처음부터 끝까지 돌린 기록이다. 녹화 순서는 [순서표](recording-guide.md)에 있다.
**동작 확인용이다.** 한 PC에서 한두 번 돌린 기록이고 성능 수치로 쓰지 않는다.

- 환경: 2026-12-26, 개인 PC의 kind, `main`의 `8d3d9c1`로 만든 이미지, Ollama 0.40.25, 모델 `defenseloop-qwen3-4b`([Modelfile](../run-agent-v1-local/Modelfile))
- 승인: 같은 이미지로 띄운 임시 Pod에 시험용 계정(`temp-approver`)을 만들어 눌렀다. 끝나고 지웠다. `operator` 로그인은 이번에 확인하지 않았다.
- 아래 시각은 UTC다.

## 결과

| 사건       | 무엇                             | 승인 대기까지                | 승인부터 해결까지 | 끝난 상태   |
| ---------- | -------------------------------- | ---------------------------- | ----------------- | ----------- |
| `d59b9a32` | S1, SQL 인젝션 요청 3건          | 가지 못함(검증기 거절)       |                   | 사람이 닫음 |
| `c41cab8d` | S1, SQL 인젝션 요청 1건          | 공격부터 2분 12초            | 51초              | `RESOLVED`  |
| `820f8b1f` | S3, `web → ledger`               | 정책을 연 시각을 남기지 못함 | 33초              | `RESOLVED`  |
| `6aebd729` | S3, 정책을 쓰기 전부터 막혀 있음 | 정책을 연 지 23초            | 33초              | `RESOLVED`  |

- `c41cab8d`: 같은 공격이 200에서 403이 됐고 정상 검색은 그대로 200이다([요청](results/s1-requests.txt)). 재검증에서 정상 요청 194건은 모두 통과했고, 공격 요청 48건 가운데 WAF가 막은 것은 0건에서 6건이 됐다. 이번에 차단으로 바꾼 규칙 셋이 막는 만큼이다.
- `820f8b1f`: 정책을 쓴 지 1초 안에 `web → ledger`가 막혔고, `orders → ledger`와 `web → orders`는 한 번도 끊기지 않았다(1초마다 시험, [web](results/s3-probe-web.txt), [orders](results/s3-probe-orders.txt)).
- `POLICY_ACTIVE`에 적힌 시간은 실제와 맞았다. S3는 "약 14초"이고 쓰기부터 기록까지 14.1초다. S1은 "약 40초"이고, 밖에서 1초마다 물은 표지로는 쓴 지 40.1~41.0초 사이에 새 정책으로 바뀌었다([표지](results/s1-probe-waf.txt)).
- `6aebd729`: 승인하기 전에 `web`의 라벨을 바꿔, 정책은 열린 채 통신만 막았다. `POLICY_ACTIVE`를 남기지 않고 해결됐고, 사유에 "정책을 바꾸기 전부터 막혀 있어 정책이 켜졌는지는 확인하지 못함(web-to-ledger)"이 남았다.
- WAF 규칙을 모두 관측으로 되돌리는 데는 62초가 걸렸다([시각](results/reset-time.txt), [표지](results/reset-probe-waf.txt)).

## 모델의 불확실성이 ID에 따라 바뀐다

`d59b9a32`는 모델이 규칙과 대응을 맞게 골랐지만 `uncertainty`를 `HIGH`로 답해, 검증기가 `UNCERTAINTY_HIGH`로 거절했다. 사건을 만들지 않고 에이전트에게 직접 물어 까닭을 좁혔다.

| 물은 것                                                         | `HIGH`    | 원자료                                   |
| --------------------------------------------------------------- | --------- | ---------------------------------------- |
| `d59b9a32`와 똑같은 입력                                        | 4번 중 4  | [ask-cold](results/ask-cold.jsonl)       |
| SQL 인젝션 셋과 XSS 하나를 3번씩, 근거 ID는 `ev-waf-1`처럼 짧게 | 12번 중 0 | [ask-attacks](results/ask-attacks.jsonl) |
| SQL 인젝션 1건, 사건 ID와 근거 ID만 바꿈                        | 10번 중 3 | [ask-ids](results/ask-ids.jsonl)         |
| XSS 1건, 사건 ID와 근거 ID만 바꿈                               | 10번 중 2 | [ask-ids](results/ask-ids.jsonl)         |

첫 줄은 사건의 근거를 DB에서 읽어 그대로 보낸 것이고 스크립트는 남기지 않았다. 나머지는 `ask_attacks.py`와 `ask_ids.py`로 물었다.

판단과 상관없는 ID가 달라지면 답이 달라진다. 그래서 새 사건이 승인 대기까지 갈지는 보내 봐야 안다. 짧은 ID로 물은 12번은 모두 `MEDIUM`이었지만, 그 방법이 낫다고 볼 만큼 재지는 않았다. 앱은 이 실험 뒤에 고쳤다([TS-009](../../docs/troubleshooting/TS-009-same-attack-different-answer.md)).

## 확인하지 않은 것

- 앱이 스스로 되돌리는 경우
- 실제 녹화. 그 뒤에 했다([결과](../run-demo-recording/README.md))

## 다시 하기

1. `just images`, `just local-roles agent`, `just local-shop`으로 띄우고 `just local-roles-check`로 점검한다([이번 출력](results/local-roles-check.txt), 94개 통과). 앞서 떠 있던 것은 [before.txt](results/before.txt)에 있다.
2. [순서표](recording-guide.md)대로 한다. 순서표의 짧은 명령은 [`demo.ps1`](demo.ps1)에 있다.
3. 사건 기록은 `bash experiments/run-demo-rehearsal/save.sh <결과 폴더> <시작 시각 UTC>`로 옮긴다([이번 기록](results/db.txt)). 사람이 콘솔에 적은 결정 사유는 옮기지 않는다.

`probe.py`(통신)와 `probe_waf.py`(켜진 정책)는 1초마다 시험해 바뀐 순간을 적는다. 공격을 보내지 않아 사건이 생기지 않는다.
