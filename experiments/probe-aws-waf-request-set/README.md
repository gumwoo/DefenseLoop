# AWS WAF에 요청 세트 보내기 (미니 스택)

AWS WAF에 요청 세트를 보내, 요청마다 걸린 규칙과 막혔는지를 기록하는 도구다. 2026-12-23 미니 스택 1회차에서 돌린 기록이 있다("결과"). `just aws-measure`는 처음에 아래의 확인용 문장을 읽다 멈춰, 도구를 고치고 다시 돌렸다. 기록은 두 번째 것이다.

| 명령                          | 보내는 것             | 정책                                                  | 남는 곳                      |
| ----------------------------- | --------------------- | ----------------------------------------------------- | ---------------------------- |
| `just aws-measure`            | 재검증용 v0 242건     | 모든 규칙이 관측(Count)                               | `results/`                   |
| `just aws-measure-v1 observe` | 평가용 v1 533건       | 모든 규칙이 관측                                      | `results-v1/observe/<분할>/` |
| `just aws-measure-v1 block`   | 같은 533건을 한 번 더 | 공격을 찾는 규칙은 차단, 요청 형태를 보는 규칙은 관측 | `results-v1/block/<분할>/`   |

- 실행: [미니 스택](../../infra/terraform/mini-stack/README.md)을 띄운 뒤 저장소 루트의 Git Bash에서 돌린다. 순서도 거기에 있다. AWS에는 조회만 보내고, 요청 세트의 요청이 ALB와 Juice Shop으로 간다.
- `results/`에는 v0만 둔다. 정상 요청에 걸린 규칙 목록과 `just control-plane-run-aws`의 사건이 이 폴더를 읽으므로 v1을 섞으면 평가 데이터가 샌다.
- `results-v1/`의 `test`와 `holdout`은 기록만 하고, 규칙을 정하거나 고치는 근거로 쓰지 않는다. AWS 규칙을 나누는 기준은 보내기 전에 [라벨 기준서](../../eval/label-guide.md) 2-2절에 정해 두었다. 도구도 막힌 수와 걸린 규칙을 화면에 내지 않는다.
- 리뷰 작성 요청은 앱 데이터를 바꾼다. 스택을 지우면 함께 없어진다.

## 방법

### v0

1. Web ACL을 읽어 규칙마다 적힌 덮어쓰기가 모두 Count인지 본다. 아닌 것이 있거나 덮어쓰기가 없는 그룹이 있으면 멈춘다. 막힌 요청의 로그에는 걸린 규칙이 다 남지 않기 때문이다. 덮어쓰기에서 빠진 규칙은 여기서 알 수 없고, 그 규칙에 막힌 요청이 있으면 마지막에 실패로 끝난다.
2. 요청 세트 v0(정상 194건, 위험 48건)를 차례로 한 번 보낸다. 시험 ID 앞에 실행 ID를 붙여 다시 돌려도 앞의 로그와 섞이지 않게 한다.
3. CloudWatch Logs를 15초마다 읽어 시험 ID로 로그를 찾는다. 모두 찾거나 20분이 지나면 끝낸다. 로그가 없는 것이 모두 400을 받은 요청이면 ALB가 끊은 것으로 보고 3분만 더 기다린다. 조회가 이어서 다섯 번 실패해도 끝낸다. 어느 쪽이든 그때까지의 기록은 남는다.

걸린 규칙은 control-plane의 파서(`AwsWafLogParser`)와 같은 필드에서 읽는다. 상태 코드로는 판정하지 않는다.

AWS는 로그 전달을 설정할 때 같은 로그 그룹의 `log_stream_created_by_aws_to_validate_log_delivery_subscriptions` 스트림에 확인용 문장을 하나 남긴다. JSON이 아니어서 이 스트림은 건너뛴다.

### 평가용 v1

v0과 같은 방법에 다음이 더 있다.

1. 정책이 실행에 맞는지 본다. `observe`는 모두 Count여야 하고, `block`은 [`request-form-rules.json`](../../infra/terraform/mini-stack/request-form-rules.json)의 규칙만 Count이고 나머지는 Block이어야 한다. 다르면 보내지 않는다.
2. ALB의 주소마다 지금 정책의 표지 규칙이 다섯 번 이어서 답할 때까지 기다린다(최대 10분). Web ACL을 새로 만든 직후에는 옛 정책이 답할 수 있다.
3. `test`, `validation`, `holdout`, `train` 순서로 보낸다. 리뷰를 쌓는 요청은 `train`에만 있다. 로그는 다 보낸 뒤에 한꺼번에 기다리고, 분할마다 다른 폴더에 남긴다.
4. `block`은 끝까지 돈 `observe` 기록이 있어야 돈다. 관측에 로그가 없는 요청이 있으면 멈추지만, `status`가 400인 것은 ALB가 끊은 것일 수 있어 넘어가고 `notCompared`에 적는다. WAF는 막은 규칙에서 검사를 멈춰 그 뒤의 규칙이 로그에 없으므로, 같은 요청의 관측 기록과 짝지어 본다. 관측에서 차단 대상 규칙에 걸렸는데 막히지 않았거나 그 반대인 요청이 있으면(`differsFromObserve`) 실패로 끝난다.

정상 요청도 `block`에서 다시 보낸다. 막힌 정상 요청은 관측에서 걸리기만 한 것과 위험도도 정답 대응도 다르다([라벨 기준서](../../eval/label-guide.md) 4-2절, [WAF 어댑터](../../docs/design/waf-adapter.md)).

`reduced_set.py`는 ALB가 WAF 앞에서 끊은 위험 요청을 뺀 세트를 저장소 밖에 만든다. 쓰는 때는 [미니 스택](../../infra/terraform/mini-stack/README.md)의 "ALB가 요청을 끊었을 때"에 있다.

## 결과

한 번씩 잰 동작 확인이다. 탐지 성능으로 쓰지 않는다.

| 실행       | 보냄 | 로그 | ALB가 끊음 | 로그가 저장될 때까지(중앙값, 최대) |
| ---------- | ---- | ---- | ---------- | ---------------------------------- |
| v0         | 242  | 239  | 3          | 11.6초, 20.4초                     |
| v1 observe | 533  | 526  | 7          | 11.9초, 19.7초                     |
| v1 block   | 533  | 526  | 7          | 11.7초, 19.9초                     |

- 로그가 저장될 때까지의 시간은 WAF 로그의 `timestamp`부터 CloudWatch Logs가 받은 시각까지다(`sentAtMs + logIngestedAfterMs - timestamp`). `summary.json`의 `logIngestedAfterSeconds`는 이보다 약 4.1초 작다. WAF의 `timestamp`가 보낸 시각보다 약 4.1초 앞서 있어, 이 PC의 시계가 그만큼 빨랐던 것으로 본다.
- 로그가 없는 요청은 모두 경로를 조작한 위험 요청이고 400을 받았다. ALB가 WAF 앞에서 끊어 WAF 로그가 없다. 그래서 세 명령 모두 실패(종료 코드 1)로 끝났지만 나머지 기록은 온전하다. v1의 7건은 두 실행에서 같은 요청이다.
- v0: 정상 194건 가운데 3건, 로그가 있는 위험 45건 가운데 40건이 규칙에 걸렸다. 정상 3건에 걸린 규칙은 `UNIXShellCommandsVariables_BODY`(1건)와 `UNIXShellCommandsVariables_QUERYSTRING`(2건)이다.
- v1 block: 관측에서 차단 대상 규칙에 걸린 요청은 모두 막혔고 그 밖의 요청은 막히지 않았다(`differsFromObserve` 0건). 막힌 요청은 검증이 위험 29건 가운데 26건과 정상 30건 가운데 1건, 학습이 위험 102건 가운데 86건과 정상 75건 가운데 8건이다(로그가 있는 요청 기준). `test`와 `holdout`의 수는 적지 않는다.
- 요청 하나에 로그가 둘 이상인 것은 없었고, 로그 이벤트 하나에 기록이 하나씩 있었다.
- 모든 기록을 control-plane의 파서로 다시 읽어 막혔는지, 걸린 규칙, 끝낸 규칙이 도구의 기록과 같은 것을 봤다(원자료 없음).

## 남는 파일

- `requests.jsonl`: 요청마다 응답 코드, 막혔는지, 걸린 규칙, 로그가 온 시간. `logIngestedAfterMs`는 CloudWatch Logs가 받은 시각, `logSeenAfterMs`는 조회에 처음 보인 시각까지다. 뒤의 값에는 읽는 간격(15초)이 들어 있다. 앞의 값은 이 PC와 AWS의 시계가 다르면 그만큼 어긋난다(이번 기록은 약 4.1초).
- `raw-logs.jsonl`: 받은 로그 원문. 12자리 숫자(계정 ID)는 v1의 시험 ID만 빼고 모두 AWS 문서의 예시 계정으로 바꿨다. `just control-plane-run-aws`가 넣는 사건도 v0의 이 로그를 쓴다.
- `summary.json`: 응답이나 로그가 없는 요청, 로그가 둘 이상인 요청, 보내는 데 걸린 시간, 로그가 늦은 정도
- `env.json`: 리전, 관리형 규칙 그룹의 버전, 요청 세트의 해시. v1은 `observe`와 `block`마다 하나이고 차단으로 둔 규칙(`blockingRules`)도 적는다.

v1에는 다음이 더 있다. `logSeenAfterMs`는 다 보낸 뒤부터 읽어서 늦게 나오므로 지연으로 쓰지 않는다.

- `requests.jsonl`: 정상 요청의 기대 상태 코드(`expectedStatus`), 막힌 요청을 끝낸 규칙(`blockedBy`). 값과 그룹은 [`requests.jsonl`](../../waf/requests/eval-v1/requests.jsonl)에서 시험 ID로 찾는다.
- `summary.json`: 앱의 횟수 제한에 걸린 요청(`rateLimited`, 429), 막히지 않았는데 기대와 다른 코드를 받은 정상 요청(`unexpectedStatus`), `block`이면 `differsFromObserve`와 `notCompared`

도구는 v1을 보내기 직전에 같은 실행 방식의 앞 결과를 지운다. `env.json`이 없는 폴더는 중간에 끊긴 기록이다.

`just normal-request-rules`가 이 기록에서 정상 요청에 걸린 규칙 목록(`policies/aws-managed-normal-request-rules.json`)을 만든다. 커밋하기 전에 `npx prettier --write experiments/probe-aws-waf-request-set`로 포맷을 맞춘다.
