# AWS WAF에 요청 세트 보내기 (미니 스택)

모든 규칙이 관측(Count)인 AWS WAF에 요청 세트 v0를 보내, 요청마다 걸린 규칙과 로그가 늦는 정도를 재는 도구다. **아직 돌리지 않았다.** 미니 스택 회차에서 돌리고 결과를 여기에 적는다.

- 실행: [미니 스택](../../infra/terraform/mini-stack/README.md)을 띄운 뒤 저장소 루트의 Git Bash에서 `just aws-measure`. AWS에는 조회만 보내고, 요청 세트의 요청이 ALB와 Juice Shop으로 간다.
- 리뷰 작성 요청은 앱 데이터를 바꾼다. 스택을 지우면 함께 없어진다.

## 방법

1. Web ACL을 읽어 규칙마다 적힌 덮어쓰기가 모두 Count인지 본다. 아닌 것이 있거나 덮어쓰기가 없는 그룹이 있으면 멈춘다. 막힌 요청의 로그에는 걸린 규칙이 다 남지 않기 때문이다. 덮어쓰기에서 빠진 규칙은 여기서 알 수 없고, 그 규칙에 막힌 요청이 있으면 마지막에 실패로 끝난다.
2. 요청 세트 v0(정상 194건, 위험 48건)를 차례로 한 번 보낸다. 시험 ID 앞에 실행 ID를 붙여 다시 돌려도 앞의 로그와 섞이지 않게 한다.
3. CloudWatch Logs를 15초마다 읽어 시험 ID로 로그를 찾는다. 모두 찾거나 20분이 지나면 끝낸다. 조회가 이어서 다섯 번 실패해도 끝낸다. 어느 쪽이든 그때까지의 기록은 남는다.

걸린 규칙은 control-plane의 파서(`AwsWafLogParser`)와 같은 필드에서 읽는다. 상태 코드로는 판정하지 않는다.

`reduced_set.py`는 ALB가 WAF 앞에서 끊은 위험 요청을 뺀 세트를 저장소 밖에 만든다. 쓰는 때는 [미니 스택](../../infra/terraform/mini-stack/README.md)의 "ALB가 요청을 끊었을 때"에 있다.

## 남는 파일 (`results/`)

- `requests.jsonl`: 요청마다 응답 코드, 막혔는지, 걸린 규칙, 로그가 온 시간. `logIngestedAfterMs`는 CloudWatch Logs가 받은 시각, `logSeenAfterMs`는 조회에 처음 보인 시각까지다. 뒤의 값에는 읽는 간격(15초)이 들어 있다. 앞의 값은 이 PC와 AWS의 시계가 다르면 그만큼 어긋난다.
- `raw-logs.jsonl`: 받은 로그 원문. 12자리 숫자(계정 ID)는 모두 AWS 문서의 예시 계정으로 바꿨다. `just control-plane-run-aws`가 넣는 사건도 이 로그를 쓴다.
- `summary.json`: 응답이나 로그가 없는 요청, 로그가 둘 이상인 요청, 보내는 데 걸린 시간, 로그가 늦은 정도
- `env.json`: 리전, 관리형 규칙 그룹의 버전, 요청 세트의 해시

`just normal-request-rules`가 이 기록에서 정상 요청에 걸린 규칙 목록(`policies/aws-managed-normal-request-rules.json`)을 만든다. 커밋하기 전에 `npx prettier --write experiments/probe-aws-waf-request-set/results`로 포맷을 맞춘다.
