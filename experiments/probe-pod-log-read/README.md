# Pod 로그를 받으면서 저장할 때와 다 받은 뒤 저장할 때

[TS-004](../../docs/troubleshooting/TS-004-pod-log-read-timeout.md)의 원자료다. 줄이 많은 로그를 고치기 전 코드와 고친 코드에 읽히고, 몇 줄이 저장되는지 봤다.
**동작 확인용이다.** 한 PC에서 한 번 돌린 기록이고 성능 수치로 쓰지 않는다.

- 실행: 저장소 루트에서 `python experiments/probe-pod-log-read/run.py experiments/probe-pod-log-read/results`. git, Docker, openssl, JDK 21이 있으면 된다. 4분쯤 걸린다.
- 환경: [`results/env.json`](results/env.json)
- 원자료
  - [`results/before.json`](results/before.json), [`results/after.json`](results/after.json): 읽을 때마다의 결과(`reads`)와 1초 안팎의 간격으로 센 저장된 줄 수(`samples`)
  - [`results/before-app.log`](results/before-app.log), [`results/after-app.log`](results/after-app.log): 앱 로그에서 로그 읽기의 경고와 원인 줄만 뽑은 것. `after`는 경고가 없어 비어 있다
  - [`audit-lines.jsonl`](audit-lines.jsonl): 되풀이한 줄(`GET /`)과 맨 끝에 둔 공격 줄. 로컬 Coraza 컨테이너가 남긴 감사 로그 그대로다

## 방법

1. `921eb95`를 두 벌 빌드한다. `before`는 `CorazaPodLogs.java`만 `22875f1`의 것으로 되돌린다.
2. Kubernetes API를 흉내 내는 서버와 PostgreSQL을 띄우고, 앱을 사건 만들기를 켠 채로 띄운다. 로그는 `audit-lines.jsonl`의 첫 줄을 ID와 시각만 바꿔 되풀이하고 맨 끝에 공격 줄을 둔 것이다. 서버는 앱이 물은 기간(`sinceSeconds`)과 상관없이 같은 로그(10,487,948바이트, 14,505줄)를 준다.
3. 앱이 로그를 읽는 간격은 1초로 줄인다(기본 1분). `before`는 10번, `after`는 2번 읽을 때까지 저장된 줄을 센다.

## 결과

|                 | before           | after          |
| --------------- | ---------------- | -------------- |
| 끊긴 읽기       | 10번 가운데 10번 | 2번 가운데 0번 |
| 저장된 줄       | 10,356           | 14,505         |
| 맨 끝의 공격 줄 | 저장되지 않음    | 저장됨         |

## 한계

- kind가 아니라 흉내 서버다. 로그가 늘거나 파일이 교체되는 것은 보지 않았다. 앱은 첫 읽기에 1초치만 물었는데도 10MiB를 받았다. 실제로는 물은 기간에 쌓인 줄만 온다.
- 기록을 남긴 것은 한 번이다. 저장에 걸리는 시간은 돌릴 때마다 크게 달랐고 이유는 확인하지 않았다. PR 33 본문의 7,863줄은 앞서 다른 방법으로 잰 값이라 여기의 값과 다르다.
- `before`와 `after`가 읽은 로그는 크기와 줄 수가 같고 ID와 시각은 다르다.
