# kind에 역할별로 띄우고 S1을 돌린 기록

[역할별로 나눠 띄우기](../../docs/design/process-roles.md)의 "확인한 것" 가운데 kind에서 본 것의 원자료다.
**동작 확인용이다.** 한 PC에서 한 번 돌린 기록이고 성능 수치로 쓰지 않는다.

- 환경: 2026-12-24~25, 개인 PC의 kind(노드 `v1.37.0`), Ollama 0.40.25, 모델 `defenseloop-qwen3-4b`([Modelfile](../run-agent-v1-local/Modelfile)), 임베딩 `bge-m3`
- 원자료
  - [`results/roles-check.txt`](results/roles-check.txt): `just local-roles-check`의 출력
  - [`results/db.txt`](results/db.txt): 사건, 감사 로그, 모델 호출, 재검증 요청의 조회문과 결과. 시각은 UTC다
  - [`results/memory.txt`](results/memory.txt): Pod마다 뜬 뒤로 가장 많이 쓴 메모리(cgroup v2의 `memory.peak`)

## 방법

1. `just local-roles`로 띄우고 SQL 인젝션 요청 셋을 Coraza로 보낸다(사건 `0a742daa`).
2. `just local-knowledge-index`와 `just local-roles agent`로 바꾸고 XSS 요청 셋을 보낸다(`7e6c8b28`). 이때 Pod가 새로 뜬다.
3. `0a742daa`를 승인하고 끝날 때까지 기다린다.
4. SQL 인젝션 요청을 한 번 더 보낸다(`8b1fb1d5`). 이때는 모델 서버를 꺼 두었다.
5. 모델 서버를 다시 켜고 점검을 돌린 뒤 메모리를 잰다.

## 결과

- `0a742daa`: 규칙으로 분석해 `RESOLVED`가 됐다. 재검증에서 정상 요청 194건은 모두 통과했고, 공격 요청 48건 가운데 WAF가 막은 것은 0건에서 6건이 됐다. HTTP 403은 1건에서 7건이다. 한 건은 WAF가 아니라 앱의 답이다.
- `7e6c8b28`: 모델이 46.4초 만에 답했고 대응안이 승인 대기까지 갔다. 부르기 전에 모델은 메모리에 없었다.
- `8b1fb1d5`: 에이전트에게 세 번 물었지만 모델이 답하지 않아 규칙으로 분석했다. WAF가 이미 막은 요청이라 `MANUAL_REQUIRED`가 됐다.
- 메모리의 최대는 control-plane과 로그 수집기 276MiB, WAF 실행기 278MiB, 에이전트 87MiB다. 점검이 Pod 안에서 돌린 명령도 들어간다.

## 한계

- 승인은 떠 있는 control-plane이 아니라 같은 이미지와 DB 계정으로 따로 띄운 임시 Pod(계정 `temp-approver`)에서 API로 했고, 그 Pod는 지웠다. 떠 있는 Pod에서 콘솔에 로그인해 승인하는 것은 해 보지 않았다.
- 로그가 몰릴 때의 메모리는 재지 않았다.
