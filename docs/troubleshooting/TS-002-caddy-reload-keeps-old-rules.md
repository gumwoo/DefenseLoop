# TS-002 · `caddy reload`는 성공하는데 WAF에는 옛 규칙이 남는다

- 날짜: 2026-12-22
- 영향: 로컬 WAF 어댑터를 만들기 전에 찾아서 실제로 잘못 적용된 정책은 없다. 종료 코드만 믿고 만들었으면 승인한 차단이 적용된 것으로 기록되고 공격은 계속 통과했을 것이다
- 관련: [#24](https://github.com/gumwoo/DefenseLoop/pull/24), [실험 기록](../../experiments/probe-coraza-policy-reload/README.md), [WAF 어댑터 설계](../design/waf-adapter.md)
- 상태: 해결

## 증상

규칙 파일에서 `/blocked`를 막는 규칙을 지우고 `caddy reload`를 했다. 종료 코드는 0인데 `/blocked`는 계속 403이었다. `--force`를 붙여도 같았다.

| 한 일                         | 종료 코드                                                                                                     | `/blocked` 응답                                                                                                    |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| 규칙이 든 파일로 시작         | -                                                                                                             | 403 <!-- src: ../../experiments/probe-coraza-policy-reload/results/summary.json :: reload[0].blockedPathStatus --> |
| 규칙을 지우고 `caddy reload`  | 0 <!-- src: ../../experiments/probe-coraza-policy-reload/results/summary.json :: reload[1].reloadExitCode --> | 403 <!-- src: ../../experiments/probe-coraza-policy-reload/results/summary.json :: reload[1].blockedPathStatus --> |
| 이어서 `caddy reload --force` | 0 <!-- src: ../../experiments/probe-coraza-policy-reload/results/summary.json :: reload[2].reloadExitCode --> | 403 <!-- src: ../../experiments/probe-coraza-policy-reload/results/summary.json :: reload[2].blockedPathStatus --> |

뒤에 앱이 없는 시험이라 규칙이 사라졌으면 502가 나와야 한다.

## 재현

[`experiments/probe-coraza-policy-reload/run.py`](../../experiments/probe-coraza-policy-reload/run.py)가 위 순서를 그대로 돌린다. Docker가 떠 있어야 한다.

## 조사

- **파일을 아예 읽지 않는다**: 아니다. 규칙이 든 파일로 시작하면 403이 나온다. 시작할 때는 읽는다.
- **설정이 그대로라 Caddy가 재로드를 건너뛴다**: 이것만으로는 설명되지 않는다. Caddy에는 설정이 같으면 건너뛰는 동작이 있고 `--force`가 그것을 끈다. 그런데 `--force`로도 옛 규칙이 남았다.
- **Coraza 모듈이 옛 WAF를 다시 쓴다**: 맞았다. include하는 경로를 다른 이름으로 바꾸고 재로드하자 502<!-- src: ../../experiments/probe-coraza-policy-reload/results/summary.json :: reload[3].blockedPathStatus -->가 나왔다. 새 파일을 읽은 것이다.

소스에서도 확인했다. coraza-caddy v2.7.0의 [`coraza.go`](https://github.com/corazawaf/coraza-caddy/blob/v2.7.0/coraza.go)는 만든 WAF를 프로세스 전체가 쓰는 풀에 넣고, 다시 쓸지는 `computePoolKey()`로 정한다. 이 키는 지시문 문자열과 include 경로 문자열의 SHA-256이다. 파일 내용은 들어가지 않는다.

## 원인

설정 글자가 같으면 coraza-caddy가 이미 만든 WAF를 다시 쓴다. 규칙 파일의 내용만 바뀌면 글자는 그대로이므로 Caddy는 재로드에 성공하고 WAF는 바뀌지 않는다.

## 해결

[`coraza-run.sh`](../../deploy/overlays/local/coraza-run.sh)가 규칙 파일을 2초마다 보고, 바뀌었으면 내용 해시로 이름 지은 폴더에 복사해 그 경로를 include한 뒤 재로드한다. 내용이 바뀌면 경로가 바뀌고, 경로가 바뀌면 키가 바뀐다.

Deployment를 재시작하는 방법은 고르지 않았다. 스크립트는 필요 없지만 실행기에 Deployment 수정 권한을 줘야 하고, 그 권한이면 이미지도 바꿀 수 있다. Pod가 바뀌면서 감사 로그도 사라진다.

## 검증

- 잘못된 규칙(없는 연산자)으로 경로를 바꾸면 재로드가 종료 코드 1<!-- src: ../../experiments/probe-coraza-policy-reload/results/summary.json :: reload[4].reloadExitCode -->로 실패하고 앞의 설정이 그대로 남는다.
- 로컬 kind에서 실행기 권한으로 ConfigMap을 바꾸자 SQL 인젝션 요청이 403으로 막혔고, 되돌리자 다시 통과했다. Pod까지 반영되는 데 바꿀 때는 약 34초<!-- src: ../../experiments/probe-coraza-policy-reload/results/kind-roundtrip.txt :: /걸린 시간 약 (\d+)초/ -->, 되돌릴 때는 약 88초<!-- src: ../../experiments/probe-coraza-policy-reload/results/kind-roundtrip.txt :: /되돌린 정책이[^\n]*\n\s+걸린 시간 약 (\d+)초/ -->가 걸렸다([출력](../../experiments/probe-coraza-policy-reload/results/kind-roundtrip.txt)). kubelet이 파일을 바꾸는 시간이 들어 있다.

## 재발 방지

- 재로드의 종료 코드를 적용됐다는 근거로 쓰지 않는다. 규칙 파일의 해시와 같은 값이 헤더로 오면 418을 돌려주는 규칙을 정책과 함께 넣고, 어댑터의 `verify`가 그 요청을 보내 418을 받아야 적용된 것으로 본다. coraza-caddy의 동작이 바뀌어도 이 확인은 그대로 쓸 수 있다.
- [`CorazaAdapterContainerTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/execution/CorazaAdapterContainerTest.java)가 실제 Coraza 이미지와 `coraza-run.sh`로 바꾸기와 되돌리기를 확인한다.
