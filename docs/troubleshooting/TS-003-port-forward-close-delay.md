# TS-003 · kind에서만 요청마다 1초씩 늦어 재검증 요청을 다 보내지 못한다

- 날짜: 2026-12-22
- 영향: 로컬 kind에서는 승인한 대응이 재검증 기준을 재지 못해 적용되지 않고 사람에게 넘어갈 상태였다. 머지하기 전에 찾았다
- 관련: [#27](https://github.com/gumwoo/DefenseLoop/pull/27), [실험 기록](../../experiments/probe-coraza-policy-reload/results/kind-send.txt), [재검증 설계](../design/reverification.md)
- 상태: 해결

## 증상

재검증은 정책을 바꾸기 전과 뒤에 요청 세트 242건을 WAF로 보내고, 45초가 지나면 새 요청을 보내지 않는다. Docker로 돌리는 테스트는 모두 통과했는데, 실제 kind로 보내자 45.8초<!-- src: ../../experiments/probe-coraza-policy-reload/results/kind-send.txt :: /1회: (45\.\d)초/ --> 동안 44건<!-- src: ../../experiments/probe-coraza-policy-reload/results/kind-send.txt :: /1회: 45\.8초, 응답 받은 요청 (\d+)건/ -->만 응답을 받고 198건<!-- src: ../../experiments/probe-coraza-policy-reload/results/kind-send.txt :: /1회: 45\.8초.*보내지 않은 요청 (\d+)건/ -->은 보내지 못했다. 한 번 더 돌려도 44건이었다.

보내지 못한 요청은 WAF 로그가 없다. 기준을 잴 때 결과를 모르는 요청이 하나라도 있으면 정책을 바꾸지 않는다. 바꾼 뒤라면, 나빠진 것이 보이지 않을 때 "알 수 없음"이 된다.

## 재현

`kubectl port-forward`로 연 포트에 `Connection: close`를 넣은 요청을 소켓으로 보내고, 마지막 바이트를 받은 때와 연결이 닫힌 때를 따로 잰다. `RequestSender`가 응답 길이를 보지 않고 연결이 닫힐 때까지 읽게 바꿔 요청 세트를 보내면 위 결과가 나온다.

## 조사

- **WAF나 앱이 느리다**: 아니다. 같은 포트로 `curl`을 보내면 늦지 않았다.
- **받는 쪽이 문제다**: 보내는 코드가 하는 대로 소켓으로 보내고 시각을 나눠 쟀다. 마지막 바이트는 바로 왔는데 연결이 닫힌 것은 약 1초 뒤에 보였다.
- **WAF가 연결을 늦게 닫는다**: 아니다. kind 노드 안에서 Pod로 바로 보내면 닫힐 때까지 10~18ms였다. 늦는 곳은 포트 포워드다.

| 경로                   | 마지막 바이트까지 | 연결이 닫힐 때까지     |
| ---------------------- | ----------------- | ---------------------- |
| 포트 포워드            | 49ms, 16ms, 13ms  | 1049ms, 1017ms, 1014ms |
| 노드 안에서 Pod로 직접 | 재지 않음         | 18ms, 10ms, 13ms       |

## 원인

전송 코드가 응답을 **연결이 닫힐 때까지** 읽었다. `kubectl port-forward`는 WAF가 연결을 닫은 것을 약 1초 늦게 전한다. 요청마다 1초를 기다리니 45초에 44건이 한계였다.

`curl`은 응답에 적힌 길이까지만 읽으므로 늦지 않았다. Docker로 돌리는 테스트는 컨테이너 포트로 바로 붙어 포트 포워드를 거치지 않으므로 드러나지 않았다.

포트 포워드가 왜 1초 늦게 전하는지는 소스에서 확인하지 않았다.

## 해결

[`RequestSender`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/response/RequestSender.java)가 응답을 `Content-Length`나 청크 길이만큼만 읽고 끝낸다. 길이가 없을 때만 닫힐 때까지 읽는다.

- 45초 제한은 그대로 뒀다. 작업의 lease(2분)보다 짧아야 하는데, 1초씩 기다리면서 242건을 다 보내려면 4분이 넘는다(계산값). (4단계에서 lease를 30초로 줄이고 처리하는 동안 늘리게 해서 lease보다 짧아야 한다는 조건은 없어졌다. 지금 규칙은 [작업 복구](../design/job-recovery.md)에 있다.)
- 소켓을 직접 쓰는 것도 그대로다. JDK의 `HttpClient`는 `Host` 헤더를 바꾸지 못하게 막아서, IP로 보내면 CRS 규칙 920350이 모든 요청에 걸린다.

## 검증

| 측정                       | 전                                                                                                                             | 후                                                                                                                             |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------ |
| 1회 걸린 시간              | 45.8초<!-- src: ../../experiments/probe-coraza-policy-reload/results/kind-send.txt :: /1회: (45\.\d)초/ -->                    | 5.5초<!-- src: ../../experiments/probe-coraza-policy-reload/results/kind-send.txt :: /1회: (5\.\d)초/ -->                      |
| 2회 걸린 시간              | 45.1초<!-- src: ../../experiments/probe-coraza-policy-reload/results/kind-send.txt :: /2회: (45\.\d)초/ -->                    | 4.1초<!-- src: ../../experiments/probe-coraza-policy-reload/results/kind-send.txt :: /2회: (4\.\d)초/ -->                      |
| 응답 받은 요청(두 번 모두) | 44건<!-- src: ../../experiments/probe-coraza-policy-reload/results/kind-send.txt :: /2회: 45\.1초, 응답 받은 요청 (\d+)건/ --> | 242건<!-- src: ../../experiments/probe-coraza-policy-reload/results/kind-send.txt :: /2회: 4\.1초, 응답 받은 요청 (\d+)건/ --> |

두 번 모두 242건의 로그를 찾았고, 걸린 규칙이 Docker에서 잰 기록과 같았다. 설정마다 두 번씩 잰 값이다.

## 재발 방지

- [`RequestSenderTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/response/RequestSenderTest.java)의 `wholeResponseIsEnoughWhenTheConnectionStaysOpen`이 응답을 다 준 뒤 연결을 닫지 않는 서버로 확인한다.
- 네트워크 경로가 다른 환경에서 한 번은 실제로 돌려 본다. 이 문제는 테스트를 늘려도 Docker만으로는 나오지 않는다.
