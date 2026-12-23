# TS-004 · WAF 로그가 많으면 뒤쪽 줄이 저장되지 않음

- 날짜: 2026-12-23
- 영향: 로컬 Coraza의 Pod 로그를 읽는 두 곳. 실제로 겪은 장애는 아니고, WAF 로그로 사건을 만드는 기능을 머지하기 전에 검증하다 찾았다.
  - [재검증](../design/reverification.md): 보낸 요청의 로그를 다 찾지 못해, 대응을 적용하지 않거나 결과가 "알 수 없음"으로 끝날 수 있었다. PR 27(`ce996a1`)부터 있던 문제다.
  - [WAF 로그로 사건 만들기](../design/waf-incident.md): 뒤쪽에 있는 공격이 사건이 되지 않는다. 고친 코드와 함께 머지돼 `main`에는 이 문제가 있던 적이 없다.
- 관련: [PR 33](https://github.com/gumwoo/DefenseLoop/pull/33)(`921eb95`), [측정 기록](../../experiments/probe-pod-log-read/README.md)
- 상태: 해결. 대신 저장하는 동안 워커가 묶이는 시간이 길어졌다(아래 "남은 문제")

## 증상

로그를 읽을 때마다 WARN이 남고, 뒤쪽 줄이 `waf_event`에 없다. 아래는 [`before-app.log`](../../experiments/probe-pod-log-read/results/before-app.log)의 첫 기록이다. 스택은 빼고 원인 줄만 남겼다.

```
WARN ... WafLogWatch  : asset-coraza-crs의 로그를 읽지 못했다. 다음에 같은 자리부터 다시 읽는다
org.springframework.web.client.ResourceAccessException: I/O error on GET request for "https://127.0.0.1:65215/api/v1/namespaces/lab/pods/coraza-0/log": closed
Caused by: java.io.IOException: closed
Caused by: java.io.IOException: fixed content-length: 10487948, bytes received: 2998272
Caused by: java.io.IOException: subscription cancelled
```

메시지는 서버가 연결을 끊은 것처럼 보이지만, 끊은 쪽은 우리 클라이언트다.

## 재현

```
python experiments/probe-pod-log-read/run.py experiments/probe-pod-log-read/results
```

로그는 실제 Coraza 감사 로그 한 줄을 10MiB까지 되풀이하고 맨 끝에 공격 한 줄을 둔 것이다. 모두 14,505줄 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: logLines -->이다. Kubernetes API는 스크립트가 흉내 내고, 앱과 DB는 실제로 띄운다.

테스트로는 `CorazaPodLogsTest.storingMayTakeLongerThanTheReadTimeout`이 같은 상황을 만든다. 고치기 전 코드에서는 `UncheckedIOException`(원인은 `java.io.IOException: closed`)으로 실패한다.

## 조사

1. 코드를 읽는 검증에서 의심이 나왔다. `CorazaPodLogs`는 응답을 받으면서 한 줄씩 DB에 저장하고, `KubernetesClient`의 읽기 제한은 7초다. 제한에 저장 시간도 들어간다면 줄이 많을 때 끊긴다.
2. 읽기 제한이 무엇을 재는지 봤다. 본문을 천천히 읽는 작은 프로그램에서, 데이터가 계속 오는데도 제한 시간이 되자 끊겼다(프로그램은 저장소에 남기지 않았다). 라이브러리 코드도 그렇다. spring-web 7.1.1의 `JdkClientHttpRequest.TimeoutHandler`는 제한 시간이 지났을 때 응답이 이미 와 있으면 본문 스트림을 닫는다. 이 타이머는 스트림을 닫아야 취소된다.
3. 앱을 띄워 10MiB 로그를 읽혔다. 처음에는 여러 요청이 섞인 로그를 썼고 끊기지 않았다(기록을 남기지 않았다). 규칙에 걸린 줄은 길어서 같은 크기라도 줄이 적었다. 가장 짧은 줄로 바꾸니 끊겼다. 로그의 크기보다 줄 수가 문제로 보였다. 줄마다 INSERT를 한 번 하기 때문이다.
4. 끊긴 뒤 다시 읽으면 어떻게 되는지 봤다. 처음에는 같은 자리에서 끊길 것으로 생각했지만 아니었다. 대체로 나아가지만 폭이 줄었다.

| 읽은 횟수 | 저장된 줄(누적)                                                                                            |
| --------- | ---------------------------------------------------------------------------------------------------------- |
| 1         | 4,124 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: reads[0].storedLinesAfter -->  |
| 2         | 6,662 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: reads[1].storedLinesAfter -->  |
| 3         | 8,203 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: reads[2].storedLinesAfter -->  |
| 4         | 9,019 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: reads[3].storedLinesAfter -->  |
| 5         | 9,449 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: reads[4].storedLinesAfter -->  |
| 6         | 9,449 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: reads[5].storedLinesAfter -->  |
| 7         | 9,970 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: reads[6].storedLinesAfter -->  |
| 8         | 10,356 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: reads[7].storedLinesAfter --> |
| 9         | 10,356 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: reads[8].storedLinesAfter --> |
| 10        | 10,356 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: reads[9].storedLinesAfter --> |

6, 9, 10번째에는 한 줄도 늘지 않았다. 10번 읽는 동안 끝까지 가지 못했고, 맨 끝의 공격은 저장되지 않았다. 더 읽으면 끝까지 갈 수 있는지는 보지 않았다.

## 원인

`JdkClientHttpRequestFactory`의 읽기 제한은 "데이터가 오지 않은 시간"이 아니다. 요청을 보낸 때부터 응답 스트림을 닫을 때까지의 시간이다. 본문을 읽으면서 줄마다 INSERT를 하니 DB에 쓰는 시간이 모두 7초 안에 들어갔다.

부르는 쪽은 실패하면 처음부터 다시 읽는다. 이미 저장된 줄도 `ON CONFLICT DO NOTHING`으로 넣어 봐야 중복인 것을 알기 때문에 시간이 든다. 저장된 줄이 늘수록 그 줄을 지나는 데 7초를 다 써서 새 줄까지 가지 못한다. 한 줄도 늘지 않은 6, 9, 10번째는 이미 저장된 줄도 다 지나지 못하고 끊겼다. `before-app.log`의 `bytes received`를 한 줄의 크기로 나누면 많아야 8,110줄, 9,630줄, 8,340줄쯤에서 끊긴 것이다(계산값).

## 해결

본문을 다 받은 뒤에 저장한다. `CorazaPodLogs.store`에서 `readAllBytes()`로 받고, 그 바이트를 읽으며 저장한다. 저장하는 동안에도 타이머는 돌지만, 이미 다 받았으므로 스트림이 닫혀도 저장은 끝까지 간다. 한 번에 메모리에 올리는 양은 kubelet이 주는 로그 파일 하나다. kubelet은 파일이 10Mi(기본값)쯤 되면 교체한다. 코드에서 크기를 따로 막지는 않는다.

고르지 않은 방법:

- 제한 시간 늘리기: 줄이 더 많아지면 다시 끊긴다. API 서버가 답하지 않을 때도 그만큼 기다리게 된다.
- 읽은 자리를 기억해 이어 읽기: Kubernetes에는 로그를 초 단위로만 물을 수 있어, 같은 초에 몰린 줄은 다시 읽어야 한다.
- 여러 줄을 한 번에 INSERT하기: 저장은 빨라지겠지만 제한에 저장 시간이 들어가는 것은 그대로다. 저장이 느린 것이 문제가 되면 그때 한다.

## 검증

같은 로그를 고친 코드로 읽혔다. 로그를 읽는 간격은 둘 다 1초로 줄였다.

| 지표                                             | 수정 전                                                                                                    | 수정 후                                                                                                   |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| 저장된 줄(수정 전은 10번, 수정 후는 1번 읽은 뒤) | 10,356 <!-- src: ../../experiments/probe-pod-log-read/results/before.json :: reads[9].storedLinesAfter --> | 14,505 <!-- src: ../../experiments/probe-pod-log-read/results/after.json :: reads[0].storedLinesAfter --> |
| 맨 끝의 공격                                     | 없음                                                                                                       | 저장됨                                                                                                    |
| 끊긴 읽기                                        | 10번 모두                                                                                                  | 없음                                                                                                      |

- 서버가 10MiB를 다 보내는 데 0.4초 <!-- src: ../../experiments/probe-pod-log-read/results/after.json :: reads[0].sentSeconds -->, 다 저장하기까지 63.4초 <!-- src: ../../experiments/probe-pod-log-read/results/after.json :: firstSecondAllStored -->가 걸렸다. 7초를 넘긴 것은 받는 시간이 아니라 저장하는 시간이다.
- 저장 속도는 견주지 않는다. 돌릴 때마다 크게 달랐고 이유는 확인하지 않았다. 이번 기록에서도 첫 7초쯤에 저장한 줄은 수정 후가 더 적다. 저장하는 코드는 둘이 같다.
- 위의 테스트는 고친 코드에서 통과하고, 고친 부분만 되돌리면 실패한다.

실제 kind 클러스터에서는 확인하지 않았다. 흉내 서버는 앱이 물은 기간과 상관없이 언제나 같은 로그를 준다. 실제로는 물은 기간(사건 만들기는 보통 2분쯤, 재검증은 요청을 보낸 뒤 지난 시간) 안에 이만큼 줄이 쌓여야 끊긴다. 또 새 줄이 뒤에 계속 붙고, 파일이 교체되면 읽지 못한 줄은 사라진다.

## 남은 문제

- **저장하는 시간에 상한이 없어졌다.** 전에는 7초에 끊겼지만 이제 끝까지 저장한다. 재검증은 워커 스레드 하나에서 돌기 때문에, 그동안 되돌리기를 포함한 다른 작업이 기다린다.
- 작업의 lease는 2분이다. 지금은 lease가 지난 작업을 다시 가져가지 않으므로 넘겨도 두 번 실행되지 않는다. 다시 가져가기를 붙일 때는 저장하는 동안에도 lease를 연장해야 한다. (4단계에서 붙였다. 지금 규칙은 [작업 복구](../design/job-recovery.md)에 있다.)

## 재발 방지

- 저장이 제한 시간보다 오래 걸리는 테스트를 넣었다.
- 같은 방식(응답을 받으면서 오래 걸리는 일 하기)을 쓰는 곳이 더 있는지 봤다. `exchange`를 쓰는 다른 세 곳 가운데 `AwsJsonApi`와 `SourceClient`는 다 받은 뒤에 처리하고, `PolicyProbe`는 상태 코드만 본다.
