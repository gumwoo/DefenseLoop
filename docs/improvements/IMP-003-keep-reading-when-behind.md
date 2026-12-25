# IMP-003 · 로그가 밀리면 쉬지 않고 이어 읽어 수집 지연을 줄임

- 날짜: 2026-12-24
- 관련: [IMP-002](IMP-002-store-logs-in-batches.md)(고치기 전 측정), [시험 도구와 결과](../../experiments/run-log-flood-local/README.md#결과), [사건 만들기](../design/waf-incident.md#로그-읽기)
- 원자료: `experiments/run-log-flood-local/results-batch-insert/` → `experiments/run-log-flood-local/results-keep-reading/`, 계산한 값은 `experiments/run-log-flood-local/results-compare.json`

## 상황

로그를 묶어 저장하게 고쳐([IMP-002](IMP-002-store-logs-in-batches.md)) 한 페이지를 처리하는 시간은 크게 줄었는데, 초당 200건을 10분 보내는 폭주에서 수집은 여전히 최대 159.0초 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: collectDelaySeconds.max --> 밀렸다.

## 문제와 측정 조건

앱은 1분마다 로그를 읽고, 한 번에 30초까지만 읽는다. 다 읽지 못해도 1분을 쉰 뒤에 이어 읽었다.

- 조건: i5-14400F, 메모리 16GB, Windows 11, Docker의 PostgreSQL 17(`fsync=off`), 로컬 kind 노드가 떠 있는 상태. 로그와 서버 설정은 전후가 같다. 12만 건, 전후 한 번씩.
- 재검증은 돌지 않았다. 로그를 읽는 쪽은 사건을 만드는 하나뿐이다.

## 원인 확인

- 가장 오래 걸린 로그는 159.0초 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.worstDelay.seconds --> 가운데 120.6초 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.worstDelay.ofWhichResting -->를 앱이 쉬는 동안 기다렸다. 다 읽고 쉴 때 한 번, 다음 읽기에서 다 읽지 못한 채 쉴 때 또 한 번, 두 번을 기다렸다.
- 앱은 "시간이 모자라 다 읽지 못한 것"과 "읽다가 실패한 것"을 같은 예외로 받아 똑같이 쉬었다. 쉬어야 하는 것은 실패했을 때뿐이다. 호출 한도에 걸린 것이면 바로 다시 불러도 거절된다.

## 조치

1. 시간이 모자란 경우를 `WafLogUnfinishedException`으로 나누고, 이때만 쉬지 않고 이어 읽는다(`WafLogWatch`). 이어 읽기 전에 그때까지 저장한 로그를 사건으로 묶는다. 다만 새 로그는 읽기의 끝에 몰려 있어, 이번 시험에서는 대부분 다 읽은 뒤에 묶였다.
2. 바로 다시 불러도 호출 사이의 0.2초를 지킨다(`AwsWafLogs`). 전에는 30초가 지나 멈출 때 이 간격을 두지 않았다.

## 재측정 결과

| 지표                                   | 전                                                                                                                      | 후                                                                                                                       | 변화 |
| -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ | ---- |
| 잃은 로그                              | 0건 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: lost -->                        | 0건 <!-- src: ../../experiments/run-log-flood-local/results-keep-reading/report.json :: lost -->                         |      |
| 중복 저장                              | 0건 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: duplicateRows -->               | 0건 <!-- src: ../../experiments/run-log-flood-local/results-keep-reading/report.json :: duplicateRows -->                |      |
| 거절된 호출                            | 0번 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: calls.throttled -->             | 0번 <!-- src: ../../experiments/run-log-flood-local/results-keep-reading/report.json :: calls.throttled -->              |      |
| 수집 지연 중앙값                       | 46.9초 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: collectDelaySeconds.p50 -->  | 40.7초 <!-- src: ../../experiments/run-log-flood-local/results-keep-reading/report.json :: collectDelaySeconds.p50 -->   | -13% |
| 수집 지연 p95                          | 131.1초 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: collectDelaySeconds.p95 --> | 84.8초 <!-- src: ../../experiments/run-log-flood-local/results-keep-reading/report.json :: collectDelaySeconds.p95 -->   | -35% |
| 수집 지연 최대                         | 159.0초 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: collectDelaySeconds.max --> | 102.6초 <!-- src: ../../experiments/run-log-flood-local/results-keep-reading/report.json :: collectDelaySeconds.max -->  | -35% |
| 가장 늦은 로그가 쉬는 동안 기다린 시간 | 120.6초 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.worstDelay.ofWhichResting -->     | 60.4초 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: keepReading.worstDelay.ofWhichResting --> | -50% |
| 사건을 정할 때까지 p95                 | 140.4초 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: groupDelaySeconds.p95 -->   | 91.3초 <!-- src: ../../experiments/run-log-flood-local/results-keep-reading/report.json :: groupDelaySeconds.p95 -->     | -35% |
| 가장 많이 밀린 로그                    | 28,245건 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.mostBehind.logs -->              | 19,446건 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: keepReading.mostBehind.logs -->         | -31% |
| 처음부터 읽은 횟수                     | 7번 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.readsFromTheStart -->                 | 8번 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: keepReading.readsFromTheStart -->            |      |
| 호출                                   | 733번 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: calls.total -->               | 925번 <!-- src: ../../experiments/run-log-flood-local/results-keep-reading/report.json :: calls.total -->                | +26% |

## 한계와 다음

- **다시 읽는 양은 줄지 않았다.** 서버가 내준 449,469건 <!-- src: ../../experiments/run-log-flood-local/results-keep-reading/report.json :: given.events --> 가운데 329,469건 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: keepReading.givenAgain -->은 이미 준 것이었다. 늦게 오는 로그를 놓치지 않으려고 매번 처음부터 읽기 때문이다. 폭주가 이어질수록 지연이 느는 것은 이 때문이다. 다 읽은 뒤에 쉬는 1분도 그대로 남아 있다.
- 폭주가 20분 넘게 이어지면 다시 읽는 구간이 다 차서 지연이 더 길어진다. 초당 200건이면 한 번 읽는 데 약 124초가 걸릴 것으로 예측한다(계산). 재지는 않았다.
- 수집기는 밀린 동안 한도의 절반을 쉬지 않고 쓴다. 재검증이 함께 읽으면 한도에 닿기 쉽다. 함께 읽는 경우는 재지 않았다.
- 한 번씩 잰 값이다. 첫 로그를 읽은 때가 전은 폭주 시작 12초 뒤, 후는 16초 뒤로 조금 달랐다. 빈 메모리도 후가 적었다. 시작할 때 전은 2,400MB <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.freeMemoryMB.atStart -->, 후는 1,849MB <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: keepReading.freeMemoryMB.atStart -->다.
- 유실 0건은 이 PC에서 앱 하나로 잰 결과다. kind에서 고친 뒤의 코드로 한 번 쟀을 때도 [유실이 없었다](../../experiments/run-kind-log-flood/README.md). EKS에서는 재지 않았다.
