# IMP-002 · WAF 로그를 묶어 저장해 한 페이지 저장 시간을 줄임

- 날짜: 2026-12-24
- 관련: [#60](https://github.com/gumwoo/DefenseLoop/pull/60)(고치기 전 측정), [시험 도구와 결과](../../experiments/run-log-flood-local/README.md#결과), [WAF 로그 수집](../design/waf-log-ingest.md)
- 원자료: `experiments/run-log-flood-local/results/` → `experiments/run-log-flood-local/results-batch-insert/`, 페이지 시간은 `experiments/run-log-flood-local/results-page-time.json`

## 상황

가짜 CloudWatch Logs 서버로 WAF 로그를 초당 200건씩 10분(12만 건) 보냈더니, 잃은 로그는 없었지만 수집이 최대 184.9초 <!-- src: ../../experiments/run-log-flood-local/results/report.json :: collectDelaySeconds.max --> 밀렸다. 그만큼 공격이 와도 사건이 늦게 생긴다.

## 문제와 측정 조건

앱이 호출 한도(초당 10번)를 다 쓰지 못했다. 한 페이지(1MB, 약 490건)를 처리하는 데 0.4초쯤 걸려 초당 2.6~2.7번만 불렀다.

- 조건: i5-14400F, 메모리 16GB, Windows 11, Docker의 PostgreSQL 17, 로컬 kind 노드가 떠 있는 상태. 전후의 로그와 서버 설정은 같다.
- 페이지 시간은 이미 쌓인 3만 건을 두 번 읽혀 한 호출에서 다음 호출까지를 쟀다. 전후를 번갈아 세 번씩 쟀다. 저장만 보려고 호출 한도를 풀고, 호출 간격을 넣기 전의 코드로 쟀다.
- 12만 건 시험은 전후를 한 번씩만 돌렸다.

## 원인 확인

- 로그를 한 줄씩 INSERT했다. 페이지 하나를 저장하려면 DB에 490번쯤 다녀와야 한다.
- 이미 저장한 로그를 다시 읽을 때도 줄마다 INSERT를 보내 중복인지 확인하므로 시간이 비슷하게 들었다. 앱은 늦게 온 로그를 놓치지 않으려고 매번 최근 20분을 다시 읽으므로, 켠 지 오래되면 이쪽이 대부분이 된다(구조에서 따진 것).
- 한 줄씩 보내는 채로 트랜잭션만 하나로 묶는 것은 `fsync=off`에서 시간이 거의 줄지 않았다. 여기서는 커밋이 아니라 다녀오는 횟수가 원인이다(미리 해 본 임시 측정이라 원자료를 남기지 않았다). `fsync=on`에서는 새로 저장하는 페이지가 다시 읽는 페이지보다 두 배쯤 걸려 커밋의 몫도 있다.

## 조치

1. 이벤트를 500건씩 한 번에 보내고 한 트랜잭션으로 커밋한다(`WafEventStore`). SQL과 테이블, 권한은 그대로다.
2. 묶음이 실패하면 그 묶음만 예전처럼 한 줄씩 다시 넣는다. DB가 받지 않는 줄이 있어도 그 앞까지는 남고, 같은 로그를 넣는 재검증과 교착이 나도 빠지는 로그가 없다. 둘 다 실제 PostgreSQL에서 테스트한다.
3. 호출 사이에 0.2초를 둔다(`AwsWafLogs`). 저장이 빨라지자 이번에는 한도를 넘겨 112번 <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-off-limit-10"][0].calls --> 가운데 10번 <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-off-limit-10"][0].refused --> 거절됐다. 거절되면 1분을 쉬므로 그대로 두면 더 느려질 수 있다. 재검증도 같은 한도를 쓰므로 한 쪽이 절반까지만 쓴다. EKS에서 실행기를 둘 띄우면 읽는 쪽이 셋이라 동시에 읽을 때 한도를 넘을 수 있다. 간격을 두니 124번 <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["interval-fsync-off-limit-10"][0].calls --> 가운데 0번 <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["interval-fsync-off-limit-10"][0].refused --> 거절됐다.

## 재측정 결과

한 페이지에 걸린 시간이다. 칸마다 세 번 잰 중앙값을 적었다.

| DB와 로그                     | 전                                                                                                                                                                                                                                                                                                                                                                                                                             | 후(저장만 고침)                                                                                                                                                                                                                                                                                                                                                                                                          |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `fsync=on`, 처음 읽는 페이지  | 657ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-on-limit-1000"][0].newPageMedianMs --> / 687ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-on-limit-1000"][1].newPageMedianMs --> / 712ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-on-limit-1000"][2].newPageMedianMs -->          | 66ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-on-limit-1000"][0].newPageMedianMs --> / 78ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-on-limit-1000"][1].newPageMedianMs --> / 63ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-on-limit-1000"][2].newPageMedianMs -->          |
| `fsync=on`, 다시 읽는 페이지  | 331ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-on-limit-1000"][0].againPageMedianMs --> / 353ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-on-limit-1000"][1].againPageMedianMs --> / 355ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-on-limit-1000"][2].againPageMedianMs -->    | 45ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-on-limit-1000"][0].againPageMedianMs --> / 44ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-on-limit-1000"][1].againPageMedianMs --> / 45ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-on-limit-1000"][2].againPageMedianMs -->    |
| `fsync=off`, 처음 읽는 페이지 | 377ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-off-limit-1000"][0].newPageMedianMs --> / 384ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-off-limit-1000"][1].newPageMedianMs --> / 362ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-off-limit-1000"][2].newPageMedianMs -->       | 50ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-off-limit-1000"][0].newPageMedianMs --> / 60ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-off-limit-1000"][1].newPageMedianMs --> / 56ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-off-limit-1000"][2].newPageMedianMs -->       |
| `fsync=off`, 다시 읽는 페이지 | 353ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-off-limit-1000"][0].againPageMedianMs --> / 328ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-off-limit-1000"][1].againPageMedianMs --> / 342ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["before-fsync-off-limit-1000"][2].againPageMedianMs --> | 45ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-off-limit-1000"][0].againPageMedianMs --> / 46ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-off-limit-1000"][1].againPageMedianMs --> / 44ms <!-- src: ../../experiments/run-log-flood-local/results-page-time.json :: ["batch-fsync-off-limit-1000"][2].againPageMedianMs --> |

12만 건 시험이다. 전후 한 번씩이다.

| 지표                                | 전                                                                                                             | 후                                                                                                                      | 변화  |
| ----------------------------------- | -------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- | ----- |
| 잃은 로그                           | 0건 <!-- src: ../../experiments/run-log-flood-local/results/report.json :: lost -->                            | 0건 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: lost -->                        |       |
| 중복 저장                           | 0건 <!-- src: ../../experiments/run-log-flood-local/results/report.json :: duplicateRows -->                   | 0건 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: duplicateRows -->               |       |
| 거절된 호출                         | 0번 <!-- src: ../../experiments/run-log-flood-local/results/report.json :: calls.throttled -->                 | 0번 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: calls.throttled -->             |       |
| 수집 지연 중앙값                    | 65.1초 <!-- src: ../../experiments/run-log-flood-local/results/report.json :: collectDelaySeconds.p50 -->      | 46.9초 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: collectDelaySeconds.p50 -->  | -28%  |
| 수집 지연 p95                       | 161.8초 <!-- src: ../../experiments/run-log-flood-local/results/report.json :: collectDelaySeconds.p95 -->     | 131.1초 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: collectDelaySeconds.p95 --> | -19%  |
| 수집 지연 최대                      | 184.9초 <!-- src: ../../experiments/run-log-flood-local/results/report.json :: collectDelaySeconds.max -->     | 159.0초 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: collectDelaySeconds.max --> | -14%  |
| 30초를 다 쓴 차례에 읽은 로그(평균) | 38,941건 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: before.logsInFullTurnMean --> | 73,262건 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.logsInFullTurnMean -->           | 1.9배 |
| 가장 많이 밀린 로그                 | 35,465건 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: before.mostBehind.logs -->    | 28,245건 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.mostBehind.logs -->              | -20%  |
| 폭주가 끝난 때 밀려 있던 로그       | 16,524건 <!-- src: ../../experiments/run-log-flood-local/results/report.json :: backlog.logsAtEnd -->          | 25,847건 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: backlog.logsAtEnd -->      | +56%  |

끝난 때 밀려 있던 로그가 는 것은 그 순간 전에는 읽는 중이었고 후에는 쉬는 중이었기 때문이다.

## 한계와 다음

- **페이지 시간이 준 만큼 전체가 빨라지지는 않았다.** 이제 저장이 아니라 읽는 방식에 막힌다. 가장 오래 걸린 로그는 159.0초 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.worstDelay.seconds --> 가운데 120.6초 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.worstDelay.ofWhichResting -->를 앱이 쉬는 동안 기다렸고, 서버가 내준 355,541건 <!-- src: ../../experiments/run-log-flood-local/results-batch-insert/report.json :: given.events --> 가운데 235,541건 <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.givenAgain -->은 이미 준 것이었다.
- 더 줄이려면 저장이 아니라, 다 읽지 못했을 때 1분을 쉬지 않고 이어 읽거나 다시 읽는 양을 줄여야 한다. 앞의 것은 [IMP-003](IMP-003-keep-reading-when-behind.md)에서 했다.
- 12만 건 시험은 한 번씩이라 지연의 차이에는 앱이 언제 읽기 시작했는지 같은 우연이 섞여 있다. 페이지 시간은 세 번 모두 차이가 뚜렷했다.
- 이 문서의 12만 건 시험은 DB가 `fsync=off`다. DB가 네트워크 건너에 있으면 다녀오는 시간이 길어 차이가 더 클 것으로 보인다(추정). kind에서는 [IMP-003](IMP-003-keep-reading-when-behind.md)까지 고친 코드를 `fsync=on`으로 [쟀고](../../experiments/run-kind-log-flood/README.md), EKS에서는 재지 않았다.
- 고친 뒤의 시험은 빈 메모리가 더 적은 채로 시작했다. 전은 2,770MB <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: before.freeMemoryMB.atStart -->, 후는 2,400MB <!-- src: ../../experiments/run-log-flood-local/results-compare.json :: after.freeMemoryMB.atStart -->다.
