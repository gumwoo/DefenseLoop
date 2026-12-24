# 로그 폭주 시험 도구

기획서 13절의 "로그 폭주"(초당 200건을 10분, 12만 건)를 AWS에 부하를 보내지 않고 시험하는 도구다. CloudWatch Logs를 흉내 낸 서버가 합성 로그를 내주고, 앱이 그 로그를 DB에 다 넣었는지 잰다.

**앱의 폭주 시험은 아직 하지 않았다.** 앱이 로그를 읽는 주소가 코드에 고정돼 있어서다([필요한 Java 변경](#앱에-필요한-변경)). 이 문서에 나오는 시간과 건수는 도구를 확인하면서 나왔거나 미니 스택에서 잰 로그의 값이고, 앱의 성능이 아니다.

| 파일                                     | 하는 일                                                                    |
| ---------------------------------------- | -------------------------------------------------------------------------- |
| [`flood.py`](flood.py)                   | 합성 로그. 번호를 주면 그 로그와 저장된 시각을 만든다                      |
| [`log_server.py`](log_server.py)         | 가짜 CloudWatch Logs. 설정(`run.json`)과 호출 기록(`calls.jsonl`)을 남긴다 |
| [`measure.py`](measure.py)               | 호출 기록과 앱의 DB를 견줘 `report.json`을 쓴다                            |
| [`test_log_flood.py`](test_log_flood.py) | 위 셋의 시험                                                               |

## 쓰는 법

```sh
just flood-check                                        # 도구 시험. Docker가 필요하다
just flood-server <새 폴더> --start-in 120               # 2분 뒤부터 로그가 생긴다
DATABASE_URL=<앱의 DB 주소> just flood-measure <그 폴더>  # 시험 중에도, 끝난 뒤에도 잴 수 있다
```

DB 주소는 `postgresql://<사용자>:<비밀번호>@<호스트>:<포트>/<DB>` 꼴이다. 앱 설정의 `jdbc:` 주소는 받지 않는다. PowerShell에서는 `$env:DATABASE_URL = "<주소>"`로 먼저 넣고 `just flood-measure <그 폴더>`를 부른다.

1. 서버를 띄운다. 로그 그룹 이름은 `aws-waf-logs-flood`, 주소는 `http://127.0.0.1:18100/`이다. `localhost`로 부르지 않는다. 서버는 IPv4에만 연다.
2. 로그가 생기기 전에 앱을 띄운다. 앱은 처음 켠 때부터(시계 차이로 5분 더 앞부터) 읽으므로, 그보다 늦게 켜면 앞쪽 로그는 읽지 않고 유실로 나온다. DB는 새것을 쓴다.
3. 다음 셋이 될 때까지 가끔 잰다. 그때 잰 것이 결과다. `report.json`은 잴 때마다 덮어쓴다.
   - `everyLogStored`가 `true`다. 폭주가 끝난 뒤에 저장되는 로그도 있다.
   - `notReadYet`이 0이다.
   - `groupDelaySeconds.logs`가 `inDb`와 같다. 앱은 다 읽은 뒤에 사건으로 묶으므로, 그 전에 재면 가장 늦게 묶이는 로그가 빠져 지연이 짧게 나온다.

   몇 분이 지나도 `notReadYet`이 줄지 않으면 앱이 느린 것이 아니라 멈춘 것일 수 있다. 측정 도구는 둘을 가리지 못하므로 앱의 로그를 본다.

한도, 로그의 양과 크기, 늦는 정도는 모두 옵션으로 바꾼다(`uv run --project services/agent python experiments/run-log-flood-local/log_server.py --help`). 시드와 시작 시각이 `run.json`에 남으므로 정답 목록은 다시 만들 수 있다. 로그 원문은 파일로 남기지 않는다.

## 가짜 서버

로그는 물어본 구간만 그때 만든다. 12만 건을 미리 만들면 약 250MB다(평균 2,119바이트로 계산).

AWS 문서에서 확인하고 흉내 낸 것(2026-12-24에 읽음):

| 동작        | 값                                                                                                                                | 근거                         |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------- | ---------------------------- |
| 요청과 응답 | `X-Amz-Target: Logs_20140328.FilterLogEvents`. 응답은 `events`, `nextToken`, 늘 비어 있는 `searchedLogStreams`                    | [API][filter], [이벤트][ev]  |
| 호출 한도   | 계정과 리전마다 초당 10번. 문서의 표에 서울 리전의 이름은 없고 "그 밖의 지원 리전"이 10번이다. 서울이 여기 든다는 것은 추정이다   | [한도][quota]                |
| 거절        | HTTP 400 `ThrottlingException`. 오류 이름은 본문의 `__type`에 넣는다                                                              | [공통 오류][err], [규약][js] |
| 페이지      | 1MB 또는 10,000건까지. 덜 차거나 빈 페이지에도 `nextToken`이 있을 수 있고, 끝은 `nextToken`이 없는 것으로만 안다(`--empty-every`) | [API][filter]                |
| 순서        | 로그가 생긴 시각 순                                                                                                               | [API][filter]                |
| 토큰의 수명 | 24시간                                                                                                                            | [API][filter]                |

문서에 없어서 정한 것:

- **1MB를 세는 법.** 로그마다 메시지의 UTF-8 바이트에 26을 더해 1,048,576바이트까지 넣는다. [`PutLogEvents`][put]가 묶음의 크기를 세는 방법이다. [근거 문서](../../docs/planning/DefenseLoop_기술선택_근거.md) 4-6절의 계산은 메시지 바이트만 셌다.
- **초당 10번을 세는 법.** 지난 1초 동안 받아들인 호출이 10번이면 거절한다. 거절한 호출은 세지 않는다.
- **늦게 온 로그.** 저장되기 전에는 보이지 않는다. 읽던 자리보다 앞 시각의 로그가 늦게 저장되면 처음부터 다시 읽어야 보인다.
- 토큰을 다른 기간과 함께 보내면 거절한다. 앱이 쓰지 않는 매개변수(`filterPattern` 등)도 넘기지 않고 거절한다. 앱의 요청이 바뀐 것을 모르고 시험하지 않게 하려는 것이다.

`127.0.0.1`에만 열고, 바꾸는 옵션은 두지 않았다. 서명과 자격 증명은 검사하지 않고 기록하지도 않는다. 호출 기록에는 시각, 기간, 준 로그의 번호와 수만 남는다.

[filter]: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilterLogEvents.html
[ev]: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilteredLogEvent.html
[quota]: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/cloudwatch_limits_cwl.html
[err]: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/CommonErrors.html
[js]: https://smithy.io/2.0/aws/protocols/aws-json-1_1-protocol.html
[put]: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutLogEvents.html

## 합성 로그

- 필드는 [미니 스택에서 받은 로그](../probe-aws-waf-request-set/README.md)를 따르고 값은 지어냈다. 실제 로그에 있는 `requestBodySize`, `requestBodySizeInspectedByWAF`, `oversizeFields`는 앱이 읽지 않아 넣지 않았다. 계정은 AWS 문서의 예시(111122223333)다. 실제 로그의 값은 넣지 않았다.
- 5밀리초마다 한 건씩 생긴다. 크기는 평균 2,119바이트에서 250바이트까지 고르게 흩어지고, 쿠키 값의 길이로 맞춘다.
- 약 50%는 규칙에 걸리지 않고, 약 30%는 SQL 주입 규칙에 걸려 통과하고, 약 20%는 막힌다. 실제 트래픽의 비율이 아니라 앱이 저장하고 사건으로 묶는 세 갈래를 모두 지나게 하려고 정한 비율이다.
- `httpRequest.requestId`는 로그마다 다르다. 그런데 앱은 이 값을 저장하지 않는다. 그래서 클라이언트 IP(`10.0.0.0/8`)에도 번호를 넣어 DB의 줄이 몇 번째 로그인지 알아본다. 시험 ID 헤더를 쓰지 않은 것은, 시험 ID가 있는 줄은 앱이 저장하고 묶을 때 일을 더 하기 때문이다.
- 저장되기까지 4~20초 걸린다. 미니 스택에서 잰 중앙값 11.6~11.9초, 최대 19.7~20.4초([측정](../probe-aws-waf-request-set/README.md#결과))에 맞췄다. 최소 4초와 그 사이에 고르게 흩어지는 것은 지어낸 모양이다. 늦게 생긴 로그가 먼저 보이기도 한다. `--late-share 0.01`을 주면 1%가 최대 10분(`--late-ms`) 늦는다.

## 재는 값

분모는 **재기 시작한 때까지 가짜 서버에 저장된 로그**(`storedLogs`)다. 기획서의 "CloudWatch에 저장된 로그"에 해당한다. 이 로그는 셋 가운데 하나다. `storedLogs = inDb + lost + notReadYet`

| 값                    | 뜻                                                                                                                                                                                                                                          |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `inDb`                | 앱의 DB(`waf_event`)에 있는 로그                                                                                                                                                                                                            |
| `lost`                | DB에 없고 앞으로도 들어오지 않을 로그. `lostShare`는 `lost / storedLogs`                                                                                                                                                                    |
| `notReadYet`          | DB에 없지만 앱이 아직 읽을 수 있는 로그. 유실이 아니라 지연이다                                                                                                                                                                             |
| `duplicateRows`       | 같은 로그의 두 번째부터의 줄. 0이어도 앱이 중복을 걸렀다는 증거는 아니다([이유](#지금-스키마로-잴-수-없는-것))                                                                                                                              |
| `alteredRows`         | 키(기록 줄의 SHA-256)는 다른데 IP와 시각이 폭주의 로그와 같은 줄. 로그가 다른 바이트로 저장된 것이다                                                                                                                                        |
| `unknownRows`         | 같은 기간에 있지만 폭주의 로그가 아닌 줄                                                                                                                                                                                                    |
| `collectDelaySeconds` | 수집 지연. 서버에 저장된 시각부터 앱이 DB에 넣은 시각(`ingested_at`)까지. 분모는 `inDb`라, 아직 못 읽은 로그가 있으면 실제보다 짧게 나온다                                                                                                  |
| `groupDelaySeconds`   | 서버에 저장된 시각부터 앱이 어느 사건의 요청인지 정한 시각(`grouped_at`)까지. 분모(`logs`)는 그 시각이 있는 로그라, `inDb`보다 적으면 실제보다 짧게 나온다                                                                                  |
| `backlog`             | `logsAtEnd`: 새 로그가 멎은 때 이미 저장돼 있었지만 DB에는 없던 로그. 유실된 것도 센다. `drainSeconds`: 그때부터 이 로그가 다 들어올 때까지. `lastLogSeconds`: 폭주의 로그가 모두 들어올 때까지. 해당하는 로그를 하나라도 잃으면 `null`이다 |
| `calls`               | 로그를 물은 호출. 형식이 잘못돼 그 전에 거절한 것은 없다. `throttled`는 한도로 거절한 것, `retriesAfterThrottling`은 거절된 것과 같은 요청(같은 기간과 토큰)이 다시 온 것                                                                   |
| `given`               | 서버가 내준 로그. `events - differentLogs`가 다시 내준 양이다. 앱이 겹쳐 읽는 것이라 DB의 중복이 아니다. 앱이 끝내 받지 못한 답도 센다                                                                                                      |
| `dbClock`             | DB의 시계가 이 PC보다 앞선 정도. 지연에는 이만큼 오차가 있고 값을 고치지는 않는다                                                                                                                                                           |

백분위수는 크기순으로 세어 그 비율에 처음 닿는 값이다. 아직 끝나지 않아 말할 수 없는 값은 `null`이다.

### 유실과 지연을 가르는 법

앱이 어느 페이지를 다 저장하고 지나갔는지는 두 가지로 안다.

- 다음 페이지가 있으면, 앱은 그 페이지를 저장한 뒤에만 토큰으로 다음 페이지를 묻는다([`AwsWafLogs`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/waflog/AwsWafLogs.java)). 토큰이 쓰였는지는 서버의 호출 기록에 있다.
- 마지막 페이지면, 앱은 끝까지 저장한 뒤에 그 읽기를 시작한 시각을 `waf_log_read.read_until`에 적는다([`WafLogWatch`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/detection/WafLogWatch.java)). 이 시각보다 먼저 준 페이지는 다 저장한 것으로 본다. 그 페이지를 저장하지 못했더라도 앱이 나중에 처음부터 다시 받아 저장했기 때문이다. 앱은 처음 켤 때 아무것도 읽지 않고 이 값을 `started_at`과 같게 적으므로, 둘이 같으면 아직 모르는 것으로 친다.

DB에 없는 로그는 다음 둘일 때만 유실이다.

- `givenButNotInDb`: 서버가 줬고 앱이 그 페이지를 지나갔다. 지금 코드에서는 앱이 형식이 틀린 줄로 보고 건너뛴 경우다. DB에 넣다 실패하면 지나가지 않고 다시 묻는다.
- `windowPassed`: 서버가 준 적이 없는데 앱이 묻는 기간의 시작이 이 로그의 시각을 지나갔다. 다시 묻지 않으므로 들어올 수 없다. 기간의 시작은 물을 때마다 조금 흔들려서, 1분 넘게 지나갔을 때만 센다.

나머지는 `notReadYet`이다. 읽는 중이거나, 앱이 다시 켜졌거나, 답을 받지 못했거나, 저장에 실패해 다시 물을 페이지는 유실로 세지 않는다. 대신 마지막 페이지에서 잃은 로그는 앱이 다음 읽기를 끝낸 뒤에야 유실로 나온다.

이 구분은 앱 하나가 이 서버를 읽고, 앱의 시계가 이 PC보다 30초 넘게 앞서지 않을 때만 맞다. 앱이 읽는 주기인 1분 가까이 앞서면, 앱이 아직 저장하고 있는 페이지까지 다 저장한 것으로 보아 유실로 잘못 센다. 뒤처진 것은 유실이 늦게 나올 뿐이다. 재검증도 같은 로그 그룹을 읽으면 어느 쪽의 호출인지 가릴 수 없으므로, 시험하는 동안에는 대응을 적용하지 않는다. 앱의 읽는 순서가 바뀌면 `measure.py`의 `read_calls`도 고쳐야 한다.

### 지금 스키마로 잴 수 없는 것

- **유실의 이유.** 앱이 거절한 줄은 WARN 로그에만 남고 DB에는 없다. `givenButNotInDb`가 나오면 앱의 로그를 봐야 한다.
- **앱이 중복으로 보고 건너뛴 횟수.** `IngestResult`에 있지만 어디에도 남지 않는다. 대신 서버가 다시 내준 양(`given`)을 잰다.
- **요청 ID로 맞춰 보기.** `requestId`를 저장하지 않는다. 키와 IP로 대신한다.
- **커밋된 시각.** `ingested_at`은 저장하는 트랜잭션이 시작된 시각이다. 줄마다 따로 커밋하므로 차이는 저장 한 번에 걸린 시간이다. `grouped_at`도 묶는 트랜잭션이 시작된 시각인데, 1,000건씩 커밋하므로 차이가 더 크다.
- **앱이 중복을 제대로 거르는지.** 키가 같은 줄은 DB의 `UNIQUE (source, source_event_id)`가 막으므로, `duplicateRows`는 같은 로그가 다른 바이트로 저장됐을 때만 0보다 크다.

## 도구를 확인한 것

- `just flood-check`(2026-12-24): 시계를 손으로 돌려, 12만 건을 1MB 페이지로 끝까지 읽어 로그와 요청 ID가 12만 개씩 있는 것을 봤다. 한 줄을 빼고 한 줄을 겹치게 넣으면 그것만 유실과 중복으로 나온다. 느리게 읽는 경우, 거절되는 경우, 늦게 온 로그를 다시 읽지 않는 경우, 마지막 페이지를 저장하지 못하고 다시 묻거나 앱이 다시 켜지는 경우도 따로 본다. 이 시험의 "앱"은 읽는 순서만 흉내 낸 Python 코드다.
- 앱의 클래스로 한 번 이어 봤다(2026-12-24, 원자료를 남기지 않아 수치는 적지 않는다). `AwsJsonApi`, `AwsWafLogs`, `WafLogIngest`를 고치지 않고 컴파일해 짧은 폭주를 읽혔다. 로그가 빠짐없이 실제 스키마에 들어갔고, 막은 규칙과 걸린 값도 채워졌다. 거절을 `ThrottlingException`으로 읽고 다음에 이어 읽는 것도 봤다. 1분 주기와 사건 묶기(`WafLogWatch`, `WafIncidents`)는 넣지 않았다.

## 한계

- 이 서버는 이 PC 안에서 답하므로 실제 API보다 빠를 수 있다. 앱은 한 번에 하나씩 부르므로 답이 느리면 읽는 양도 준다. 실제로 걸리는 시간은 재지 않았다. 재고 나면 `--answer-ms`로 넣는다.
- 초당 10번은 같은 계정과 리전에서 부르는 것을 모두 합친 한도다. 다른 곳에서 함께 부르는 것은 흉내 내지 않는다. 필요하면 `--calls-per-second`를 낮춘다.
- 로그가 5밀리초마다 고르게 생긴다. 한순간에 몰리는 것은 다루지 않는다. 초당 1,000건을 넘기면 같은 밀리초의 로그가 여럿이 되는데, 이들의 순서는 AWS와 다를 수 있다.
- 지연은 이 PC의 시계와 DB의 시계로 잰다. DB가 컨테이너에 있으면 두 시계가 다를 수 있어 `dbClock`을 함께 본다. 잴 때의 차이라 폭주하던 때의 차이와 다를 수 있다.

## 앱에 필요한 변경

설계만 적는다. Java는 고치지 않았다.

지금은 `AwsJsonApi.logs()`가 주소를 `https://logs.<리전>.amazonaws.com/`으로 만든다. 주소를 받는 생성자는 이미 있으므로 [`AwsWafLogsConfiguration`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/waflog/AwsWafLogsConfiguration.java)만 고치면 된다.

걱정은 실수로 넣은 주소에 진짜 자격 증명으로 서명한 요청이 나가는 것이다. 서명된 요청에는 접근 키 ID와 서명이 들어 있고, 임시 자격 증명이면 세션 토큰도 들어 있다. 주소를 검사하는 것만으로는 검사를 잘못 짰을 때 막지 못하므로, 주소를 바꾸면 진짜 자격 증명을 아예 읽지 않게 한다.

1. `defenseloop.waflog.aws-waf.test-endpoint`를 더한다. 기본값은 없고, 없으면 지금과 똑같이 돈다. 타입은 `String`으로 한다. `URI`로 받으면 Spring이 빈 값을 없는 것으로 바꿔, 시험하는 줄 알고 진짜 AWS를 읽게 된다.
2. 값이 있으면 자격 증명은 코드에 적은 가짜 값(`StaticCredentialsProvider`)만 쓴다. `DefaultCredentialsProvider`와 `ProfileCredentialsProvider`는 만들지 않는다. 그러면 주소가 무엇이든 진짜 자격 증명이 나갈 길이 없다.
3. 값이 있는데 다음이면 앱이 시작하지 않는다.
   - 주소가 `http://127.0.0.1:<포트>/`가 아니다. 빈 값도 여기 든다. 이름(`localhost` 포함)은 받지 않는다.
   - `log-group`이 `aws-waf-logs-flood`가 아니다. 가짜 서버가 받는 하나뿐인 이름이고 진짜 로그 그룹에는 쓰지 않는다. 운영 설정에 시험 주소만 섞이면 여기서 걸린다. 막지 않으면 WARN만 남기고 진짜 로그를 읽지 않는다.
   - `profile`이 함께 있다. 이 PC에서 진짜 AWS를 읽는 설정에 시험 주소가 섞인 것이다.
   - `defenseloop.execution` 아래에 `asset-id`가 같은 실행기가 있다. 가짜 로그로 만든 사건에서 진짜 WAF를 바꾸는 승인이 나올 수 있다.
4. 켜지면 시작할 때 WARN으로 주소를 남긴다.
5. 커밋하는 설정 가운데 시험용 프로필 하나(예: `application-flood.yaml`)에만 이 값을 둔다. 자산 ID도 시험용으로 따로 정하고 어느 실행기에도 쓰지 않는다. EKS처럼 실행기를 따로 띄우면 3번으로는 알 수 없고, 가짜 사건은 시험이 끝나도 DB에 남기 때문이다. 자산으로 등록하지 않으면 앱이 그 사건을 모두 `MANUAL_REQUIRED`로 보낸다. 시험에 쓴 DB는 버린다.
6. 테스트로 볼 것: 값이 없으면 AWS 주소로 간다. 환경 변수에 진짜 모양의 키가 있어도 시험 주소로 가는 요청의 `Authorization`에는 가짜 키만 있다. 빈 값을 포함해 3번의 경우마다 시작하지 않는다. 시험용이 아닌 `application*.yaml`에는 이 값이 없다.

SDK의 `AWS_ENDPOINT_URL` 환경 변수는 쓰지 않는다. `AwsJsonApi`는 SDK의 서비스 클라이언트가 아니라서 이 값을 보지 않고, 보게 만들면 환경 변수 하나로 진짜 자격 증명이 다른 곳에 나갈 수 있다.

kind와 EKS에서는 Pod의 `127.0.0.1`이 이 PC가 아니다. 가짜 서버를 로그 수집기 Pod의 두 번째 컨테이너로 띄우면 두 컨테이너가 네트워크를 함께 써서 3번을 그대로 지킬 수 있다. 이미지는 그때 만든다.
