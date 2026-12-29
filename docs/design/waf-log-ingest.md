# WAF 로그 수집

로컬 Coraza 감사 로그와 AWS WAF 로그를 같은 내부 이벤트(`waf_event`)로 바꿔 저장하는 규칙이다. [재검증](reverification.md)이 이 이벤트를 시험 ID로 찾아 요청마다 차단·허용과 걸린 규칙을 판정한다.

- 구현은 `waflog` 모듈이다. [`WafLogIngest`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/waflog/WafLogIngest.java)가 줄을 읽고, [`CorazaAuditLogParser`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/waflog/CorazaAuditLogParser.java)와 [`AwsWafLogParser`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/waflog/AwsWafLogParser.java)가 [`WafEvent`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/waflog/WafEvent.java)로 바꾼다. 테이블은 [`V3__waf_event.sql`](../../services/control-plane/src/main/resources/db/migration/V3__waf_event.sql)이고, `matched_data` 열은 [`V10__waf_event_matched_data.sql`](../../services/control-plane/src/main/resources/db/migration/V10__waf_event_matched_data.sql)에서 더했다.
- 분석 에이전트(Python)가 아니라 control-plane에 둔 이유는 기술선택 근거 4-6절에 있다. 이 문서는 지금 코드가 하는 일, 이 코드를 부르는 쪽이 지킬 규칙, 아직 남은 일을 적는다.
- 이벤트는 control-plane 안에서만 쓴다. 다른 서비스로 넘기게 되면 그때 `contracts/`에 스키마를 만든다.
- 아래의 Coraza·PostgreSQL 동작 수치는 따로 링크한 것이 없으면 로컬 Docker로 한 번 돌린 [실험](../../experiments/probe-waf-log-ingest/README.md)의 원자료에서 왔다. 이 실험의 감사 로그 부분은 `ABFHKZ`였다.

## 입력

`ingest(format, lines)`는 줄 단위 텍스트를 끝까지 읽는다. 형식은 부르는 쪽이 정한다. 내용을 보고 형식을 추측하지 않는다.

### Coraza 감사 로그(`CORAZA_AUDIT_JSON`)

- coraza-crs 이미지의 표준 출력을 그대로 넣는다. 시작 메시지와 Caddy 로그 같은, 감사 로그가 아닌 줄은 건너뛴다.
  - `{`로 시작하지 않는 줄은 경고 없이 건너뛴 줄로 센다. `kubectl logs --timestamps`나 CRI 로그 파일처럼 줄 앞에 접두사가 붙은 출력은 접두사를 떼고 넣어야 한다. 그대로 넣으면 감사 로그가 하나도 저장되지 않는다.
  - CRI 로그 파일은 긴 줄을 나눈다. containerd는 `max_container_log_line_size`(기본 16384바이트)보다 긴 줄을 여러 줄로 나누고(containerd CRI 설정 문서), CRI 로그 형식은 나뉜 조각에 `P`, 마지막 조각에 `F` 태그를 붙인다(kubelet CRI 로깅 설계 문서). 접두사만 떼고 넣으면 첫 조각은 JSON이 아니어서 거절되고 나머지 조각은 건너뛴다. 감사 줄의 길이는 요청을 보낸 쪽이 늘릴 수 있다. 실험에서 헤더 이름이 16,000자인 요청의 감사 줄은 20,079바이트였다. 그래서 노드의 로그 파일을 읽는 쪽은 `P` 조각을 이어 붙인 뒤 넣어야 한다. Kubernetes API로 Pod 로그를 읽으면 이어진 한 줄로 온다. kind에서 헤더 이름이 16,000자인 요청을 하나 보내 두 쪽을 다 확인했다([기록](../../experiments/probe-coraza-policy-reload/results/kind-long-line.txt)).
- 감사 로그 설정은 local 오버레이(`deploy/overlays/local/coraza.yaml`)에 넣었다.
  - `CORAZA_AUDIT_ENGINE=On`: 모든 요청을 남긴다. 이미지 기본값 `RelevantOnly`는 규칙에 걸렸거나 응답 상태가 기본 패턴 `^(?:5|4[0-9][0-35-9])`(5xx, 그리고 404·414처럼 끝자리가 4인 것을 뺀 4xx)에 맞는 요청만 남긴다. 기본값으로 띄운 이미지에 요청 7건을 보냈을 때 감사 기록은 차단된 2건(403)과 500 응답 2건, 모두 4건이었다. 200으로 통과한 3건은 남지 않았다. 정상 요청이 허용됐는지 로그로 확인하려면 `On`이어야 한다. `On`에서는 같은 7건이 모두 남았다.
  - `CORAZA_AUDIT_LOG_PARTS=ABFHZ`: 걸린 규칙은 H의 `messages[].error_message`에 규칙마다 한 줄로 남는다. 요청·응답 본문(C, E, I)과 업로드 파일 정보(J)는 판정에 쓰지 않으므로 기본값 `ABIJDEFHZ`에서 뺐다. 기본값에서는 500 응답의 본문(E)이 기록에 들어갔다. 본문을 빼도 메시지에는 규칙에 걸린 인자 값이 남는다(`[data "Matched Data: … found within ARGS:json.email: …"]`, 값마다 280바이트까지). 이 값은 `matched_data`로 저장한다(아래 "필드 대응").
  - 규칙 ID를 구조화된 필드(`data.id`)로 주는 K는 넣지 않는다. H와 K를 같이 켜면 Coraza v3.8.1은 걸린 값마다 그 규칙의 메시지 전체를 다시 넣어, 기록 크기가 걸린 값 수의 제곱으로 는다. 공격 값이 든 인자 200개(19,689바이트) 요청 하나의 감사 줄이 약 98MB였고, 300개 요청 하나로 Coraza가 그때의 메모리 한도(256MB)를 넘어 죽었다. K를 빼면 같은 300개 요청의 최고 메모리가 72MiB였다([실험](../../experiments/probe-coraza-large-request/README.md)). H를 빼고 K만 두면 막은 규칙을 알 수 없고, 걸린 값마다 규칙 원문이 들어가 기록도 더 크다. 업스트림 커밋 7e3e75e가 이 반복을 없앴지만 지금 이미지의 v3.8.1에는 없다. 그 수정이 든 버전에서 K를 다시 켜면 같은 규칙의 둘째 메시지부터 `error_message`가 비어 파서가 줄을 거절하므로, 이미지를 올려도 K는 켜지 않는다.
  - 위 두 값으로 띄운 이미지(uid 1000, 권한은 `NET_BIND_SERVICE`만)에서 감사 로그가 표준 출력에 나오는 것을 Docker로 확인했다([실험](../../experiments/probe-coraza-policy-reload/README.md)). 로컬 kind 클러스터에서는 부분이 `ABFHKZ`였을 때 200으로 통과한 요청과 규칙 ID가 감사 로그에 남고 요청·응답 본문은 남지 않았다. `ABFHZ`로 바꾼 뒤에도 통과한 요청과 규칙 ID가 kind의 감사 로그에 남는 것을 확인했다([기록](../../experiments/probe-coraza-policy-reload/results/kind-replan.txt)). 본문이 남지 않는 것은 Docker에서만 확인했다.
- 형식은 JSON이다. Coraza에도 OCSF 출력이 있지만 AWS 로그 변환기가 어차피 필요하고, 이미지의 Coraza(v3.8.1)에는 OCSF 형식에서 부분 설정에 따라 panic하는 결함(GHSA-94qx-v882-xgh3)이 있어 쓰지 않는다(근거 4-6절). 지금 부분 설정(H는 있고 K는 없음)이 바로 그 조건이므로 형식을 OCSF로 바꾸면 안 된다. JSON 형식은 이 결함의 대상이 아니다.

### AWS WAF 로그(`AWS_WAF`)

- 한 줄에 기록 하나다. 빈 줄은 건너뛴다.
- 기록은 [`AwsWafLogs`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/waflog/AwsWafLogs.java)가 CloudWatch Logs에서 꺼내 한 페이지씩 넣는다(아래 "AWS 로그 가져오기").
- 테스트의 AWS 로그는 합성이다. AWS WAF 개발자 안내서의 필드 설명과 예시 구조를 따르고, 이 저장소의 시험 ID와 AWS 문서의 예시 계정(111122223333)을 넣었다. 2026-12-23 미니 스택의 실제 로그도 이 파서로 모두 읽혔다([측정](../../experiments/probe-aws-waf-request-set/README.md), 파서로 읽은 결과는 원자료 없음). 요청 헤더도 남아 시험 ID로 이을 수 있었다.

## AWS 로그 가져오기

[`AwsWafLogs`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/waflog/AwsWafLogs.java)가 Web ACL이 로그를 보내는 CloudWatch Logs 로그 그룹을 `FilterLogEvents`로 읽는다. 재검증이 보낸 요청의 결과를 볼 때 부르고, [WAF 로그로 사건 만들기](waf-incident.md)를 켜면 1분마다도 부른다. 둘은 읽던 자리를 따로 기억한다.

- 로그 그룹 하나에는 Web ACL 하나의 로그만 있어야 한다. 읽은 기록이 어느 Web ACL의 것인지 가리지 않는다.
- `nextToken`이 없을 때까지 읽는다. 빈 페이지 뒤에도 로그가 있을 수 있다([API 문서](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilterLogEvents.html)).
- 물어본 기간보다 5분 앞부터 읽는다. Kubernetes와 달리 지난 시간이 아니라 시각으로 물어야 해서, 이 PC의 시계가 앞서 있으면 방금 남은 로그를 놓친다. 시계가 그보다 더 틀리면 AWS가 서명을 거절하므로 오류로 드러난다. [문서](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html)는 "대부분" 5분 안에 도착해야 한다고 하고, 2026-12-23에 이 API에 서명 시각을 5분 넘게 앞뒤로 바꿔 보내니 둘 다 거절했다(원자료 없음).
- 30초가 지나면 다음 페이지를 읽지 않고 예외로 끝낸다. 그동안 다른 사건의 작업이 기다리기 때문이다. 읽은 로그는 저장돼 있고, 다음에 부르면 그 자리에서 이어 읽는다. 읽다가 실패해도(호출 제한, 시간 초과 등) 같다. 둘은 예외의 종류가 다르다(`WafLogUnfinishedException`). 사건 만들기는 시간이 모자랐을 때만 쉬지 않고 이어 읽는다. 토큰이 거절될 때만 처음부터 읽는다. 오래된 것부터 오고 5분 앞부터 읽으므로, 매번 처음부터 읽으면 다른 요청이 많을 때 재검증 요청의 로그까지 가지 못한다. 끝까지 읽은 다음에는 다시 처음부터 읽는다. 앞쪽 시각의 로그가 늦게 올 수 있다.
- 이미 지나온 시각의 로그가 늦게 오면 끝까지 읽고 처음으로 돌아가야 보인다. 끝 시각을 정하지 않아 재검증과 상관없는 뒤쪽 로그까지 모두 지나야 한다. 그래서 한 번에 다 읽지 못할 만큼 로그가 많고 재검증 요청의 로그가 늦으면, 로그가 와 있는데도 "알 수 없음"으로 끝날 수 있다.
- 거절되면(`ThrottlingException` 등) 다시 시도하지 않고 예외를 올린다. 재검증은 다음 확인 때, 사건 만들기는 다음 주기에 다시 부른다. 서울 리전의 한도는 계정마다 초당 10번이고 늘릴 수 없다([한도](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/cloudwatch_limits_cwl.html)).
- 호출 사이에 0.2초를 둔다. 거절되면 다음 주기까지 1분을 쉬므로, 한도까지 빨리 부르다 거절되는 것보다 천천히 부르는 편이 더 많이 읽는다. 사건 만들기와 재검증이 한도를 나눠 쓰므로 하나가 절반(초당 5번)까지만 쓴다. 이어 읽으려고 바로 다시 불러도 이 간격은 지킨다. 로그가 밀리면 사건 만들기는 다 읽을 때까지 초당 5번을 쉬지 않고 쓴다. 그동안 재검증이 함께 읽으면 한도에 닿기 쉽다. 함께 읽는 경우는 재지 않았다. 읽는 쪽이 셋 이상이면(EKS에서 실행기를 둘 띄우면 수집기까지 셋이다) 동시에 읽을 때 한도를 넘을 수 있고, 같은 계정의 다른 프로그램이 부르는 것도 막지 못한다. 넘으면 거절되어 다음에 이어 읽으므로 늦어질 뿐 로그가 빠지지는 않는다.
- 권한은 정책을 바꾸는 실행기와 다른 역할(`waf-log-reader`)을 쓴다. 이 로그 그룹 하나의 `FilterLogEvents`만 갖는다([`waf_log_reader.tf`](../../infra/terraform/mini-stack/waf_log_reader.tf)). 역할이 나뉘는 것은 프로필을 따로 쓰는 이 PC에서만이다. EKS의 Pod Identity는 서비스 계정 하나에 역할 하나라([문서](https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html)), [역할을 나눠 띄워도](process-roles.md) WAF 실행기 Pod는 두 권한을 모두 갖게 된다. 재검증이 로그를 직접 읽기 때문이다. 로그 수집기 Pod에는 읽는 권한만 주면 된다. EKS의 역할은 아직 만들지 않았다.
- 설정은 `defenseloop.waflog.aws-waf.*`(`asset-id`, `region`, `profile`, `log-group`)다. `profile`은 이 PC에서만 쓴다. Coraza든 AWS든 로그를 읽으려면 계정 번호를 해시하는 `defenseloop.waflog.account.key`와 `.claim`도 있어야 한다.
- 로그 폭주 시험에서만 `test-endpoint`로 이 PC의 가짜 서버를 읽는다. 이 값이 있으면 진짜 자격 증명을 찾지 않고, 시험용 로그 그룹과 자산이 아니면 시작하지 않는다([이유와 조건](../../experiments/run-log-flood-local/README.md#앱이-가짜-서버를-읽게-하는-설정)).
- CloudWatch Logs도 [ADR-004](../adr/ADR-004-aws-raw-json.md)에서 만든 클라이언트로 부른다. 그 ADR이 AWS의 다른 API를 부르게 되면 다시 검토하라고 해서 다시 봤다. 읽기만 하므로 설정이 지워질 걱정은 없고, 호출이 하나뿐이라 SDK의 서비스 클라이언트를 더하지 않았다.

로그가 언제, 얼마나 오는지는 AWS가 보장하지 않는다.

- AWS WAF 문서는 로그 전달이 최선 노력 방식이고 로그가 몰려 제한에 걸릴 때처럼 드물게 빠질 수 있다고 한다([문서](https://docs.aws.amazon.com/waf/latest/developerguide/logging-management.html)). 재검증 요청 하나의 로그만 빠져도, 나머지에서 나빠진 것이 보이지 않으면 결과는 "알 수 없음"이다.
- 개발자 안내서의 [CloudWatch Logs 쪽](https://docs.aws.amazon.com/waf/latest/developerguide/logging-cw-logs.html)에는 로그가 얼마나 늦는지 없다. AWS의 [문제 해결 글](https://repost.aws/knowledge-center/waf-logs-filtered-missing-incomplete)은 보통 최대 10분이라고 한다(검색 결과에 인용된 문장으로만 봤다. 사이트가 자동 접근을 막아 원문은 열지 못했다). 그래서 로그를 기다리는 시간의 기본값을 15분으로 두었다([적용 워커](response-worker.md)의 `max-log-wait`).

2026-12-23 미니 스택에서 이 역할의 권한으로 실제 로그 그룹을 읽어 재검증까지 했다([기록](../../experiments/probe-aws-waf-approval-loop/README.md)). 요청 세트 v0을 보냈을 때 로그가 저장될 때까지 중앙값 11.6초, 최대 20.4초였다([측정](../../experiments/probe-aws-waf-request-set/README.md)). 한 번 잰 값이라 15분은 줄이지 않았다. 로그 이벤트 하나에 기록이 하나씩 있었다. 로그 그룹에는 AWS가 전달을 확인하려고 남긴 문장도 하나 있는데, 읽지 못하는 줄이라 경고만 남기고 넘어간다(코드로 본 것).

ALB가 WAF 앞에서 400으로 끊은 요청은 로그가 없다. 루트 위로 올라가는 경로(`/%2e%2e/…`)가 그랬다. 이런 요청이 세트에 있으면 재검증이 끝나지 않는다([미니 스택](../../infra/terraform/mini-stack/README.md)의 "ALB가 요청을 끊었을 때").

## 필드 대응

| 이벤트 필드                 | Coraza                                                                                                        | AWS WAF                                                                                                                       |
| --------------------------- | ------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `source_event_id`           | `transaction.id`                                                                                              | 기록 줄(앞뒤 공백 제외)의 SHA-256(아래)                                                                                       |
| `occurred_at`               | `transaction.unix_timestamp`(나노초)                                                                          | `timestamp`(밀리초)                                                                                                           |
| `test_id`                   | `request.headers`에서 이름이 `x-defenseloop-test-id`인 헤더의 첫 값(형식이 맞을 때만, 아래)                   | `httpRequest.headers`에서 이름이 같은 첫 헤더의 값(같은 조건)                                                                 |
| `action`                    | `is_interrupted`면 `BLOCK`, 아니면 `ALLOW`                                                                    | `action`                                                                                                                      |
| `terminating_rule_id`       | 차단한 규칙의 ID(아래)                                                                                        | `terminatingRuleId`                                                                                                           |
| `terminating_rule_type`     | 없음                                                                                                          | `terminatingRuleType`                                                                                                         |
| `terminating_group_rule_id` | 없음                                                                                                          | 규칙 그룹이 요청을 끝냈을 때 그 그룹의 `terminatingRule.ruleId`(아래)                                                         |
| `matched_rules`             | 차단한 규칙을 뺀 `messages[]`의 규칙 ID(아래)                                                                 | `nonTerminatingMatchingRules[]`, `ruleGroupList[].nonTerminatingMatchingRules[]`, 요청을 끝내지 않은 그룹의 `terminatingRule` |
| `matched_data`              | `messages[]`마다 규칙 ID와 걸린 값(아래)                                                                      | `terminatingRuleMatchDetails[]`, 규칙마다 `ruleMatchDetails[]`의 `matchedData[]`(아래)                                        |
| `rate_based_rules`          | 없음                                                                                                          | `rateBasedRuleList[]`의 `rateBasedRuleId`, 이름, `limitKey`, `maxRateAllowed`, `evaluationWindowSec`                          |
| `labels`                    | 없음                                                                                                          | `labels[].name`                                                                                                               |
| `http_method`               | `request.method`                                                                                              | `httpRequest.httpMethod`                                                                                                      |
| `path`, `query`             | `request.uri`를 첫 `?`에서 나눈 앞뒤(뒤가 비어 있으면 null)                                                   | `httpRequest.uri`, `httpRequest.args`(빈 문자열이면 null)                                                                     |
| `client_ip`                 | `transaction.client_ip`                                                                                       | `httpRequest.clientIp`                                                                                                        |
| `account_hmac`              | `request.headers`에서 이름이 `authorization`인 헤더의 첫 값에 든 토큰의 계정 번호를 비밀 키로 해시한 것(아래) | `httpRequest.headers`에서 이름이 같은 첫 헤더의 값으로 같은 일을 한다                                                         |
| `response_status`           | `response.status`. 200~599가 아니면 null                                                                      | 없음                                                                                                                          |
| `web_acl_id`                | 없음                                                                                                          | `webaclId`(필드 설명은 GUID, 문서 예시와 실제 로그는 ARN)                                                                     |

- 헤더 이름은 대소문자를 가리지 않는다.
- `account_hmac`은 [IP 하나가 접근한 계정 수](account-access-incident.md)를 세는 데만 쓴다. 토큰의 서명은 검증하지 않고, 토큰과 계정 번호는 저장하지 않는다. 읽지 못한 토큰이면 null이고 예외를 내지 않는다. 사건으로 묶을 때 비운다. 열은 [`V19__waf_event_account.sql`](../../services/control-plane/src/main/resources/db/migration/V19__waf_event_account.sql)에서 더했다.
- Coraza는 요청 헤더 이름을 JSON 키로 남긴다. Jackson 기본값은 키를 50,000자까지만 받아 그보다 긴 헤더 이름 하나로 감사 줄 전체가 거절되므로, 키 한도를 문자열 값과 같게(1억 자) 올렸다. 지금 이미지는 Caddy가 헤더 이름 24,000자 요청을 431로 돌려보내 이 경우가 WAF까지 오지 않지만(16,000자는 통과), 파서가 앞단 프록시 설정에 기대지 않게 했다. Jackson은 해시가 같은 키가 수백 개여도 줄을 거절한다. 그런 헤더 400개짜리 요청은 Caddy와 앱을 통과하므로([기록](../../experiments/probe-account-tokens/README.md#헤더를-바꿔-coraza를-거친-요청)), 이 검사가 딸린 `CANONICALIZE_PROPERTY_NAMES`를 껐다.
- 시험 ID 헤더는 누구나 보낼 수 있다. 값이 시험 ID 형식(영숫자로 시작하고 영숫자·점·밑줄·하이픈만, 128자 이하)이 아니면 `test_id`를 null로 두고 이벤트는 그대로 저장한다. 형식 검사가 없으면 긴 값 하나로 수집이 멈춘다. 인덱스가 걸린 TEXT 열에 압축되지 않는 무작위 3,000자를 넣으면 `index row size 3016 exceeds btree version 4 maximum 2704`로 INSERT가 실패하고, 같은 글자를 반복한 3,000자는 44바이트로 압축돼 저장된다([실험](../../experiments/probe-waf-log-ingest/README.md)). `ingest`는 DB 오류를 그대로 올리므로 같은 묶음을 다시 넣어도 그 줄에서 다시 멈춘다.
- Coraza
  - 규칙 ID는 `error_message`에서 마지막에 나오는 `[id "…"]`로 읽는다. 앞쪽의 규칙 문구에는 요청 값이 그대로 들어갈 수 있어(921180의 `HTTP Parameter Pollution (…)`에는 인자 이름이 들어간다. 지금 검사 수준에서는 돌지 않는 규칙이다) 첫 번째를 쓰면 공격자가 규칙 ID를 꾸밀 수 있다. 그 뒤에 나오는 요청 값(`[data "…"]` 등)은 Coraza가 따옴표를 `\"`로 바꿔 이 모양이 되지 않는다. 요청 세트 v0를 관측·차단 상태로 한 번씩 보낸 484건에서 이렇게 읽은 규칙과 K의 `data.id`(중복 제외)가 모두 같았다([실험](../../experiments/probe-coraza-large-request/README.md)).
  - `matched_rules`에는 규칙마다 한 건이 들어간다. 한 규칙에 여러 값이 걸려도 한 건이다.
  - `matched_data`는 `error_message`의 규칙 ID 뒤에 나오는 `[data "…"]`로 읽는다. `[data "`를 바로 찾지 않고 규칙 ID부터 항목을 차례로 읽는다. 요청 값이 `[data `로 끝나면 Coraza가 닫는 따옴표와 붙어 새 항목의 시작처럼 보이고, 그것을 쓰면 저장한 값이 뒤의 고정 문구로 바뀌기 때문이다. Coraza가 값을 적을 때 바꾼 글자(`\"`, `\n`, `\x00` 등)는 되돌린다. CRS 규칙은 대부분 `Matched Data: 걸린 조각 found within 위치: 그 위치의 값` 모양으로 적는다. 조각과 위치에도 요청 값이 들어가 어디서 나뉘는지 믿을 수 없으므로 나누지 않고 문구 그대로 둔다.
  - 규칙 하나가 여러 값에 걸리면 `matched_data`에는 `[data "…"]`의 값 하나만 둔다. 보통은 처음 걸린 값이고 나머지는 원본에 `[data_match_1 "…"]`로 이어진다. 인자를 도는 순서가 정해져 있지 않아(Go `map`, Coraza v3.8.1 소스), 같은 요청도 여러 인자가 한 규칙에 걸리면 남는 값이 다를 수 있다. 조건을 여럿 이은 규칙(chain)은 마지막에 걸린 값이다(Coraza 소스로만 확인). 인자를 많이 넣은 요청 하나가 저장량을 늘리지 못하게 한 것이다. 대신 같은 규칙에 걸리는 평범한 값을 함께 보내면, 공격 값이 그 규칙의 값으로 남지 않을 수 있다.
  - 값 앞을 길게 채운 요청이 규칙에 걸리면 뒤쪽의 공격 부분은 280바이트에서 잘려 남지 않는다. 942100처럼 조각이 `s&1c` 같은 내부 표기인 규칙이면 무엇이 걸렸는지 `matched_data`로는 알 수 없다.
  - 감사 로그에는 규칙마다 차단했는지를 나타내는 필드가 없다. `is_interrupted`가 참일 때, `error_message`가 `[client "…"] Coraza: Access denied`로 시작하는 첫 메시지의 규칙을 차단 규칙으로 본다. 메시지 뒤쪽에는 요청 값이 들어가므로(`[data "Matched Data: …"]`) 앞부분에만 맞춘다. 그런 메시지가 없으면 `terminating_rule_id`는 null이다.
  - 이 판정은 Coraza의 메시지 문구에 기댄다. 문구가 바뀌면 차단 규칙이 경고 없이 null이 된다. 같은 표준 출력의 Caddy 줄(`"msg":"WAF rule violation detected"`)에는 `unique_id`(감사 로그의 `transaction.id`와 같다), `rule_id`, `"action":"deny"`가 구조화돼 있다. 두 줄을 이어 읽어야 해서 지금은 쓰지 않는다. 재검증은 `BLOCK`인데 `terminating_rule_id`가 null인 이벤트를 막힌 것으로 세되, 바꾼 규칙이 막은 것으로 치지 않는다. 본문 한도(128KiB)에 걸려 413으로 막힌 요청도 이렇게 남는다. 막았다는 메시지가 없고, 본문을 보기 전에 걸린 규칙만 `matched_rules`에 있다.
  - CRS 기본 설정(이상 점수 방식)에서는 차단을 949110 같은 평가 규칙이 내리고, 실제로 걸린 탐지 규칙(942100 등)은 `matched_rules`에 들어간다. 재검증은 요청을 막은 규칙 하나만 보므로 이 방식에는 맞지 않는다. 로컬 Coraza는 규칙마다 바로 막게 설정해 쓴다([WAF 어댑터](waf-adapter.md)).
  - 로컬 오버레이는 점수로 막지 않고 규칙마다 차단을 켠다([WAF 어댑터](waf-adapter.md)). 이때는 차단한 탐지 규칙이 `terminating_rule_id`에 들어가고, 그 뒤에 검사할 규칙은 돌지 않아 `matched_rules`에 남지 않는다. 정책 반영을 확인하는 표지 요청은 규칙 10000이 막은 것으로 남는다.
  - 규칙마다 동작을 남기지 않아 `matched_rules[].action`은 null이다.
  - 차단한 요청은 `response.status`가 0으로 남아(Caddy는 403을 보냈다) `response_status`가 null이다. `Expect: 100-continue`로 보낸 요청은 앱이 200을 줘도 100이 남아, 이것도 null로 둔다([기록](../../experiments/probe-account-tokens/README.md#헤더를-바꿔-coraza를-거친-요청)).
- AWS
  - `terminatingRuleId`는 아무 규칙도 요청을 끝내지 않으면 `Default_Action`이다. 규칙 그룹이 끝냈으면 그룹을 가리킨다. 필드 설명은 이때 `ruleGroupId`와 같다고 하지만, 문서 예시에는 Web ACL 안의 참조 이름(`RG-Reference`)과 ARN 형식의 `ruleGroupId`가 따로 나온다. 관리형 그룹도 다르다. 남이 공개한 [실제 로그](https://dev.classmethod.jp/en/articles/aws-waf-known-bad-inputs-java4shell/)에서 앞은 Web ACL의 규칙 이름이고 뒤는 `AWS#AWSManagedRulesKnownBadInputsRuleSet#Version_1.28`이었다. 미니 스택의 로그도 같은 모양이었다(`AWSManagedRulesSQLiRuleSet`과 `AWS#AWSManagedRulesSQLiRuleSet#Version_2.5`). 그룹 안의 규칙은 `SQLi_BODY`처럼 Terraform에 적은 이름 그대로 남는다.
  - 그룹 안에서 끝낸 규칙은 `terminating_group_rule_id`에 따로 둔다. `terminatingRuleType`이 `GROUP`이나 `MANAGED_RULE_GROUP`일 때만 채운다. `terminatingRule`이 있는 그룹이 하나면 그 그룹의 규칙이다. 둘 이상이면 `ruleGroupId`가 `terminatingRuleId`와 같은 그룹만 고르고, 그런 그룹이 없으면 고르지 않고 null로 둔다. 어느 그룹이 끝냈는지 로그만으로 가릴 수 없는데, 틀린 규칙을 차단 규칙으로 적는 것보다 비워 두는 편이 판정기에 안전하다.
  - 고르지 않은 그룹에 있는 `terminatingRule`은 AWS가 남긴 동작 그대로 `matched_rules`에 넣는다. 그룹 전체를 Count로 덮어쓰면(mini-stack은 규칙마다 덮어쓰므로 해당하지 않는다) AWS가 "막았을 규칙"을 이 자리에 남길 수 있는데, 받은 문서로는 확인하지 못했다. 이때 `ALLOW` 이벤트의 `matched_rules`에 동작이 `BLOCK`인 규칙이 들어간다.
  - 규칙 그룹 안의 규칙을 Count로 덮어쓰면 원래 동작이 `overriddenAction`에 남는다. 오탐을 볼 때 "Count가 아니었으면 막혔을 요청"을 가릴 수 있어 `matched_rules[].overriddenAction`으로 옮긴다.
  - `rateBasedRuleList`는 Web ACL에서 평가한 속도 기반 규칙 전부다. 이 요청이 속도 규칙에 막혔는지는 `terminating_rule_type = 'RATE_BASED'`로 본다. 평가하지 못한 규칙은 `rateBasedRuleId`가 `NO_EVALUATION_PERFORMED`다.
  - `evaluationWindowSec`가 문서 예시에 문자열로 나온다. 정수와 숫자로 된 문자열을 모두 받고 그 밖의 값은 null로 둔다.
  - `labels`는 AWS가 처음 100개만 남긴다.
  - 걸린 값은 SQL 주입과 XSS 규칙에만 남는다([필드 설명](https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html)). 그 밖의 규칙에 걸린 요청은 `matched_data`가 비어 있다. 값은 조각 배열로 오고([예시](https://docs.aws.amazon.com/waf/latest/developerguide/logging-examples.html)의 `["10", "AND", "1"]`) 빈칸으로 이어 저장한다. 규칙 하나에 걸린 조건이 여럿이면 모두 잇는다. 규칙 그룹이 막은 요청은 예시에서 값이 최상위 `terminatingRuleMatchDetails`에만 있어, 그룹 안에서 끝낸 규칙을 알면 그 규칙의 값으로 둔다. 두 문서에 길이 한도가 없어 Coraza와 맞춰 280자에서 자른다. 위치(`location`)는 옮기지 않는다. 관리형 규칙은 이름에 위치가 있고(`SQLi_BODY`), JSON 본문이면 AWS가 `UNKNOWN`으로 적는다(문서 예시). 미니 스택의 로그에서는 `JSON_BODY`나 `BODY`였다. 값은 `SQLi_*`와 `CrossSiteScripting_*`에만 있었고, 정규식으로 보는 규칙은 `SQLiExtendedPatterns_*`까지 위치만 남고 값이 없었다. 규칙 그룹이 막은 요청의 값은 예시처럼 최상위에만 있었다.
  - 옮기지 않는 것: `excludedRules`(규칙 그룹 안의 규칙을 제외했을 때의 목록. 필드 설명으로는 제외한 규칙에 걸린 것이 여기 남는 것으로 읽히지만 확인하지 못했다. 이 저장소의 Terraform은 규칙 제외를 쓰지 않는다), 헤더 전체, `country`.

## 처리 규칙

- 같은 `(source, source_event_id)`가 이미 있으면 넣지 않고 `duplicates`로 센다. 중간에 실패한 입력은 처음부터 다시 넣으면 된다.
  - 시험 ID는 유니크가 아니다. 같은 시험을 다시 보내거나, WAF에 닿는 누군가가 같은 시험 ID 헤더를 붙이면 같은 `test_id`의 이벤트가 여럿 생긴다. 그래서 재검증은 요청마다 새 UUID를 시험 ID 앞에 붙이고, 그래도 이벤트가 둘 이상이면 결과를 모르는 것으로 친다.
  - Coraza `transaction.id`는 Coraza가 요청마다 만든다(표본에서 영문 16자).
  - AWS는 `httpRequest.requestId` 대신 기록 줄(앞뒤 공백 제외)의 SHA-256을 키로 쓴다. `requestId`는 ALB 앞에서는 trace ID인데(AWS 문서) 클라이언트가 보낸 `X-Amzn-Trace-Id`가 얼마나 반영되는지 확인하지 못했고, 문서 예시(ALB)에는 문자열 `"null"`이 나온다. 미니 스택의 로그에는 모두 trace ID가 있었다. 이 값을 키로 쓰면 서로 다른 요청이 같은 키가 되어 뒤의 요청이 중복으로 버려지거나(공격자가 자기 요청을 로그에서 지우는 경로), 긴 값이 유니크 인덱스 한도에 걸려 수집이 멈춘다. 같은 기록을 다시 넣으면 줄이 그대로 같으므로 중복은 걸러진다. 대신 같은 기록이 바이트가 다르게(필드 순서 등) 다시 오면 두 번 저장된다. `requestId`는 저장하지 않는다.
- 500건씩 한꺼번에 보내 한 트랜잭션으로 커밋한다. AWS 로그 한 페이지(1MB)가 대개 한 번에 들어간다. 줄마다 따로 보내면 DB에 다녀오고 커밋하는 시간이 줄 수만큼 든다([IMP-002](../improvements/IMP-002-store-logs-in-batches.md)).
  - 받은 순서대로 넣는다. 시각이 같은 요청은 `id`로 앞뒤를 가린다. 같은 시험 ID가 여럿일 때 가장 이른 것만 재검증 요청으로 보는 판단이 여기에 기댄다.
  - 묶음이 실패하면 모두 취소하고, 그 묶음만 한 줄씩 다시 넣는다. DB가 받지 않는 줄이 있으면 그 앞까지 저장하고 그 줄에서 멈춘다. 로그 수집기와 재검증이 같은 로그를 넣다가 교착으로 취소된 경우에는 빠진 것 없이 들어간다. 이때 WARN에 건수와 예외의 종류만 남긴다.
- 공격자가 쓴 값 때문에 줄을 거절하지 않는다. 거절하면 그 요청이 로그에서 사라진다. 거절은 WAF가 만드는 값이 없거나 틀린 경우에만 한다.
- 이벤트로 보이지만 다음에 해당하면 그 줄을 거절(`rejected`)하고 다음 줄로 간다.
  - JSON 객체가 아니다.
  - Coraza `transaction.id`, 시각(양의 정수, AWS는 9999년 말까지), 동작(AWS `action`, Coraza `is_interrupted`)이 없거나 형식이 틀리다. AWS는 `httpRequest`가 없거나 걸린 규칙에 `ruleId`가 없어도 거절한다.
  - Coraza 메시지에 `error_message`(부분 H)가 없거나 그 안에 규칙 ID가 없다.
- 그 밖의 선택 필드가 없거나 형식이 틀리면 null이나 빈 목록으로 둔다.
- 문자열의 NUL 문자는 U+FFFD로 바꿔 저장한다. PostgreSQL은 문자 타입에 NUL을 저장하지 못한다(PostgreSQL 문서 8.3절). 바꾸지 않으면 INSERT가 `invalid byte sequence for encoding "UTF8": 0x00`으로 실패한다([실험](../../experiments/probe-waf-log-ingest/README.md)).
- 짝이 없는 UTF-16 서로게이트(JSON의 `\ud800`)는 거절하지 않는다. JDBC 드라이버가 `?`로 바꿔 저장한다.
- DB 오류는 예외로 올라간다. 그 앞 줄까지는 저장돼 있다. 공격자가 쓴 값으로는 DB 오류가 나지 않게 위의 처리를 둔다.
- `occurred_at`은 마이크로초까지만 남는다(PostgreSQL `timestamptz`).

## 공격자가 쓴 값

- `path`, `query`, `test_id`, `matched_data`의 `text`는 요청을 보낸 쪽이 쓴 문자열이다. 이 모듈은 이 값을 해석하지 않고 정해진 열에 넣는다. 토큰만 풀어 계정 번호의 해시로 바꾼다. 원문을 남기지 않으려는 것이다. `matched_data`만 "필드 대응"에 적은 대로 바뀐 글자를 되돌리고, 조각을 잇고, 자른다.
- `matched_data`는 막은 규칙과 걸리기만 한 규칙의 값을 모두 넣는다. `matched_rules`와 나눠, 규칙만 읽는 쪽(재검증, 바꿀 규칙 정하기)이 요청 값을 받지 않게 했다. V10 전에 저장한 이벤트는 비어 있다.
- Coraza의 `matched_data`에는 걸린 조각만이 아니라 그 조각이 든 인자의 값도 이어서 들어간다. Coraza가 문구 전체를 280바이트에서 자른다. 비밀번호나 토큰 칸의 값이 규칙에 걸리면 그 값도 저장된다. 지금은 실습 앱에 보낸 시험 요청만 다뤄 가리지 않는다. 실제 사용자의 요청을 받게 되면 가리는 방법을 먼저 정한다.
- 거절 로그(WARN)에는 형식, 줄 번호, 정해진 이유 문구만 남긴다. 로그 값과 JSON 파서의 오류 메시지는 넣지 않는다.
- 모델에 주는 요청 값은 경로, 쿼리, `matched_data`까지다(근거 4-6절). 사건의 [근거](waf-incident.md)에 이 값들이 들어간다. LLM에 넘길 때의 처리는 분석 단계에서 정한다. 로그에 심긴 지시문이 잘못된 대응을 유도하는 위협은 허용 템플릿과 결정적 검증기가 막는다(근거 5-7절). 이 모듈은 그 일을 하지 않는다.

## 아직 하지 않은 것

- 보존 기간과 삭제. 근거로 붙은 이벤트는 지울 수 없다(외래 키).
- 다시 읽는 양 줄이기. 가짜 로그 서버로 초당 200건을 10분 보내면 유실은 없지만 수집이 이 PC에서 최대 103초, kind에서 최대 109초([측정](../../experiments/run-kind-log-flood/README.md)) 밀린다. 저장([IMP-002](../improvements/IMP-002-store-logs-in-batches.md))과 쉬는 시간([IMP-003](../improvements/IMP-003-keep-reading-when-behind.md))을 고친 뒤라, 이제는 다 읽은 뒤에 쉬는 1분과 매번 처음부터 다시 읽는 시간이 남았다. 뒤의 것은 폭주가 이어질수록 는다([측정](../../experiments/run-log-flood-local/README.md#이제-무엇에-막히는가)).
