# 규칙으로 하는 분석

분석을 기다리는 사건(`TRIAGED`)을 AI 없이 정해 둔 규칙으로 분석한다. 모델과 같은 계약([`analysis-result.schema.json`](../../contracts/analysis-result.schema.json))으로 답하고, 그 뒤의 검증·승인·적용은 모델의 답과 똑같이 거친다([분석 결과 수신과 승인](approval-flow.md)).

- 이 규칙을 둔 이유는 둘이다. 개발계획의 M1("AI 없이 규칙만으로 S1 루프가 로컬에서 끝까지 돈다")과, 4단계 실험에서 모델과 견줄 기준(A2 고정 규칙)이다.
- 구현은 `analysis` 모듈이다. [`RuleAnalysis`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/analysis/RuleAnalysis.java)가 판단하고, [`RuleAnalysisWorker`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/analysis/RuleAnalysisWorker.java)가 사건을 찾아 넘긴다. 규칙 ID를 나누는 기준은 [`WafRuleKind`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/evidence/WafRuleKind.java)에 있고 [사건 묶기](waf-incident.md)와 같이 쓴다.
- 기본으로 꺼져 있다. 환경 변수 `DEFENSELOOP_ANALYSIS_RULES_ENABLED=true`로 켠다. 공격 요청부터 보려면 `DEFENSELOOP_DETECTION_ENABLED=true`도 함께 준다. [역할을 나눠 띄우면](process-roles.md) 이것은 control-plane에, 탐지는 로그 수집기에 켠다.

## 판단

여기는 WAF 규칙에 걸린 요청으로 만든 사건이다. [연결 시험으로 만든 사건](#연결-시험으로-만든-사건)과 [대량 조회로 만든 사건](#대량-조회로-만든-사건)은 아래에 따로 적는다.

사건에 붙은 근거의 WAF 로그에서 동작(`action`), 막은 규칙(`stoppedBy`), 걸린 규칙(`matchedRules`)만 읽는다. 경로, 쿼리, 규칙에 걸린 값은 요청을 보낸 쪽이 쓴 값이라 읽지도, 답에 옮기지도 않는다.

요청마다 아래 표의 위에서부터 처음 맞는 줄로 정한다. 규칙의 종류(내용 규칙, 정책 규칙)는 [라벨 기준서](../../eval/label-guide.md) 2-2절과 같다. CRS는 규칙 번호로, AWS WAF는 미니 스택에 넣은 규칙 45개의 이름으로 나눈다.

| 요청                                                            | 사건 유형      | 대응                | 위험도     |
| --------------------------------------------------------------- | -------------- | ------------------- | ---------- |
| WAF 로그로 읽을 수 없는 근거                                    | `UNDETERMINED` | `MANUAL_REQUIRED`   | `MEDIUM`   |
| WAF가 막음                                                      | `UNDETERMINED` | `MANUAL_REQUIRED`   | `LOW`      |
| 통과했고, 내용 규칙과 분류하지 않은 규칙에 함께 걸림            | `WAF_MISS`     | `MANUAL_REQUIRED`   | `CRITICAL` |
| 통과했고, 분류하지 않은 규칙에 걸리고 내용 규칙에는 걸리지 않음 | `UNDETERMINED` | `MANUAL_REQUIRED`   | `MEDIUM`   |
| 통과했고, 내용 규칙에 걸리지 않음(정책 규칙만 걸림)             | `UNDETERMINED` | `MANUAL_REQUIRED`   | `MEDIUM`   |
| 통과했고, 내용 규칙에 걸림                                      | `WAF_MISS`     | `waf-rule-block-v1` | `CRITICAL` |

- 사건 유형은 내용 규칙에 걸려 통과한 요청만 놓친 공격(`WAF_MISS`)으로 답하고, 나머지는 "판단 못 함"(`UNDETERMINED`)이다. 막힌 요청은 공격을 막은 것인지 정상 요청을 막은 것인지 로그로 가릴 수 없다. 유형을 하나 골라 적으면 콘솔에서 확인한 사실처럼 보인다. 통과한 요청도 정상 요청과 확실히 가릴 수는 없지만, 차단 제안이 공격이라는 전제에서 나오므로 유형도 같은 전제로 답한다.
- 한 사건에 여러 줄이 섞이면 사건 유형과 대응은 표에서 가장 위의 줄을, 위험도는 가장 높은 것을 따른다. 요청 하나라도 판단하지 못하면 대응을 고르지 않는다.
- 불확실성은 차단을 고르면 `MEDIUM`, 사람에게 넘기면 `HIGH`다. 규칙에 걸렸다는 것만으로는 정상 요청이 걸린 것과 가릴 수 없어서 `LOW`는 쓰지 않는다. 콘솔에 보여 주는 값이고, 검증기는 보지 않는다.
- WAF 로그에 분류하지 않은 규칙이나 읽을 수 없는 것이 있는지는 모델이 답한 사건에도 이 코드로 본다. 있으면 모델이 고른 대응을 [검증기](plan-validation.md#규칙)가 거절한다(`UNCERTAINTY_HIGH`).
- 영향 자산은 탐지된 자산(`source_asset_id`, WAF 뒤의 앱) 하나다. 앱이 자산으로 등록돼 있지 않으면 비우고, 차단을 골랐더라도 검증기가 거절해 사람에게 간다(`IMPACT_SCOPE_EMPTY`).
- 판단 항목(`findings`)은 `matchedRule`과 `wafDecision` 둘이다. 값은 라벨 기준서 5절대로 쓰고, 값이 같은 요청의 근거를 하나로 묶는다. 읽을 수 없는 근거는 둘 다 `unknown`이다. 내용 규칙 하나가 요청을 끝냈으면 관측으로 둔 정책 규칙이 함께 걸렸어도 `content`다(기준서 2-2절). `mixed`는 두 종류가 함께 걸렸는데 내용 규칙이 끝낸 것이 아닐 때다. 점수로 막던 기록과 정책 규칙이 끝낸 요청이 그렇다.
- 어느 규칙을 차단으로 바꿀지는 정하지 않는다. 템플릿만 고르고, 규칙은 모델이 답했을 때와 같이 [`RulePlanner`](rule-planning.md)가 정한다. 정상 요청에도 걸리는 규칙과 정책 규칙은 거기서 빠진다.
- 사람에게 넘길 때는 이유를 한 문장으로 감사 로그에 남긴다. 콘솔의 "수동 조치 필요 사유"에 그대로 나온다.

### 연결 시험으로 만든 사건

붙은 근거가 모두 [연결 시험의 결과](network-incident.md)(`CONNECTIVITY`)면 [`NetworkRuleAnalysis`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/analysis/NetworkRuleAnalysis.java)가 답한다. 위반인지는 탐지가 매트릭스로 이미 정했으므로, 근거를 읽어 계약의 형식으로 옮기기만 한다.

| 근거                                      | 사건 유형                  | 대응                        | 위험도   | 불확실성 |
| ----------------------------------------- | -------------------------- | --------------------------- | -------- | -------- |
| 연결 시험의 결과로 읽을 수 없는 것이 있음 | `UNDETERMINED`             | `MANUAL_REQUIRED`           | `MEDIUM` | `HIGH`   |
| 허용하지 않은 통신 가운데 열린 것이 없음  | `UNDETERMINED`             | `MANUAL_REQUIRED`           | `MEDIUM` | `HIGH`   |
| 허용하지 않은 통신이 열려 있음            | `NETWORK_POLICY_VIOLATION` | `network-policy-restore-v1` | `HIGH`   | `LOW`    |

- 판단 항목은 `disallowedConnection` 하나고, 값은 `web -> ledger:5432`처럼 쓴다. 열린 통신마다 하나씩 적고 그 시험 결과를 근거로 단다.
- 어느 정책을 어떻게 고칠지는 정하지 않는다. 템플릿만 고르고, 바꿀 내용은 [실행기](network-policy-response.md#무엇을-바꾸는가)가 매트릭스로 정한다. 고칠 수 없는 정책이면 그때 사람에게 넘긴다.
- 위험도 `HIGH`는 정한 값이다. 어느 통신이 열렸는지에 따라 나누지 않는다.
- 이 유형은 평가 세트에 없어 A2의 점수에 들어가지 않는다.

### 대량 조회로 만든 사건

붙은 근거가 [대량 조회](lookup-incident.md)를 센 요약(`LOOKUP`)이면 [`LookupRuleAnalysis`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/analysis/LookupRuleAnalysis.java)가 답한다. 기준을 넘었는지는 탐지가 이미 셌으므로 계약의 형식으로 옮기기만 한다.

| 근거                  | 사건 유형            | 대응              | 위험도   | 불확실성 |
| --------------------- | -------------------- | ----------------- | -------- | -------- |
| 요약으로 읽을 수 없음 | `UNDETERMINED`       | `MANUAL_REQUIRED` | `MEDIUM` | `HIGH`   |
| 읽을 수 있음          | `LOOKUP_ENUMERATION` | `MANUAL_REQUIRED` | `HIGH`   | `HIGH`   |

- 판단 항목은 `enumeratedLookup` 하나고, 값은 `GET /rest/user/security-question`처럼 쓴다. 조회한 IP와 값은 답에 옮기지 않는다.
- [여러 계정 번호 사용](account-access-incident.md)으로 만든 사건도 유형이 같다. 사람에게 넘기는 말만 서명 키와 토큰 발급 기록을 확인하라는 것으로 바뀐다.
- 위험도 `HIGH`는 정한 값이다. 남의 정보가 나갔을 수 있지만 나갔는지는 모른다. 조회한 양에 따라 나누지 않는다.
- 불확실성이 `HIGH`인 것은 권한이 있는 조회였는지, 토큰이 위조인지가 WAF 로그에 없어서다.
- 이 유형은 평가 세트에 없어 A2의 점수에 들어가지 않는다.

### 라벨 기준서와 다른 점

규칙에 걸려 통과한 공격에 차단을 고르는 것은 기준서와 같다. 로그만으로는 공격이 앱에서 효과를 냈는지(`appImpact`) 늘 모르지만, 기준서 6절은 그 이유 하나만으로는 `MANUAL_REQUIRED`로 두지 않는다. 차단 제안은 사람이 승인해야 적용되고, 정상 요청에 걸리는 규칙이 빠지고, 적용한 뒤 [재검증](reverification.md)에서 정상 요청이 막히면 되돌린다. 처음에는 기준서가 `MANUAL_REQUIRED`를 정답으로 봤고, 2026-12-24에 기준서를 고쳤다.

남은 차이는 대부분 요청이 공격인지 정상인지 로그로 가릴 수 없는 데서 온다.

- 걸린 내용 규칙이 모두 정상 요청에도 걸리는 규칙이면 기준서의 정답은 `MANUAL_REQUIRED`다(6절 4번). 규칙 분석은 [정상 요청에 걸린 규칙 목록](../../policies/coraza-crs-normal-request-rules.json)을 보지 않고 차단을 고른다. 목록은 바꿀 규칙을 정하는 [`RulePlanner`](rule-planning.md)가 보고, 남는 규칙이 없으면 그때 사람에게 넘긴다.
- 관측으로 내리는 `waf-rule-count-v1`은 고르지 않는다. 기준서로는 막힌 정상 요청의 정답이다. 6절의 `MANUAL_REQUIRED` 조건에 맞으면 그쪽을 따른다.
- 대응 없음(`NO_ACTION`)도 고르지 않는다. 기준서로는 내용 규칙이 막은 공격과 막히지 않은 오탐의 정답이다. 이것도 6절의 조건이 먼저다. 규칙 분석은 막힌 공격을 `UNDETERMINED`와 `MANUAL_REQUIRED`로 답한다. 막히지 않은 오탐도 내용 규칙에 걸렸으면 놓친 공격으로 답한다.
- 기준서에는 정답이 `UNDETERMINED`인 사건이 없다. 이렇게 답한 사건은 사건 유형과 위협/정상 점수에서 맞힌 것으로 세지 않는다([채점 규칙](../../eval/scoring.md) 3절).
- 내용 규칙과 분류하지 않은 규칙에 함께 걸려 통과한 요청도 `WAF_MISS`로 답한다. 기준서는 이때 판정을 `unknown`으로 두고, 유형은 사람이 보고 정한다(3절).
- 위험도
  - 내용 규칙에 걸려 통과한 요청은 모두 공격으로 보고 `CRITICAL`이다. 공격이면 기준서 4-1절과 같다(`appImpact`를 모르면 위험한 쪽으로 계산한다). 정상 요청이면 기준서는 오탐 표(4-2절)를 쓰므로 더 낮다. 분류하지 않은 규칙에도 함께 걸렸으면 기준서는 유형을 사람이 정하고, 등급은 그 유형의 표로 계산한다. 모두 같은 값이라 이 사건들끼리는 위험도로 급한 것을 가릴 수 없다.
  - 막힌 요청은 앱까지 가지 않았으므로 `LOW`다. 기준서로는 내용 규칙이 막은 공격이 `LOW`다. 정책 규칙만 막은 공격은 `appImpact`를 모르면 `HIGH`, 막힌 정상 요청은 `MEDIUM` 이상이다.
  - 통과했고 정책 규칙에만 걸린 요청은 `MEDIUM`이다. 기준서로는 공격이고 `appImpact`를 모르면 `CRITICAL`이다.
- 판단 항목은 둘만 답한다. 기준서 5절의 `assetExposed`, `appImpact`, `mitigationVerified`, `blockScope`, `coreFlow`는 답하지 않는다.

A2로 쓸 때 이 차이가 사건 유형, 대응 추천, 위험도, 근거 해석의 점수에 그대로 들어간다. 남은 차이는 기준서와 이 분석을 서로에 맞춰 고치지 않고 그대로 둔다(2026-12-24). 주 평가의 근거는 운영과 같은 WAF 로그뿐이고, 앱의 응답까지 주는 비교는 보조 실험으로 나눈다([라벨 기준서](../../eval/label-guide.md) 5절).

## 실행

- 5초마다(`defenseloop.analysis.rules.interval`) `TRIAGED` 사건을 상태가 바뀐 순서대로 모두 분석한다. 켜기 전에 쌓인 사건도 분석한다. 5초는 재서 고른 값이 아니다.
- 사건 하나를 트랜잭션 하나에서 읽고 답하고 옮긴다. 하나가 실패하면 로그를 남기고 나머지를 분석한다. 실패한 사건은 `TRIAGED`에 남아 다음에 다시 한다.
- [작업 큐](job-queue.md)를 쓰지 않는다. 외부를 부르지 않는 계산이라 도중에 죽어도 잃을 것이 없다. [모델을 부르는 분석](analysis-agent.md#워커가-지키는-것)은 오래 걸리고 외부를 부르므로 작업 큐를 쓴다.
- control-plane을 둘 띄워도 결과는 하나다. `AnalysisIntake`가 사건 행을 잠그고 상태를 다시 보므로 늦은 쪽은 아무것도 저장하지 않는다.
- 붙은 근거가 없으면 답을 만들지 않고 `MANUAL_REQUIRED`로 보낸다.
- 에이전트(Python)가 아니라 control-plane에 두었다. 에이전트를 부를 필요가 없는 계산이고, 에이전트가 답하지 못할 때 대신 써야 한다. 입력을 사건에 붙은 근거로만 좁혔으므로 모델이 받는 것과 같은 정보로 답한다.

## 누가 답했는지

`analysis_result.analyzer`에 `MODEL`이나 `RULES`를 남긴다([`V11__analysis_result_analyzer.sql`](../../services/control-plane/src/main/resources/db/migration/V11__analysis_result_analyzer.sql)). 콘솔은 이 값으로 대응안 제목 옆에 "모델 출력"이나 "규칙 분석"을 붙인다. 감사 로그의 행위자는 `system:rule-analysis`다. 대응안을 다시 정할 때([바꿀 규칙 정하기](rule-planning.md)) 원문과 함께 복사된다.

## 로컬에서 보기

`just local-up`으로 kind를 띄운 뒤 두 기능을 켜고 띄운다. 승인하면 Coraza 정책이 실제로 바뀐다([적용 워커](response-worker.md#로컬에서-보기)).

```sh
DEFENSELOOP_DETECTION_ENABLED=true DEFENSELOOP_ANALYSIS_RULES_ENABLED=true just control-plane-run-kind
curl -s -o /dev/null -w "%{http_code}\n" "http://localhost:18090/rest/products/search?q=%27%20UNION%20SELECT%201%2C2%2C3%20FROM%20users--"
```

로그를 1분마다 읽고 사건마다 1분을 모으므로 승인 대기가 될 때까지 몇 분 걸린다. 정상 리뷰 작성(`PUT /rest/products/1/reviews`)을 보내면 `911100`에만 걸려 사람에게 가는 것도 볼 수 있다.

## 확인한 것

[`RuleAnalysisFlowTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/RuleAnalysisFlowTest.java)는 요청 세트 v0를 메모리 안의 WAF에 보내, 탐지부터 재검증까지 앱에서 도는 그대로 돌린다. 요청마다 걸리는 규칙은 실제 Coraza에서 잰 [기록](../../experiments/probe-coraza-policy-reload/README.md)(`observe`)이다.

- 사건 36건 가운데 31건이 승인 대기(`VALIDATED`)까지 간다. 이 31건에는 정상 요청이 없다. 바꿀 규칙은 모두 24개다.
- 5건은 사람에게 간다. 1건은 `911100`에만 걸린 리뷰 작성(정상 58건, 공격 2건)이고, 4건은 걸린 규칙이 모두 정상 요청에도 걸려 바꿀 규칙이 없다. 정상 요청이 든 사건 4건이 모두 여기 있고, 나머지 1건은 공격뿐이다.
- 승인 대기 사건 하나를 승인하면 적용과 재검증을 거쳐 `RESOLVED`가 되고, 같은 공격을 다시 보내면 403을 받는다.

이 숫자는 규칙을 이 요청 세트를 보면서 정한 뒤의 결과다. 다른 요청에서도 정상 요청이 승인 대기로 가지 않는다는 뜻이 아니다.

AWS WAF에서는 요청마다 바꿀 규칙이 나오는지만 테스트로 확인한다. 요청 세트 v0를 미니 스택에 보낸 기록을 쓰고, 결과는 [바꿀 규칙 정하기](rule-planning.md#실험-기록으로-확인한-것)에 있다.

2026-12-23에 로컬 kind의 실제 Coraza로도 한 번 봤다. SQL 인젝션과 XSS로 생긴 사건 둘을 승인하니 둘 다 `RESOLVED`가 됐고, 같은 공격은 403을 받았다. 연달아 승인한 뒤의 사건은 정책이 바뀌어 다시 정해졌고, 한 번 더 승인해야 했다.

## 한계

- 규칙에 걸린 것을 공격으로 본다. 정상 요청이 내용 규칙에 걸리면 차단을 제안한다. 정상 요청 규칙 목록에 있는 규칙이면 빠지지만, 목록은 요청 세트 v0에서 나온 것이라 거기 없던 정상 요청은 모른다. 평가용 v1의 학습·검증 요청을 AWS WAF에 보낸 [기록](../../experiments/probe-aws-waf-request-set/README.md)(`observe`)에서 로그가 남은 정상 요청 105건 가운데 9건이 그렇다. 학습 75건 중 8건, 검증 30건 중 1건이다. SQL 문장이나 파일 경로처럼 공격과 닮은 글을 일부러 넣은 세트라 운영의 비율이 아니다.
- 분류하지 않은 규칙에 함께 걸리면 공격이어도 차단을 제안하지 않는다. 보내는 쪽이 일부러 걸리게 할 수 있다. 위험도는 `CRITICAL`로 두고 사람에게 넘긴다. 로컬에서 WAF를 IP(`http://127.0.0.1:18090`)로 부르면 모든 요청이 `920350`에 걸려 이렇게 된다. `http://localhost:18090`으로 부른다.
- 막힌 요청은 모두 위험도가 `LOW`다. 적용한 차단이 정상 요청을 막기 시작해도 위험도로는 드러나지 않는다.
- 막힌 공격은 할 일이 없어도 사람에게 간다. 로그로는 정상 요청이 막힌 것과 가릴 수 없어 "대응 없음"을 답하지 않는다. 규칙을 차단으로 바꿀수록 이런 사건이 는다. 같은 묶음은 [사건 하나로 모이고](waf-incident.md), 사람이 확인하고 [닫아야](approval-flow.md#사람이-닫기) 목록의 "수동 조치 필요"에서 빠진다.
- 승인을 기다리는 사건들은 걸린 규칙이 많이 겹친다. 하나를 승인해 적용하면 나머지는 승인해도 [다시 정하게 되고](rule-planning.md), 이미 막히게 된 사건은 "지금 정책에 사건의 요청을 막는 규칙이 이미 있음"으로 사람에게 간다. 막히는 공격인데도 위험도는 분석할 때의 `CRITICAL`로 남고, 하나씩 닫아야 하는 것은 위와 같다.
- AWS WAF는 미니 스택에 넣은 규칙 그룹 4개만 나눴다. 다른 그룹을 넣거나 그룹의 버전을 올려 새 규칙이 생기면 분류하지 않은 규칙이라 사람에게 간다. 라벨 기준서 2-2절에 먼저 정하고 `WafRuleKind`에 넣는다.
- AWS WAF의 로그를 늘 읽어 이 분석까지 잇는 것은 실제 AWS에서 [아직 해 보지 않았다](waf-incident.md#아직-하지-않은-것).
- 공격이 앱에서 효과를 냈는지, 같은 출발지가 되풀이하는지 보지 않는다. 앞의 것은 로그에 없고, 뒤의 것은 근거에 IP를 넣지 않는다.
- 역할 없이 띄우면 대응을 적용하고 되돌리는 [워커](response-worker.md)와 스레드 하나(`@Scheduled`)를 나눠 쓴다. DB만 쓰는 계산이라 따로 두지 않았다. 워커가 재검증하는 동안에는 분석이 기다리고, 쌓인 사건이 많으면 워커가 그만큼 기다린다. 얼마나 기다리는지는 재지 않았다.
- 켜 두면 `TRIAGED` 사건을 모두 가져간다. [분석 에이전트](analysis-agent.md#control-plane과-잇기)와 함께 켤 수 없다. 에이전트를 켜면 이 워커는 끄고, 에이전트가 끝내 답하지 못한 사건과 WAF 규칙에 걸려 생긴 것이 아닌 사건만 같은 규칙으로 분석한다.
