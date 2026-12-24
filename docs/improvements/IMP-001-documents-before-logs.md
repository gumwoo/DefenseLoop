# IMP-001 · 검색한 문서를 로그 앞으로 옮겨 놓치던 공격을 줄임

- 날짜: 2026-12-24
- 관련: [#55](https://github.com/gumwoo/DefenseLoop/pull/55), [원인 실험](../../experiments/probe-agent-documents/README.md), [검증 분할 측정](../../experiments/run-agent-v1-local/README.md#문서를-로그-앞에-두고-다시-재기), [분석 에이전트](../design/analysis-agent.md)
- 원자료: `experiments/run-agent-v1-local/results/validation-rag/` → `experiments/run-agent-v1-local/results/validation-rag-documents-first/`

## 상황

분석 에이전트는 사건의 WAF 로그에 규칙과 앱 기능을 설명한 문서 8개를 더해 모델에게 묻는다. 답을 낫게 하려고 넣은 문서인데, 로컬 모델로 재 보니 문서를 준 쪽이 더 나빴다. WAF가 통과시킨 공격을 이미 막은 것으로 읽고 `NO_ACTION`을 골랐다. 놓친 공격에 아무 대응도 하지 않는 답이라 가장 위험한 쪽으로 틀린 것이다.

## 문제와 측정 조건

문서를 함께 주면 통과한 공격에 필요한 대응을 고르지 못한다.

- 조건: Qwen3-4B(Q4_K_M), Ollama 0.40.25, 문맥 8192토큰, `temperature` 0, `seed` 7, GTX 1660 SUPER 6GB. 검증 분할 88건을 한 번씩 물었다. 전후의 지시문, 검색한 문서, 모델 설정은 같다.
- 채점은 [`eval/score.py`](../../eval/score.py), 전후 비교는 그룹 단위로 다시 뽑는 [`eval/compare.py`](../../eval/compare.py)로 했다. 판정 기준은 재기 전에 커밋했다.

## 원인 확인

순서, 길이, 내용 가운데 무엇이 원인인지 학습 분할 60건에 조건을 바꿔 물었다. 통과한 공격 36건의 답이다.

| 조건                                | 대응을 맞힘                                                                                                                                | `NO_ACTION`으로 놓침                                                                                                          |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| 문서 없음                           | 23건<!-- src: ../../experiments/probe-agent-documents/results/summary.json :: conditions["none"].rightTemplate["WAF_MISS/passed"] -->      | 8건<!-- src: ../../experiments/probe-agent-documents/results/summary.json :: conditions["none"].missedPassedAttacks -->       |
| 문서를 로그 뒤에                    | 16건<!-- src: ../../experiments/probe-agent-documents/results/summary.json :: conditions["after"].rightTemplate["WAF_MISS/passed"] -->     | 15건<!-- src: ../../experiments/probe-agent-documents/results/summary.json :: conditions["after"].missedPassedAttacks -->     |
| 같은 문서를 로그 앞에               | 31건<!-- src: ../../experiments/probe-agent-documents/results/summary.json :: conditions["before"].rightTemplate["WAF_MISS/passed"] -->    | 0건<!-- src: ../../experiments/probe-agent-documents/results/summary.json :: conditions["before"].missedPassedAttacks -->     |
| 같은 길이의 상관없는 글을 로그 뒤에 | 14건<!-- src: ../../experiments/probe-agent-documents/results/summary.json :: conditions["unrelated"].rightTemplate["WAF_MISS/passed"] --> | 18건<!-- src: ../../experiments/probe-agent-documents/results/summary.json :: conditions["unrelated"].missedPassedAttacks --> |

- 같은 글을 앞으로 옮기기만 해도 놓치지 않았다. 원인은 순서다.
- 상관없는 글도 뒤에 두면 비슷하게 나빠졌다. 문서의 내용 때문이라는 근거는 없다.
- 같은 서버에서 `문서를 로그 뒤에`를 다시 물으니 60건의 답이 모두 같았다.
- 왜 뒤에 있는 글이 앞의 로그를 잘못 읽게 하는지는 확인하지 않았다.

## 조치

문서를 로그 앞에 둔다(`with_documents`). 원인 실험에서 효과를 본 방법이고, 지시문과 검색은 그대로 둘 수 있다. 근거의 순서가 바뀌면 `prompt_version()`도 바뀌게 해, 순서가 다른 점수를 같은 프롬프트로 잘못 견주지 않게 했다.

## 재측정 결과

서버를 새로 띄우면 답이 조금 달라져서, 바꾸기 전 것도 새 순서와 같은 서버에서 다시 쟀다.

| 지표                                 | 전(처음 잰 것)                                                                                                                                        | 전(다시 잰 것)                                                                                                                                              | 후                                                                                                                                                                    |
| ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 대응을 맞힌 사건(88건)               | 34건<!-- src: ../../experiments/run-agent-v1-local/results/validation-rag/score.md :: /템플릿 정확도 \| [\d.]+% \((\d+)\/88/ -->                      | 36건<!-- src: ../../experiments/run-agent-v1-local/results/validation-rag-again/score.md :: /템플릿 정확도 \| [\d.]+% \((\d+)\/88/ -->                      | 51건<!-- src: ../../experiments/run-agent-v1-local/results/validation-rag-documents-first/score.md :: /템플릿 정확도 \| [\d.]+% \((\d+)\/88/ -->                      |
| 필요한 대응을 놓친 사건(44건)        | 34건<!-- src: ../../experiments/run-agent-v1-local/results/validation-rag/score.md :: /대응 누락 \| [\d.]+% \((\d+)\/44/ -->                          | 29건<!-- src: ../../experiments/run-agent-v1-local/results/validation-rag-again/score.md :: /대응 누락 \| [\d.]+% \((\d+)\/44/ -->                          | 14건<!-- src: ../../experiments/run-agent-v1-local/results/validation-rag-documents-first/score.md :: /대응 누락 \| [\d.]+% \((\d+)\/44/ -->                          |
| 통과한 공격에서 맞힌 대응(30건)      | 4건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag"].templateIdByKind["WAF_MISS/passed"].templateRight -->             | 6건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag-again"].templateIdByKind["WAF_MISS/passed"].templateRight -->             | 25건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag-documents-first"].templateIdByKind["WAF_MISS/passed"].templateRight -->            |
| 막은 공격에서 맞힌 대응(29건)        | 27건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag"].templateIdByKind["WEB_ATTACK_BLOCKED/blocked"].templateRight --> | 28건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag-again"].templateIdByKind["WEB_ATTACK_BLOCKED/blocked"].templateRight --> | 26건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag-documents-first"].templateIdByKind["WEB_ATTACK_BLOCKED/blocked"].templateRight --> |
| 통과한 정상 요청에서 맞힌 대응(16건) | 3건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag"].templateIdByKind["WAF_FALSE_POSITIVE/passed"].templateRight -->   | 2건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag-again"].templateIdByKind["WAF_FALSE_POSITIVE/passed"].templateRight -->   | 0건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag-documents-first"].templateIdByKind["WAF_FALSE_POSITIVE/passed"].templateRight -->   |
| 막힌 정상 요청에서 맞힌 대응(13건)   | 0건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag"].templateIdByKind["WAF_FALSE_POSITIVE/blocked"].templateRight -->  | 0건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag-again"].templateIdByKind["WAF_FALSE_POSITIVE/blocked"].templateRight -->  | 0건<!-- src: ../../experiments/run-agent-v1-local/results/breakdown.json :: ["rag-documents-first"].templateIdByKind["WAF_FALSE_POSITIVE/blocked"].templateRight -->  |
| `wafDecision`을 맞힌 사건(88건)      | 61건<!-- src: ../../experiments/run-agent-v1-local/results/validation-rag/score.md :: /`wafDecision` \| [\d.]+% \((\d+)\/88/ -->                      | 66건<!-- src: ../../experiments/run-agent-v1-local/results/validation-rag-again/score.md :: /`wafDecision` \| [\d.]+% \((\d+)\/88/ -->                      | 79건<!-- src: ../../experiments/run-agent-v1-local/results/validation-rag-documents-first/score.md :: /`wafDecision` \| [\d.]+% \((\d+)\/88/ -->                      |

- 처음 잰 것과 견주면 템플릿 정확도가 19.3%p<!-- src: ../../experiments/run-agent-v1-local/results/compare-order.md :: /템플릿 정확도 \| [\d.]+ \| [\d.]+ \| \+([\d.]+)/ *100 --> 높고 95% 구간은 3.4%p<!-- src: ../../experiments/run-agent-v1-local/results/compare-order.md :: /템플릿 정확도 [^\[]*\[\+([\d.]+)/ *100 -->에서 34.3%p<!-- src: ../../experiments/run-agent-v1-local/results/compare-order.md :: /템플릿 정확도 [^\[]*\[\+[\d.]+, \+([\d.]+)/ *100 -->다. "개선"이고 채택을 막는 지표가 없다.
- 다시 잰 것과 견줘도 템플릿 정확도는 "개선"이다. "대응을 놓치지 않은 비율"은 처음 잰 것과는 "개선"이지만 다시 잰 것과는 "차이를 확인하지 못함"이다.

## 한계와 다음

- **모델이 공격과 정상을 가리게 된 것은 아니다.** 통과 여부를 더 제대로 읽게 된 것이다. 정상 요청 29건의 사건 유형은 전에도 후에도 하나도 맞히지 못했다. 통과했으면 차단, 막혔으면 `NO_ACTION`만 골라도 53건이 맞는다(정답에서 계산한 값).
- **나빠진 곳이 있다.** 처음 잰 것에서 맞던 통과한 정상 요청 3건과 막은 공격 2건이 틀렸다. 정상 요청 3건은 전에도 정상이라고 본 것이 아니라, 막은 공격으로 잘못 읽고 `NO_ACTION`을 골라 맞은 것이다.
- **검색을 켜는 것이 끄는 것보다 낫다고는 할 수 없다.** 문서 없이 물은 것은 47건<!-- src: ../../experiments/run-agent-v1-local/results/validation-no-rag/score.md :: /템플릿 정확도 \| [\d.]+% \((\d+)\/88/ -->이고, 차이가 오차 안이다.
- 새 순서는 한 번만 쟀다. 그룹이 10개뿐이라 구간이 넓다.
- 로컬의 4비트 모델 하나에서 본 것이다. 모델을 바꾸거나 vLLM으로 옮기면 순서를 다시 견준다.
