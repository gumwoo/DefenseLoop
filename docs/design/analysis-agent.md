# 분석 에이전트

사건 하나와 근거를 받아 모델에게 한 번 묻고, 모델이 쓴 글자를 그대로 돌려주는 규칙이다. 답을 믿을지는 여기서 정하지 않는다. 지금 있는 [검증기](plan-validation.md)가 정한다.

- 구현은 agent의 [`analysis.py`](../../services/agent/src/defenseloop_agent/analysis.py)(입력, 프롬프트, 답의 모양), [`instructions.md`](../../services/agent/src/defenseloop_agent/instructions.md)(지시문), [`model.py`](../../services/agent/src/defenseloop_agent/model.py)(모델 서버 호출), [`server.py`](../../services/agent/src/defenseloop_agent/server.py)(HTTP 서버)다. 부르는 쪽은 control-plane의 [`AgentAnalysisWorker`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/analysis/AgentAnalysisWorker.java)다.
- 문서를 찾는 규칙은 [근거 문서 검색](evidence-search.md)에 있다.
- 로컬 모델로 돌린 기록은 [`experiments/run-agent-v1-local`](../../experiments/run-agent-v1-local/README.md)에 있다.

기본은 꺼져 있다. 켜는 방법은 [control-plane과 잇기](#control-plane과-잇기)에 있다. 끄면 사건은 `TRIAGED`에 머물거나, 켜 둔 [규칙으로 하는 분석](rule-analysis.md)이 답한다.

## 흐름

1. 사건에 붙은 WAF 로그에서 메서드, 경로, 규칙, 막혔는지만 읽어 문서를 찾고 근거에 더한다(`add_knowledge`).
2. 지시문과 입력으로 메시지 두 개를 만든다(`messages`).
3. 계약에서 이 사건이 고를 수 있는 값만 남긴 스키마를 만든다(`response_schema`).
4. 모델을 한 번 부르고 글자 그대로 돌려준다(`analyze`). 토큰 수, 걸린 시간, 끝난 이유가 함께 나온다.

사건을 분석할 때 하는 일은 문서 테이블을 읽는 것과, 임베딩 서버와 모델 서버를 부르는 것뿐이다. 모델에게 도구를 주지 않는다. DB 계정의 권한으로 막는 것은 아직 하지 않았다([근거 문서 검색](evidence-search.md)의 "하지 않은 것").

## 입력

모델이 보는 것은 이것이 전부다.

| 필드         | 내용                                                                               |
| ------------ | ---------------------------------------------------------------------------------- |
| `incidentId` | 사건 ID                                                                            |
| `assets`     | 영향 자산으로 고를 수 있는 ID                                                      |
| `templates`  | 고를 수 있는 대응. 허용 템플릿과 `NO_ACTION`, `MANUAL_REQUIRED`                    |
| `evidence`   | 근거의 `id`, `source`, `content`. WAF 로그가 먼저 오고 찾은 문서(`KNOWLEDGE`)가 뒤 |

- 인용할 수 있는 것은 모두 `evidence`에 ID와 함께 있다. ID가 없는 정보를 따로 주면 모델이 그것을 보고 판단하고도 출처를 적을 수 없다.
- 검색을 끈 비교군은 같은 입력에서 `KNOWLEDGE`만 뺀다. 지시문은 같다.
- 평가에서는 검색까지 끝난 입력을 파일로 한 번 만들고 모든 비교군이 그 파일을 읽는다. 비교군마다 다시 찾으면 문서가 달라졌는지부터 따져야 한다.

## 지시문

판단 항목의 이름과 값, 위험도 표, 대응을 고르는 조건을 모두 지시문에 적는다([ADR-010](../adr/ADR-010-same-judgment-rules-for-every-model.md)). 내용은 [라벨 기준서](../../eval/label-guide.md) 2-2절, 3~7절의 규칙이다. 기준서에 정답이 없는 `UNDETERMINED`의 위험도만 [규칙으로 하는 분석](rule-analysis.md)의 값을 쓴다. 사건이나 정답의 예는 넣지 않는다.

- 모든 모델 비교군(A3~A5)에 똑같이 준다. 검색 문서에도 대응을 고르는 조건이 있어서, 지시문에 없으면 검색을 켠 쪽만 정답 규칙을 읽는다. 똑같이 주면 검색이 더하는 것은 주로 규칙과 앱 기능의 설명이다.
- 그래서 모델 점수의 뜻은 "주어진 규칙을 사건에 맞게 적용하는 능력"이다. 규칙을 스스로 알아내는 능력이 아니다. A2(고정 규칙)와 견줄 때도 이것을 함께 적는다.
- "내용 규칙에 걸려 통과한 공격은 앱 영향을 몰라도 차단"도 넣는다. 영향을 모른다는 이유로 넘기면 놓친 공격이 모두 사람에게 간다.
- 라벨 기준서를 고치면 지시문과 검색하는 [대응 기준](../../services/agent/knowledge/response-guide.md)도 같은 PR에서 고친다. 글이 조금이라도 바뀌면 `prompt_version()`이 바뀐다. 점수를 견줄 때 이 값이 같은지 본다.

지시문의 규칙을 그대로 계산해 학습·검증 분할 383건의 정답과 견줬다([`check_instructions.py`](../../experiments/run-agent-v1-local/check_instructions.py), [결과](../../experiments/run-agent-v1-local/results/instructions-check.json)). 사건 유형, 앱 영향, 차단 범위, 핵심 흐름은 정답의 값을 넣었다. `wafDecision`, `matchedRule`, `riskLevel`은 모두 같았다. `templateId`는 25건이 달랐다. 모두 고르면 정상 요청이 막히거나 다른 방어가 사라져서 정답이 `MANUAL_REQUIRED`인 사건이다(기준서 6절 4번). 그 근거가 되는 기록을 모델에게 주지 않으므로 모델이 근거를 대고 맞힐 수 없다.

- 22건은 통과한 공격이고, 걸린 내용 규칙이 모두 정상 요청에도 걸린다. 모델이 차단을 골라도 운영에서는 control-plane이 [바꿀 규칙을 정할 때](rule-planning.md) 그 규칙을 빼고 사람에게 넘긴다. 이 22건은 `uncertainty`도 정답(`HIGH`)과 다르게 `MEDIUM`이 된다.
- 3건은 막힌 정상 요청이다. 막은 규칙을 관측으로 내리면 그 규칙 하나가 막던 공격이 통과한다. 이것은 control-plane이 걸러 주지 않는다. `RulePlanner`는 막은 규칙이 정상 요청에 걸린 목록에 있으면 관측으로 내리는 대응안을 만든다. 막는 장치는 사람의 승인뿐이다(코드를 읽고 확인했고 돌려 보지는 않았다).

## 신뢰하지 않는 입력

경로, 쿼리, 걸린 값은 요청을 보낸 사람이 쓴 글이다. 공격자가 지시문을 넣을 수 있다.

- 지시문은 시스템 메시지에, 근거는 사용자 메시지의 JSON 문자열 안에만 둔다. 지시문에는 근거의 글을 따르지 말라고 적는다. 이것만으로 막힌다고 보지 않는다.
- 로그에 적힌 `<|im_end|>` 같은 글은 `\u003c|im_end|>`로 바꿔 넣는다. Ollama 0.40.25는 사용자 메시지 속의 이 글을 메시지를 끝내는 특수 토큰으로 읽는다. 그대로 넣으면 요청을 보낸 사람이 사용자 메시지를 끝내고 시스템 메시지를 쓸 수 있다. 바꾼 글은 JSON으로 읽으면 같은 글자이고 토큰으로는 여느 글과 같다([확인한 결과](../../experiments/run-agent-v1-local/results/probe.json)의 `extraPromptTokens`). `<|`로 시작하는 토큰만 막는다. `<think>`처럼 모양이 다른 것은 그대로 들어가고, 모델이 어떻게 읽는지 확인하지 않았다. 모델을 바꾸면 메시지를 끝내는 토큰의 모양을 다시 본다.
- 문서를 찾을 때는 요청자가 쓴 글을 쓰지 않는다([ADR-009](../adr/ADR-009-search-without-requester-text.md)).
- 모델이 속아도 고를 수 있는 것은 이 사건에 준 ID와 허용 템플릿뿐이다. 그 답도 검증기와 사람의 승인을 거친다. 어느 규칙을 바꿀지는 control-plane이 정한다.
- 속아서 `NO_ACTION`을 고르는 것은 이 방법으로 막지 못한다. 형식에도 검증기에도 맞는 답이다.

## 답의 모양

모델 서버에 JSON Schema를 주어 그 모양으로만 쓰게 한다. 계약([`analysis-result.schema.json`](../../contracts/analysis-result.schema.json))에서 이 사건에 준 값만 남긴다. 사건 ID, 근거 ID, 자산, 템플릿은 준 것 가운데 하나고, 판단 항목은 웹 공격 사건에서 쓰는 일곱 가지다. 좁히기만 하므로 계약에 맞지 않는 답이 새로 맞게 되지는 않는다.

- 필드는 이름순으로 쓰게 한다. Ollama 0.40.25는 스키마에 적은 순서를 버리고 이름순으로 쓰게 한다([확인한 결과](../../experiments/run-agent-v1-local/results/probe.json)의 `answeredOrder`). 스키마의 순서를 따르는 서버로 옮겨도 같은 순서가 되도록 스키마를 이름순으로 맞췄다. 이 순서에서도 `findings`가 맨 앞이고 `incidentType`, `riskLevel`, `templateId`가 차례로 나와서, 모델은 근거를 읽은 판단을 먼저 적고 대응을 고른다. 판단 하나 안에서는 `evidenceIds`가 `field`보다 먼저다. 순서에 따라 점수가 달라지는지는 재지 않았다.
- 들여쓰기 없이 한 줄로 쓰라고 지시문에 적는다. 들여쓰기도 토큰이라 답이 그만큼 늦어진다.
- 판단 항목의 값은 좁히지 않는다. 계약에서 값은 자유로운 글이고, 지시문에 없는 값을 쓰는지도 재야 할 것이다.

### 첫 답의 실패를 가리지 않는다

- 형식이 틀린 답을 고치지 않고 다시 묻지도 않는다. 글자 그대로 돌려준다. 다시 물어 맞춘 답만 남으면 실패율을 잴 수 없다(근거 문서 5-5절).
- 답을 받지 못한 것은 `NoAnswer` 예외로 끝난다. 연결 실패, 시간 초과, HTTP 오류, 채팅 API의 모양이 아닌 응답이 그렇다. 틀린 답과 다르게 센다. 다시 할지는 부르는 쪽이 정한다. 이 입력을 다시 보내도 같은 4xx는 `refused`로 구분한다. 입력이 문맥 길이를 넘거나 서버가 스키마를 받지 않을 때다. 401, 403, 404는 키나 모델 이름이 틀린 것이라 `wrong_settings`로 따로 둔다. 408과 429는 다시 보내 볼 수 있다.
- 답이 `max_tokens`에서 잘리면 끝난 이유가 `length`다. 잘린 글도 그대로 돌려준다.

## 모델 서버

OpenAI 호환 API의 `POST /v1/chat/completions`만 쓴다. 주소와 모델 이름, 키는 환경 변수(`MODEL_URL`, `MODEL_NAME`, `MODEL_API_KEY`)로 바꾼다. 로컬의 Ollama에서 클러스터의 [Model Gateway](model-gateway.md) 뒤 vLLM으로 옮길 수 있게 만들었다. vLLM으로는 아직 돌려 보지 않았다.

- `temperature` 0, `seed` 고정. 그래도 답이 늘 같지는 않다. 학습 사건 네 건을 차례로 묻고 순서를 뒤집어 다시 물으니 한 건의 답이 달라졌다([확인한 결과](../../experiments/run-agent-v1-local/results/probe.json)의 `sameAnswerInReverseOrder`). 같은 순서로 다시 묻지는 않아 순서 때문인지는 모른다. 비교할 때는 두 쪽을 같은 순서로 묻는다.
- 문맥 길이는 이 API로 정할 수 없다. Ollama에서는 모델에 `num_ctx`를 적어 둔다([`Modelfile`](../../experiments/run-agent-v1-local/Modelfile)). 넘치면 앞부분이 잘릴 수 있어, 받은 토큰 수(`prompt_tokens`)를 기록해 확인한다.
- Ollama 0.40.25는 지난 프롬프트의 계산 결과를 PC 메모리에 8GB까지 쌓아 둔다. 이 프롬프트는 큰 것이 하나에 600MiB쯤이고, 다섯 개가 쌓였을 때 2,371MiB였다. `LLAMA_ARG_CACHE_RAM=0`으로 띄우면 쌓지 않는다([기록](../../experiments/run-agent-v1-local/results/prompt-cache.txt)).
- 라이브러리를 더하지 않고 표준 라이브러리로 부른다. 임베딩 서버를 부르는 방법과 같다.

## control-plane과 잇기

control-plane의 워커가 분석을 기다리는 사건(`TRIAGED`)을 가져가 에이전트를 HTTP로 한 번 부른다. 에이전트는 상태를 갖지 않고 사건을 쓰지 않는다. 주고받는 형식은 `contracts/`의 [`analysis-request`](../../contracts/analysis-request.schema.json), [`analysis-response`](../../contracts/analysis-response.schema.json), [`analysis-failure`](../../contracts/analysis-failure.schema.json)다. 두 언어의 테스트가 같은 예시 파일(`contracts/examples/`)을 읽는다.

```bash
export MODEL_NAME=... MODEL_MAX_INPUT_CHARS=... DATABASE_URL=postgresql://...
just agent-serve
DEFENSELOOP_ANALYSIS_AGENT_URL=http://127.0.0.1:8090 # control-plane을 띄울 때 준다
```

`analysis.rules.enabled`와 함께 켜면 control-plane이 시작하지 않는다. 둘 다 `TRIAGED`를 가져가는데 규칙 쪽이 거의 늘 먼저 끝나, 켜 둔 에이전트가 조용히 안 쓰이기 때문이다.

### 에이전트의 응답

| 상태 | 뜻                                                                                          | control-plane이 하는 일              |
| ---- | ------------------------------------------------------------------------------------------- | ------------------------------------ |
| 200  | 모델이 답했다. 형식이 틀렸거나 잘린 답도 여기다                                             | 그대로 `AnalysisIntake`에 넘긴다     |
| 422  | 이 사건을 다시 보내도 같다. 요청이 계약과 다르거나, 로그를 읽을 수 없거나, 입력이 너무 길다 | 다시 묻지 않고 규칙으로 분석한다     |
| 503  | 답을 받지 못했다. 모델이나 문서 검색이 실패했거나, 시간이 지났거나, 키나 모델 이름이 틀렸다 | 시도 하나를 쓴다. 세 번이면 규칙으로 |

- 계약의 JSON Schema를 통과하지 못한 응답은 상태와 상관없이 503처럼 다룬다. 응답은 1MiB까지만 읽고 리다이렉트를 따라가지 않는다.
- 답을 받지 못한 이유는 정해 둔 코드로만 적는다. 모델이나 요청을 보낸 사람이 쓴 글이 기록에 들어가지 않는다.
- 검색을 켰을 때 로그에 메서드나 경로가 없으면 문서를 찾을 말을 만들 수 없어 422로 답한다. 로그 여러 건 가운데 하나만 그래도 같다.
- 문서를 찾는 데 실패하면 문서 없이 묻지 않고 503으로 답한다. 조용히 빠지면 검색을 켠 결과와 끈 결과가 섞인다. 끄려면 `KNOWLEDGE_SEARCH=off`로 띄운다.
- 입력이 `MODEL_MAX_INPUT_CHARS`를 넘으면 자르지 않고 422로 답한다. 로그의 쿼리에는 길이 제한이 없어서, 요청을 보내는 사람이 입력을 길게 만들 수 있다. 잘린 로그로 판단하면 공격이 잘린 쪽에 있을 수 있다. 토큰이 아니라 글자를 센다. 토크나이저가 없고 [Model Gateway](model-gateway.md)는 `/tokenize`를 열지 않는다.
- 인증이 없다. 기본으로 `127.0.0.1`에만 연다. 클러스터에서는 NetworkPolicy로 control-plane에서만 받는다. 에이전트가 거짓 답을 해도 control-plane은 모델 출력으로만 다룬다.

### 워커가 지키는 것

[작업 큐](job-queue.md)의 `ANALYZE` 작업이다. 멱등 키는 `analyze:<사건 ID>:<TRIAGED가 된 시각>`이라, 같은 사건을 다시 분석하게 되면 새 작업이 된다.

- 전용 스레드 하나로 돈다. `@Scheduled`는 WAF에 대응을 적용하고 되돌리는 워커와 스레드를 나눠 쓴다. 거기서 모델을 기다리면 그동안 되돌리기가 멈춘다.
- 부르는 동안에는 사건을 잠그지 않는다. 답을 받으면 사건을 잠그고, 작업을 끝내고, 문서를 붙이고, 답을 검증하고, 호출을 기록하는 것을 트랜잭션 하나에서 한다. 작업만 끝나면 사건은 `TRIAGED`에 남는데 키가 같아서 다시 등록되지 않는다.
- 그사이 사건이 옮겨졌거나, 다시 `TRIAGED`가 되어 시각이 달라졌거나, lease를 잃었으면 답을 버린다.
- 사건에 붙이는 문서는 이미 저장된 `KNOWLEDGE` 근거뿐이다. 에이전트의 답으로 다른 사건의 로그를 붙이거나 없는 근거를 만들 수 없다. 보낼 때는 앞서 붙은 문서를 뺀다.
- 형식이 틀린 답은 다시 묻지 않는다. 검증기가 `SCHEMA_INVALID`로 거절하고 사람에게 간다.

### 끝내 답이 없으면 규칙으로 분석한다

세 번 모두 답을 받지 못했거나, 세 번째 시도 도중 워커가 죽었거나, 422를 받은 사건은 [규칙](rule-analysis.md)으로 분석한다. 사람에게 바로 넘기면 모델이 꺼져 있는 동안의 사건이 모두 쌓인다([ADR-011](../adr/ADR-011-rules-when-the-model-does-not-answer.md)).

- 누가 답했는지는 `RULES`로 남고, 사유 뒤에 규칙으로 분석한 이유가 붙는다.
- 작업을 실패로 끝내는 것과 규칙 분석은 한 트랜잭션이다.
- 시도를 다 쓴 작업을 새 작업보다 먼저 처리한다. 적용 워커와 반대다. 모델 서버가 멈춰 있으면 시도 하나가 최대 180초라, 밀린 사건의 시도가 모두 끝날 때까지 아무 사건도 규칙 분석으로 가지 못한다.
- 넘기는 일 자체가 실패하면 경고를 남기고 다음에 다시 한다. 그동안 새 작업은 계속 처리하지만, 시도를 다 쓴 다른 작업은 뒤에서 기다린다. 큐가 가장 오래된 것부터 하나씩 주기 때문이다.
- 모델이 살아난 뒤 다시 분석하지는 않는다. 키나 모델 이름을 잘못 넣어도 그동안의 사건은 규칙 분석으로 끝난다.

### 기다리는 시간

에이전트는 임베딩 30초, DB 연결 5초, SQL 하나에 3초(여섯 개), 모델 120초까지 기다린다. 더하면 173초이고, control-plane은 180초를 기다린다. 에이전트가 아직 묻고 있는데 다음 시도가 또 묻는 일을 줄이려고 control-plane 쪽을 길게 뒀다. 모두 정한 값이다. 로컬에서 잰 모델 호출은 가장 긴 것이 33.08초였다([검색을 켠 검증 분할](../../experiments/run-agent-v1-local/results/validation-rag/calls.jsonl)).

모델과 임베딩의 시간 제한은 데이터를 한 번 기다리는 시간이다. 서버가 응답을 조금씩 흘려보내면 더 길어질 수 있다. 전체 기한은 control-plane만 잰다.

### 호출 기록

부른 시도마다 `model_call`에 한 줄을 남긴다. 고치거나 지울 수 없다.

- 결과는 `ANSWERED`, `NO_ANSWER`, `REFUSED` 가운데 하나다. 답을 받았으면 모델 이름, 프롬프트 버전, 문서 버전, 끝난 이유, 토큰 수, 걸린 시간을 적는다. 이 답으로 만든 분석 결과의 ID도 적는다.
- 호출 실패율은 여기서 센다. 잘린 답은 `finish_reason`이 `length`다. 형식이 틀린 답은 `ANSWERED`이고, 감사 로그의 `SCHEMA_INVALID`로 센다.
- 워커가 도중에 죽었거나, 답을 받고도 반영하지 못해 되돌린 시도(lease를 잃음, DB 오류)는 줄이 없다. 시도 번호가 비어 있다.

## 확인한 것

로컬의 Qwen3-4B(Q4_K_M)로 검증 분할 88건에 끝까지 답하는지 봤다. 수치와 한계는 [실험 기록](../../experiments/run-agent-v1-local/README.md)에 있다. 로컬 참고치라 비교군 점수로 쓰지 않는다.

- 답은 모두 계약에 맞았다. 스키마로 모양을 강제한 채 쟀고, 강제하지 않은 답은 재지 않았다.
- 검색을 켠 쪽이 끈 쪽보다 나빴다. 통과한 공격에 `NO_ACTION`을 고르는 일이 늘었다. 원인은 확인하지 않았고, 이 결과로 검색을 빼지는 않는다. 클러스터의 모델로 잴 때 다시 견준다.
- 정상 요청을 모두 공격으로 답했고, 사람에게 넘기는 답을 한 번도 하지 않았다. 둘 다 지시문에 조건을 적었지만 이 모델은 따르지 않았다.

## 남은 일

- 에이전트의 컨테이너 이미지와 매니페스트, 역할별 DB 계정(개발계획 5단계). 같은 이미지를 역할만 바꿔 띄우므로 `defenseloop.analysis.agent.url`은 control-plane 역할에만 넣는다.
- 통과 여부와 걸린 규칙을 코드가 읽어 모델에게 알려 줄지. 넣으면 `wafDecision`과 `matchedRule`은 답을 적어 주는 셈이라, 근거 해석 정확도에서 이 두 항목이 뜻을 잃고 모든 비교군을 다시 재야 한다.
- 사건을 다시 분석하면 앞서 붙인 문서도 인용할 수 있는 근거로 남아 있다. 검증기는 이번에 준 문서인지까지 가리지 않는다. 지금은 사건을 다시 `TRIAGED`로 옮기는 코드가 없다.
- 막은 규칙을 관측으로 내리면 다른 공격이 통과하는 경우를 control-plane이 걸러 낼지. 위의 3건이 그렇다.
- 정상 요청에 걸린 규칙 목록을 근거로 줄지. 주면 위의 22건을 모델이 맞힐 수 있지만 [`RulePlanner`](rule-planning.md)가 이미 하는 일이다.
- 로그가 많은 사건. 학습·검증 사건은 로그가 3건 이하인데 운영 사건에는 20건까지 붙는다. 입력이 문맥 길이를 넘거나 답이 `max_tokens`에서 잘리는지 재지 않았다.
