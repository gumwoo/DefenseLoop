# 분석 에이전트를 로컬 모델로 돌리기

[분석 에이전트](../../docs/design/analysis-agent.md)가 [정답 세트 v1](../../eval/golden-v1/README.md)의 사건에 끝까지 답하는지 보고, 검색을 켰을 때와 껐을 때를 견준 기록이다.

**로컬 참고치다.** 양자화한 4B 모델(Q4_K_M)을 개인 PC에서 돌렸다. 기획서의 비교군 A4·A5 점수로 쓰지 않고 그 표에 섞지 않는다. 학습·검증 분할만 썼고, 실행기는 다른 분할을 고를 수 없다.

## 실행

```sh
ollama create defenseloop-qwen3-4b -f experiments/run-agent-v1-local/Modelfile
OLLAMA_HOST=127.0.0.1:11435 LLAMA_ARG_CACHE_RAM=0 OLLAMA_NOPRUNE=1 ollama serve   # 다른 터미널에서 켜 둔다
uv run --project services/agent python experiments/run-agent-v1-local/run.py prepare
export MODEL_URL=http://127.0.0.1:11435/v1 MODEL_NAME=defenseloop-qwen3-4b
uv run --project services/agent python experiments/run-agent-v1-local/run.py ask validation rag
uv run --project services/agent python experiments/run-agent-v1-local/run.py ask validation no-rag
just eval-score eval/golden-v1/main experiments/run-agent-v1-local/results/validation-rag/results.jsonl validation
```

- `prepare`는 Docker와 Ollama의 `bge-m3`가, `ask`는 `qwen3:4b-instruct-2507-q4_K_M`이 필요하다.
- Ollama를 따로 띄우는 까닭: Ollama 0.40.25의 기본 설정은 지난 프롬프트의 계산 결과를 PC 메모리에 8GB까지 쌓아 둔다. 이 실험의 프롬프트는 큰 것이 하나에 600MiB쯤이고, 다섯 개가 쌓였을 때 2,371MiB였다([`results/prompt-cache.txt`](results/prompt-cache.txt)). `LLAMA_ARG_CACHE_RAM=0`이면 쌓지 않는다.
- 문맥 길이는 OpenAI 호환 API로 정할 수 없어 [`Modelfile`](Modelfile)에 8192로 적었다.

## 방법

- 입력: 사건마다 WAF 로그 근거와 검색한 문서 8개를 [`inputs/`](inputs)에 한 번 만들어 두고 두 비교군이 같은 파일을 읽는다. 검색을 끈 쪽은 문서만 뺀다. 지시문은 같다.
- 입력에 지금 근거 문서와 다른 조각이 있으면 `ask`는 묻지 않고 멈춘다.
- 정답은 읽지 않는다. 실행기가 `incidents.jsonl`에서 읽는 것은 사건 ID, 분할, 준 근거의 ID뿐이다.
- 사건마다 한 번만 묻는다. 형식이 틀려도 다시 묻지 않는다. 답을 받지 못하면 `null`로 남긴다. 첫 사건부터 서버가 거절하면(4xx) 설정이 틀린 것으로 보고 멈춘다.
- 지시문은 학습 분할 18건의 답을 보며 고쳤다. 유형, `wafDecision`, 템플릿이 같은 사건끼리 묶어 사건 ID의 SHA-256 순서로 두 건씩 뽑았다. 그때의 답은 남기지 않았다. 그 뒤 기준서와 다른 곳을 한 번 더 고치고 고정했다(`prompt-843ad5c15e8c`). 검증 분할은 고정한 뒤 쟀고, 결과를 보고 고치지 않았다.
- 두 비교군은 같은 순서로, 한쪽씩 이어서 물었다.

## 결과

2026-12-24(KST)에 검증 분할 88건을 비교군마다 한 번씩 물었다. **형식은 모두 맞았지만, 검색을 켠 쪽의 점수가 더 나빴다.** A2는 [규칙으로 하는 분석](../run-eval-v1-local/README.md#a2-검증-분할-점수)의 같은 분할 점수다.

| 항목                     | A2            | 검색 끔       | 검색 켬       |
| ------------------------ | ------------- | ------------- | ------------- |
| 무응답과 계약 위반       | 0/88          | 0/88          | 0/88          |
| 템플릿 정확도            | 33.0% (29/88) | 53.4% (47/88) | 38.6% (34/88) |
| 대응 누락                | 0.0% (0/44)   | 43.2% (19/44) | 77.3% (34/44) |
| `MANUAL_REQUIRED` 재현율 | 57.1% (4/7)   | 0.0% (0/7)    | 0.0% (0/7)    |
| 과잉 전달                | 50.6% (41/81) | 0.0% (0/81)   | 0.0% (0/81)   |
| `wafDecision` 정확도     | 100% (88/88)  | 69.3% (61/88) | 69.3% (61/88) |
| `matchedRule` 정확도     | 100% (88/88)  | 95.5% (84/88) | 77.3% (68/88) |
| 사건 유형 macro F1       | 0.261         | 0.460         | 0.287         |
| 위협/정상 macro F1       | 0.283         | 0.397         | 0.397         |
| 위험도 macro F1          | 0.528         | 0.420         | 0.278         |

전체 표는 `results/validation-no-rag/score.md`와 `results/validation-rag/score.md`에 있다.

사건을 보지 않고 늘 `NO_ACTION`만 골라도 템플릿 정확도는 50.0%(44/88)다([`breakdown.json`](results/breakdown.json)의 `alwaysTheSameTemplate`). 검색을 끈 쪽은 이보다 3건 더 맞았을 뿐이고, 켠 쪽은 10건 덜 맞았다. 이 모델이 대응을 고를 줄 안다고 할 수 없다.

### 검색을 켠 쪽이 나빴다

- 템플릿 정확도가 14.8%p 낮고 95% 구간이 [-26.3, -1.3]%p다. 대응 누락, 근거 해석, 사건 유형, 위험도도 나빠졌다([`compare-search.md`](results/compare-search.md)). 검색을 꺼야만 맞은 사건이 16건, 켜야만 맞은 사건이 3건이다.
- 가장 크게 갈린 곳은 WAF가 통과시킨 공격 30건이다. 대응으로 `NO_ACTION`을 고른 것이 검색을 끄면 6건, 켜면 23건이다. 켠 쪽은 이 23건의 사건 유형을 "막은 공격"(`WEB_ATTACK_BLOCKED`)이라고 답했다.
- `action`을 잘못 읽는 일은 검색을 꺼도 많았다. 통과한 46건(정상 요청 16건 포함)의 `wafDecision`을 막힌 것으로 적은 것이 끄면 26건, 켜면 24건이다. 이렇게 적고도 유형과 대응을 맞게 고른 것은 끄면 13건, 켜면 1건이다.
- 규칙이 걸렸는데 걸린 규칙이 없다고 답한 사건이 4건에서 17건으로 늘었다.
- 검색을 켜면 판단의 22.7%(140/616)가 이 사건의 로그 없이 문서만 인용했다. 걸린 규칙처럼 로그에만 있는 사실에도 문서를 댔다. 같은 항목을 두 번 적은 사건도 6건에서 30건으로 늘었다.
- 이 측정만으로는 문서의 내용 때문인지, 입력이 길어져서인지, 로그가 문서보다 앞에 있어서인지 가를 수 없다. 학습 분할로 따로 재 보니 문서를 로그 뒤에 둔 것이 원인이었다([문서를 주면 답이 나빠지는 까닭](../probe-agent-documents/README.md)). 여기의 점수는 순서를 바꾸기 전 것이다.

### 두 쪽 모두 하지 못한 것

- 정상 요청 29건을 모두 공격으로 답했다. 규칙에 걸렸다고 모두 공격은 아니라고 지시문에 적었지만 따르지 않았다.
- `waf-rule-count-v1`과 `MANUAL_REQUIRED`를 한 번도 고르지 않았다.
- 유형에 해당하는 항목만 적으라는 지시도 따르지 않았다. 판단을 늘 일곱 개 적었다.

### 규칙과 견주면

- 검색을 끈 쪽은 A2보다 템플릿 정확도, 사건 유형, 위협/정상이 낫고, 대응을 놓치지 않은 비율이 나쁘다([`compare-rules-no-rag.md`](results/compare-rules-no-rag.md)). 위협/정상이 오른 것은 모두 위협이라고 답한 결과라 구별을 잘한다는 뜻이 아니다. A2는 모르면 넘기는데 이 모델은 넘기지 않고 `NO_ACTION`을 고른다.
- 검색을 켠 쪽은 템플릿 정확도가 A2보다 낫다고 할 수 없고, 대응을 놓치지 않은 비율, 근거 해석, 위험도가 나쁘다([`compare-rules-rag.md`](results/compare-rules-rag.md)).

### 시간과 크기

| 항목           | 검색 끔 | 검색 켬 |
| -------------- | ------- | ------- |
| 한 건 중앙값   | 7.7초   | 16.8초  |
| 가장 오래 걸림 | 13.9초  | 33.1초  |
| 가장 긴 입력   | 3,351   | 4,994   |
| 가장 긴 답     | 522     | 453     |

- 입력과 답의 단위는 토큰이다. 문맥 길이 8,192와 답의 상한 1,024를 넘은 것이 없고, 잘린 답도 없다.
- GTX 1660 SUPER(6GB)에 모델이 모두 올라갔다.

### 이 결과로 말할 수 없는 것

- 클러스터에서 양자화하지 않은 모델을 썼을 때도 검색이 해로운지. A4와 A5를 잴 때 검색을 켜고 끈 것을 다시 견준다.
- 검색 자체의 품질. 이 측정은 검색한 문서를 준 답을 본 것이고, 찾은 문서가 맞는지는 [따로 쟀다](../probe-evidence-search/README.md).
- 형식을 강제하지 않았을 때의 실패율. 서버가 스키마에 맞는 글만 쓰게 했다.
- 다시 물어도 같은 점수가 나오는지. 한 번씩만 쟀다. 학습 사건 네 건을 순서를 뒤집어 다시 물으니 한 건의 답이 달라졌다([`probe.json`](results/probe.json)). 같은 순서로 다시 묻지는 않아 순서 때문인지는 모른다. 그룹이 10개뿐이라 구간도 넓다.

## 문서를 로그 앞에 두고 다시 재기

[문서를 주면 답이 나빠지는 까닭](../probe-agent-documents/README.md)에서 원인이 순서로 나와, 에이전트가 문서를 로그 앞에 두게 바꿨다. 위의 점수는 모두 바꾸기 전 것이다. 이 절의 방법과 판정은 재기 전에 적었다.

- 바꾼 것은 근거의 순서와 그에 따른 `prompt_version()`(`prompt-2f6610f09796`)뿐이다. 지시문, 모델 설정, 검색한 문서(`inputs/`)는 같다. 검색을 끈 쪽이 읽는 글은 한 글자도 바뀌지 않아 다시 재지 않는다. 서버를 새로 띄우므로 저장된 답이 그대로 나오는지는 앞의 10건을 다시 물어 본다.
- 기준은 저장된 두 결과다. 문서를 로그 뒤에 둔 것(템플릿 34/88)과 검색을 끈 것(47/88). 채점과 그룹 단위 비교는 [`eval/compare.py`](../../eval/scoring.md)를 그대로 쓴다.
- 순서를 바꾼 것이 나았다고 하려면, 로그 뒤에 둔 것과 견줘 템플릿 정확도가 "개선"이고 채택을 막는 지표가 없어야 한다. 검색을 켜는 것이 낫다고 하려면 검색을 끈 것과 견줘도 그래야 한다.
- 템플릿 정확도만 보지 않는다. 대응 누락, 정상 요청 29건, 막은 공격 29건, `MANUAL_REQUIRED`가 정답인 7건을 따로 센다.
- 사건을 읽지 않고 통과했으면 차단, 막혔으면 `NO_ACTION`만 골라도 88건 가운데 53건이 맞는다(정답에서 계산한 값). 학습 분할에서 이 순서의 모델은 통과한 정상 요청에도 모두 차단을 골랐다. 점수가 이 근처라면 공격과 정상을 가리게 된 것이 아니라 통과 여부를 제대로 읽게 된 것이다.
- 좋아지지 않거나 나빠져도 그대로 적는다. 한 번만 묻고, 결과를 보고 지시문이나 순서를 고치지 않는다.

## 남는 파일

- `inputs/`: 사건마다 모델에 준 입력. `snapshot.txt`는 그때 근거 문서의 판이다.
- `results/validation-*/`: 모델이 쓴 글자 그대로(`results.jsonl`), 호출마다의 토큰과 시간(`calls.jsonl`), 환경(`env.json`), 점수(`score.md`).
- `results/compare-*.md`: 같은 사건끼리 견준 표. 기준은 `compare-search.md`가 검색을 끈 쪽, `compare-rules-*.md`가 A2다.
- `results/breakdown.json`: 점수표에 없는 것을 센 값(`breakdown.py`).
- `results/instructions-check.json`: 지시문의 규칙을 정답과 견준 값(`check_instructions.py`).
- `results/probe.json`, `results/prompt-cache.txt`: 서버의 동작을 확인한 값(`probe.py`)과 로그.
