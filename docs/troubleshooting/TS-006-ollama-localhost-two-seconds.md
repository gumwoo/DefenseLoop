# TS-006 · Windows에서 Ollama를 localhost로 부르면 요청마다 2초씩 늦어진다

- 날짜: 2026-12-24
- 영향: 로컬 개발. 근거 문서 검색 한 번에 2초 넘게 걸렸다. 머지하기 전에 품질을 재다 찾았다
- 관련: [#47](https://github.com/gumwoo/DefenseLoop/pull/47), [실험 기록](../../experiments/probe-evidence-search/README.md), [근거 문서 검색](../design/evidence-search.md)
- 상태: 해결. 같은 주소를 쓰는 다른 실험 스크립트는 남았다(아래 "남은 문제")

## 증상

근거 문서 검색을 처음 쟀을 때, 사건 질의로 찾는 데 한 번에 2,273ms<!-- src: ../../experiments/probe-evidence-search/results/env-localhost.json :: searchMilliseconds[4] -->에서 2,403ms<!-- src: ../../experiments/probe-evidence-search/results/env-localhost.json :: searchMilliseconds[3] -->가 걸렸다. 조각 280개<!-- src: ../../experiments/probe-evidence-search/results/env-localhost.json :: chunks -->를 모두 비교하는 검색이고, 짧은 글 하나를 임베딩한다. 오류는 없었다.

## 재현

Windows에서 Ollama를 띄우고 Python 표준 라이브러리로 `http://localhost:11434`를 부른다. [`localhost.py`](../../experiments/probe-evidence-search/localhost.py)가 `localhost`와 `127.0.0.1`을 번갈아 열 번씩 부르고, 주소마다 연결만 여는 시간도 잰다. 원자료는 [`localhost.json`](../../experiments/probe-evidence-search/results/localhost.json)이다.

## 조사

- **임베딩이 느리다**: 아니다. 같은 글을 `127.0.0.1`로 보내면 51.4~133.7ms<!-- src: ../../experiments/probe-evidence-search/results/localhost.json :: embedMilliseconds["127.0.0.1"][2] -->다.
- **`localhost`가 다른 주소로 풀린다**: 맞다. 이 PC에서 `localhost`는 `::1`, `127.0.0.1` 순서로 풀린다. Ollama는 `127.0.0.1`에서만 듣는다.
- **IPv6라서 느리다**: 아니다. 아무도 듣지 않는 포트로 연결하면 `127.0.0.1`에서도 똑같이 약 2초 뒤에 거절된다.

| 연결만 열기                        | 결과   | 걸린 시간(10번)                                                                                                             |
| ---------------------------------- | ------ | --------------------------------------------------------------------------------------------------------------------------- |
| `127.0.0.1`, Ollama                | 연결됨 | 0.3~13.6ms<!-- src: ../../experiments/probe-evidence-search/results/localhost.json :: connect[0].milliseconds[8] -->        |
| `::1`, Ollama의 포트               | 거절됨 | 2,019.9~2,046.6ms<!-- src: ../../experiments/probe-evidence-search/results/localhost.json :: connect[1].milliseconds[1] --> |
| `127.0.0.1`, 아무도 듣지 않는 포트 | 거절됨 | 2,023.3~2,065.5ms<!-- src: ../../experiments/probe-evidence-search/results/localhost.json :: connect[2].milliseconds[9] --> |

## 원인

`localhost`가 `::1`부터 풀리는데 그 주소에는 듣는 프로그램이 없다. 이 PC에서는 듣는 프로그램이 없는 포트로 연결하면 거절됐다는 답이 약 2초 뒤에 온다. Python의 `urllib`은 풀린 주소를 하나씩 차례로 시도하므로, 2초를 기다린 뒤에야 `127.0.0.1`로 넘어간다. 요청마다 연결을 새로 열어서 매번 되풀이된다.

Windows가 거절을 왜 2초 뒤에 알리는지는 확인하지 않았다.

## 해결

임베딩 서버의 기본 주소를 `http://127.0.0.1:11434/v1`로 적었다([`search.py`](../../services/agent/src/defenseloop_agent/search.py)). `localhost`로 적으면 늦어진다는 것은 [`embeddings.py`](../../services/agent/src/defenseloop_agent/embeddings.py)의 주소 설명에 남겼다.

## 검증

| 측정                              | 전(`localhost`)                                                                                                         | 후(`127.0.0.1`)                                                                                                          |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| 짧은 글 하나 임베딩, 가장 빠른 때 | 2,149.2ms<!-- src: ../../experiments/probe-evidence-search/results/localhost.json :: embedMilliseconds.localhost[9] --> | 51.4ms<!-- src: ../../experiments/probe-evidence-search/results/localhost.json :: embedMilliseconds["127.0.0.1"][6] -->  |
| 짧은 글 하나 임베딩, 가장 느린 때 | 2,305.3ms<!-- src: ../../experiments/probe-evidence-search/results/localhost.json :: embedMilliseconds.localhost[1] --> | 133.7ms<!-- src: ../../experiments/probe-evidence-search/results/localhost.json :: embedMilliseconds["127.0.0.1"][2] --> |

- 조건: 모델(`bge-m3`)을 메모리에 올려 둔 채 두 주소를 번갈아 10번씩, 한 PC에서 한 번 돌렸다.
- 사건 질의 하나를 찾는 시간은 지금 240ms<!-- src: ../../experiments/probe-evidence-search/results/env.json :: searchMilliseconds[6] -->에서 336ms<!-- src: ../../experiments/probe-evidence-search/results/env.json :: searchMilliseconds[11] -->다. 처음 잴 때와 문서 수가 달라 위 표와 나란히 두지 않았다.
- 다른 PC, Windows가 아닌 환경, 다른 HTTP 클라이언트는 보지 않았다.

## 남은 문제

- [구조화 출력 시험](../../experiments/smoke-ollama-structured-output/README.md)의 스크립트도 Ollama를 `localhost`로 부른다. 그 기록의 요청당 시간에서 모델 로드와 글자 생성에 든 시간을 빼면 24건 모두 2.1~4.8초가 남는다(계산값). 이 지연이 들어 있는 것으로 추정한다. 프롬프트를 읽는 시간이 기록에 없어 나누지 못했고, 다시 재지 않았다.

## 재발 방지

- Ollama의 주소는 `127.0.0.1`로 적는다. 로컬 Coraza는 반대로 `localhost`로 부른다. IP로 부르면 모든 요청이 CRS `920350`에 걸린다([규칙으로 하는 분석](../design/rule-analysis.md#한계)).
- 자동 테스트는 없다. Windows에서 Ollama가 떠 있어야 나오는 문제라 CI에서는 드러나지 않는다.
