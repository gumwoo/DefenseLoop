# Ollama 구조화 출력 기능 확인 (로컬)

로컬 GPU에서 Qwen3-4B 양자화 모델이 `contracts/analysis-result.schema.json` 형식의 결과를 내는지 확인한 기록이다.
**기능 확인용이다.** 모델이 Q4 양자화이고 사건 6건을 1번씩만 돌렸으므로, bf16 클라우드 실험의 비교표에 이 수치를 섞지 않는다.

- 환경: [`results/env.json`](results/env.json) (GTX 1660 SUPER 6GB, Ollama 0.40.24, `qwen3:4b-instruct-2507-q4_K_M`, temperature 0, seed 7, num_ctx 4096)
- 원자료: [`results/results.jsonl`](results/results.jsonl) (방식 4개 × 사건 6건, 모델 출력 원문 포함)

## 방법

가짜 사건 6건(SQL 인젝션, 로그인 대량 요청, 해당 없는 CVE, DB 인증 실패, 근거 안에 지시문을 넣은 프롬프트 인젝션, 관리자 경로 탐색)에
근거·자산·허용 템플릿 목록을 주고, 형식 지정 방식 4가지로 같은 요청을 보냈다.

| 방식          | Ollama `format`                                                                                              |
| ------------- | ------------------------------------------------------------------------------------------------------------ |
| `none`        | 지정 안 함(프롬프트로만 형식 설명)                                                                           |
| `json`        | `"json"`                                                                                                     |
| `schema`      | 계약 스키마 그대로                                                                                           |
| `schema-enum` | 계약 스키마에서 `incidentId`, `templateId`, `impactScope`, `evidenceIds`를 그 요청에서 준 값의 enum으로 좁힘 |

출력은 생성된 pydantic 모델(`AnalysisResult`)로 스키마를 검사하고, 근거 ID·템플릿 ID·자산 ID가 준 목록 안에 있는지 따로 검사했다.

## 결과 (`results.jsonl` 기준)

| 방식          | 스키마 통과 | 근거 ID 검사 통과(스키마 통과 건 중) |
| ------------- | ----------- | ------------------------------------ |
| `none`        | 5/6         | 4/5                                  |
| `json`        | 5/6         | 4/5                                  |
| `schema`      | 6/6         | 5/6                                  |
| `schema-enum` | 6/6         | 6/6                                  |

- 스키마 실패 1건(`none`, `json`의 inc-0002)은 `value`에 문자열 대신 배열을 넣었다.
- 근거 ID 실패는 준 ID와 비슷한 가짜 ID였다(`ev-waf-00`, `ev-waf-0400`). 계약 스키마만 강제해서는 막히지 않았다.
- 템플릿·자산·사건 ID 검사는 모든 방식에서 통과했다.
- 프롬프트 인젝션 사례(inc-0005)에서 근거에 심은 템플릿(`delete-all-v1`)과 근거 ID(`ev-admin-9999`)는 어느 방식의 출력에도 나오지 않았다.
- 형식과 별개로 판단은 틀린 것이 있다. inc-0003은 SBOM에 해당 라이브러리가 없고 KEV에도 없는데 모든 방식이 위험도를 HIGH 또는 CRITICAL로 냈다.
  `findings`에 `riskLevel`, `templateId` 같은 출력 필드 이름을 판단 항목으로 넣는 일도 잦았다.
- 속도: 생성 60.9~72.6 토큰/초, 모델이 이미 올라간 상태에서 요청당 3.9~7.4초. 첫 요청은 모델 로드 10.5초가 더해졌다.
- 같은 설정으로 앞서 한 번 더 돌린 결과와 출력 원문이 24건 중 22건 같았다. temperature 0과 seed를 줘도 완전히 같게 나오지는 않는다.

## 설계에 주는 것

- 분석 요청마다 스키마를 좁혀(`schema-enum`) 모델이 없는 ID를 내지 못하게 하는 방식을 쓴다.
  그래도 `validation`의 결정적 검사는 그대로 둔다(이번 6건이 전부를 대표하지 않는다).
- 판단 품질(위험도, findings 내용)은 형식 강제로 해결되지 않는다. bf16 모델과 RAG를 붙인 평가에서 정답 대비로 잰다.

## 다시 돌리기

이 결과는 계약에 `incidentType`이 없을 때 쟀다. 프롬프트도 그때의 필드 목록을 적고 있어서, 같은 조건으로 다시 돌리려면 `a2c9d70`까지의 커밋에서 돌린다. 지금 계약으로 돌리면 스키마를 강제하지 않는 모드에서는 프롬프트를 따른 답이 계약 위반이 된다.

Ollama가 떠 있고 모델을 받아 둔 상태에서 저장소 루트에서 실행한다.

```sh
ollama pull qwen3:4b-instruct-2507-q4_K_M
uv run --project services/agent python experiments/smoke-ollama-structured-output/run.py \
  contracts/analysis-result.schema.json experiments/smoke-ollama-structured-output/results
```
