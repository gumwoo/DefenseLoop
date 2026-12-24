# 평가용 요청 세트 v1을 로컬에서 보내기

[정답 세트 v1](../../eval/golden-v1/README.md)의 원자료를 만든다. 평가용 요청 세트 v1(533건)을 로컬 kind의 Juice Shop에 직접, 그리고 로컬 Coraza를 거쳐 보낸다. 2026-12-24(KST)에 한 번 돌렸다. 기록의 시각과 날짜는 UTC라 12-23으로 적혀 있다.

| 명령         | 보내는 것                                                                       | 남는 곳                                            |
| ------------ | ------------------------------------------------------------------------------- | -------------------------------------------------- |
| `run.py app` | 533건을 앱에 직접. 이어서 순서를 뒤집어 한 번 더                                | `results/app/<분할>/`                              |
| `run.py waf` | 같은 533건을 Coraza로 두 번. 모든 규칙이 관측(observe), 내용 규칙이 차단(block) | `results/observe/<분할>/`, `results/block/<분할>/` |

```sh
kubectl --context kind-defenseloop -n lab rollout restart deployment/juice-shop   # 앱을 처음 상태로
kubectl --context kind-defenseloop -n lab port-forward svc/juice-shop 13000:3000  # 다른 터미널에서 켜 둔다
uv run --project services/agent python experiments/run-eval-v1-local/run.py app
uv run --project services/agent python experiments/run-eval-v1-local/run.py waf
```

`test`와 `holdout`의 기록은 규칙, 프롬프트, 분석기를 고치는 근거로 쓰지 않는다. 도구는 이 분할의 결과를 화면에 내지 않는다.

## 방법

- 순서: `test`, `validation`, `holdout`, `train`. 리뷰를 쌓는 요청이 `train`에만 있다. 분할 안에서는 시험 ID 순서로 보낸다. 배치 순서로 보내면 라벨이 같은 요청이 이어져, 모델이 근거의 시각으로 라벨을 맞힐 수 있다.
- 앱 상태: Juice Shop은 시작할 때 데이터를 새로 만든다. 그래서 Pod를 다시 띄우면 처음 상태가 된다. 풀린 챌린지가 있으면 `app`은 보내지 않고 멈춘다.
- kind에서 하는 까닭: 앱은 `/.dockerenv`가 있으면 `reflectedXssChallenge`와 `noSqlCommandChallenge`를 끈다. 그러면 주문 추적과 리뷰 목록의 공격이 앱에 닿지 않는다. kind의 Pod에는 이 파일이 없다.
- 견줄 요청: 파일을 주는 지점은 경로 조작 없이 같은 이름을 달라는 요청과 첫 화면도 받아 둔다(`controls.jsonl`, [라벨 기준서](../../eval/label-guide.md) 4-1절).
- Coraza: kind의 Coraza 정책은 바꾸지 않고, 같은 이미지와 설정(`deploy/overlays/local/coraza.yaml`)의 컨테이너를 따로 띄워 kind의 앱 앞에 둔다. 정책이 켜졌는지는 표지 요청이 418을 받는 것으로 본다.
- 차단할 규칙: 이미지의 CRS 파일에서 차단 동작이 있는 내용 규칙(913, 930~934, 941~944)을 모두 고른다(206개, `waf-env.json`). 메서드 규칙 911100은 관측으로 둔다. 관측 결과를 보고 고르지 않는다.
- 온전한지 보는 것: 요청마다 감사 로그가 하나 있다. 관측에서는 탐지 규칙이 막은 요청이 없다. 차단에서는 관측 때 차단 대상 규칙에 걸린 요청만 막혔다. 어긋난 요청은 `check.json`에 적고, 있으면 정답 세트를 만들지 않는다.

## 결과

- 세 실행 모두 모든 요청의 답이나 로그가 있고, 어긋난 요청이 없었다.
- 앱에 순서를 뒤집어 다시 보내도 공격이 효과를 냈는지(응답 신호)와 응답 코드가 모든 요청에서 같았다(`state-check.json`). 앞선 요청이 바꾼 앱 상태가 정답을 바꾸지 않았다.
- 정상 요청 213건은 모두 요청 세트에 적힌 코드로 답했고, 응답 신호가 나온 것은 없었다.
- 유형과 분할마다의 건수는 [정답 세트](../../eval/golden-v1/README.md)에 있다. 탐지율로 쓰지 않는다.

## A2 검증 분할 점수

채점 도구가 끝까지 도는지 보려고 [규칙으로 하는 분석](../../docs/design/rule-analysis.md)(A2)을 검증 분할 88건에 돌렸다. 정답을 확정하기 전에 쟀고, 확정하면서 바뀐 정답은 없다. 기준서를 한 번 바꿔서 점수가 둘이다. A2의 답은 같고 정답만 다르다. 바꾼 이유와 순서는 [정답 세트](../../eval/golden-v1/README.md#기준을-바꾼-일)에 있다.

| 항목                     | 옛 기준(`label-guide-v0`) | 지금 기준(`label-guide-v1`) |
| ------------------------ | ------------------------- | --------------------------- |
| 템플릿 정확도            | 4.5% (4/88)               | 33.0% (29/88)               |
| `MANUAL_REQUIRED` 재현율 | 12.5% (4/32)              | 57.1% (4/7) 참고            |
| 과잉 전달                | 73.2% (41/56)             | 50.6% (41/81)               |

나머지 항목은 두 점수가 같다. 전체 표는 `score-label-guide-v0.md`와 `score.md`에 있다. 앞의 파일은 그때 나온 출력 그대로다. 옛 기준의 정답은 저장소에 없지만, 바뀐 25건의 정답을 `MANUAL_REQUIRED`(이유 1)로 되돌려 채점하면 같은 점수가 나온다.

## 남는 파일

- `app/<분할>/requests.jsonl`: 첫 번째로 보낸 요청의 응답 코드와 본문 해시. 정답은 이것으로 정한다. `again.jsonl`은 두 번째 것이다.
- `app/<분할>/bodies.jsonl`: 해시마다 본문. 로그인 토큰은 `<token>`으로 바꾸고, 이미지와 내려받는 파일은 형식과 크기만 적는다. 해시는 바꾸기 전 본문의 것이다.
- `observe/`, `block/`의 `audit.jsonl`: Coraza 감사 로그 원문.
- `a2-validation/`: 규칙으로 하는 분석(A2)을 검증 분할에 돌린 답(`results.jsonl`)과 점수. 아래에 설명한다.
