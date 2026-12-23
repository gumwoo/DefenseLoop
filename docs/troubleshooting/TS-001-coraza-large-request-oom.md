# TS-001 · 큰 요청 하나로 Coraza가 메모리 한도를 넘어 죽는다

- 날짜: 2026-12-22
- 영향: 로컬 Coraza. 30KB짜리 요청 하나로 WAF가 죽고, 다시 뜰 때까지 WAF를 거치는 요청이 모두 끊긴다
- 관련: [#24](https://github.com/gumwoo/DefenseLoop/pull/24), [실험 기록](../../experiments/probe-coraza-large-request/README.md), [WAF 로그 수집 설계](../design/waf-log-ingest.md)
- 상태: 완화

## 증상

공격 값이 든 폼 인자 300개(약 30KB)를 요청 하나로 보내면 Coraza 컨테이너가 응답 없이 끊기고 종료 코드 137<!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: limited[0].container.exitCode -->로 끝났다. 메모리 한도 256MB를 넘은 것이다. 요청은 상태 코드도 받지 못했다(`RemoteDisconnected`).

WAF 어댑터를 만들고 검증하다가 나왔다. 어댑터 때문에 생긴 문제는 아니고, 걸린 규칙을 읽으려고 감사 로그에 K를 넣은 때([#17](https://github.com/gumwoo/DefenseLoop/pull/17))부터 있었다.

## 재현

```bash
uv run --project services/agent python experiments/probe-coraza-large-request/run.py <결과 폴더>
```

매니페스트와 같은 조건으로 컨테이너를 매번 새로 띄우고 설정만 바꿔 요청 하나를 보낸다. Docker가 떠 있어야 한다.

## 조사

원인이 둘이었다. 하나를 찾고 끝난 줄 알았다가 다시 열었다.

**1차: 감사 로그 크기.** 30KB 요청에 256MB가 모자란 것이 이상해 감사 로그 설정을 바꿔 가며 인자 수를 늘려 봤다. 메모리 한도를 1500MB로 풀고 잰 최고 메모리와 감사 로그 한 줄의 크기다.

| 감사 로그 부분 | 인자 50개                                                                                                                                                                                                                                                         | 인자 100개                                                                                                                                                                                                                                                         | 인자 200개                                                                                                                                                                                                                                                         |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| ABFHKZ         | 7,866,816바이트 <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[0].lastAuditRecord.bytes --> / 112MiB <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[0].memoryPeakBytes /1048576 --> | 26,757,916바이트 <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[1].lastAuditRecord.bytes --> / 257MiB <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[1].memoryPeakBytes /1048576 --> | 98,216,120바이트 <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[2].lastAuditRecord.bytes --> / 777MiB <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[2].memoryPeakBytes /1048576 --> |
| ABFHZ          | 116,976바이트 <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[6].lastAuditRecord.bytes --> / 60MiB <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[6].memoryPeakBytes /1048576 -->    | 227,226바이트 <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[7].lastAuditRecord.bytes --> / 58MiB <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[7].memoryPeakBytes /1048576 -->     | 450,730바이트 <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[8].lastAuditRecord.bytes --> / 66MiB <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[8].memoryPeakBytes /1048576 -->     |

인자를 두 배로 늘릴 때마다 ABFHKZ의 로그는 3.4배, 3.7배가 되고 ABFHZ는 약 2배가 됐다. 그래서 K를 뺐다. 그래도 필드와 쿠키를 가득 채운 요청 하나로 256MB에서 가끔 죽어(횟수는 원자료로 남기지 않았다) 메모리 한도를 512MB로 올렸고, 여기서 고쳤다고 판단했다.

**메모리만 올리는 방법은 버렸다.** ABFHKZ인 채로 한도를 512MB로 올리면 인자 300개에 512MiB<!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: limited[1].memoryPeakBytes /1048576 -->까지 찼다. 인자가 더 많으면 다시 죽을 것으로 봤다(재지 않음).

**2차: 본문 크기.** 1차 수정은 본문이 512KiB에서 막힌다고 보고 한 것이었다. 이미지에 `CORAZA_REQ_BODY_NOFILES_LIMIT`이 그 값으로 들어 있었기 때문이다. 독립 검증에서 이 값보다 큰 본문이 막히지 않고 통과하는 것이 나왔다. Coraza v3.8.1은 이 지시문을 읽어 값만 저장하고 쓰지 않는다. 소스 [`directives.go`](https://github.com/corazawaf/coraza/blob/v3.8.1/internal/seclang/directives.go)의 주석에도 `Note: not implemented yet`이라고 적혀 있다. 실제 한도는 `CORAZA_REQ_BODY_LIMIT`의 12.5MiB였고, 한도를 거의 채운 본문에 쿠키 900개를 붙인 요청 하나로 512MB에서도 종료 코드 137<!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: bodyLimit[13].container.exitCode -->로 죽었다.

## 원인

1. 감사 로그 부분 H와 K를 같이 켜면 Coraza v3.8.1은 걸린 값마다 메시지를 하나씩 만들고, 메시지마다 그 규칙에 걸린 값 전체를 담는다. 로그 크기가 걸린 값 수의 제곱으로 는다.
2. 로그를 줄여도 규칙 검사 자체가 본문 크기만큼 메모리를 쓴다. 본문을 막아 줄 것으로 믿은 한도는 이름만 있고 동작하지 않았다.

## 해결

[`deploy/overlays/local/coraza.yaml`](../../deploy/overlays/local/coraza.yaml)에서 셋을 바꿨다.

- `CORAZA_AUDIT_LOG_PARTS`를 `ABFHKZ`에서 `ABFHZ`로. 걸린 규칙 ID는 K 대신 H의 메시지에서 읽는다. 요청 값에 규칙 ID처럼 보이는 글자를 넣어도 속지 않도록 파서 테스트를 넣었다.
- `CORAZA_REQ_BODY_LIMIT`을 128KiB로. 요청 세트 v0에서 가장 큰 본문이 3.3KB라 정상 요청에는 여유가 있다. 512KiB도 재 봤는데 메모리 여유가 128KiB보다 작아 고르지 않았다.
- 메모리 한도를 256Mi에서 512Mi로.

H를 빼고 K만 남기는 방법(ABFKZ)도 제곱으로 늘지는 않는다. 그래도 인자 200개에서 로그 한 줄이 8,355,904바이트<!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: growth[5].lastAuditRecord.bytes -->이고, 막은 규칙도 알 수 없어 고르지 않았다.

## 검증

| 요청          | 메모리 한도 | 전   | 후                                                                                                                                 |
| ------------- | ----------- | ---- | ---------------------------------------------------------------------------------------------------------------------------------- |
| 폼 인자 300개 | 256MB       | 죽음 | 최고 72MiB <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: limited[3].memoryPeakBytes /1048576 -->  |
| 쿠키 900개    | 256MB       | 죽음 | 최고 105MiB <!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: limited[9].memoryPeakBytes /1048576 --> |

- 본문 한도 128KiB를 거의 채운 요청을 세 모양으로 세 번씩 보내 아홉 번 모두 버텼다(512MB). 가장 높은 것이 221MiB<!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: bodyLimit[7].memoryPeakBytes /1048576 -->였다.
- 요청 세트 v0로 보낸 484건<!-- src: ../../experiments/probe-coraza-large-request/results/summary.json :: requestSet.requests -->은 감사 로그 부분을 바꾸기 전과 응답 코드, 차단 여부, 걸린 규칙이 모두 같았다.
- 본문 한도 시험 말고는 한 번씩 돌린 동작 확인이고 Docker에서 쟀다. 성능 수치로 쓰지 않는다.

남은 것: 인자 999개짜리 요청을 스무 개씩 동시에 보내면 512MB에서도 죽는다. 동시 요청 수를 막는 장치는 아직 없다.

## 재발 방지

- 한도를 정할 때는 설정값이 아니라 한도를 넘긴 요청의 응답으로 확인한다. 이번에는 한도보다 2바이트 큰 본문이 413으로 막히는 것까지 봤다.
- 매니페스트에 `CORAZA_REQ_BODY_NOFILES_LIMIT`은 쓰이지 않는다는 주석을 남겼다.
- 한도에 걸린 요청은 관측 상태에서도 413으로 막힌다. [WAF 어댑터 설계](../design/waf-adapter.md)에 적었다.
