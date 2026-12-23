# ADR-005 · 취약점 근거는 고치지 않고, 내용이 바뀌면 새 ID로 쌓는다

- 날짜: 2026-12-23
- 상태: 승인
- 관련: [취약점 정보 수집](../design/vulnerability-collector.md), [라벨 기준서](../../eval/label-guide.md), [#30](https://github.com/gumwoo/DefenseLoop/pull/30)

## 배경

분석 결과는 근거를 ID로 인용하고, 사람은 그 분석 결과를 보고 대응을 승인한다. 평가 데이터의 정답에도 같은 ID를 적을 계획이다.

그런데 KEV, EPSS, CVE List, NVD의 내용은 계속 바뀐다. CVE마다 행을 하나 두고 새 값으로 덮어쓰면, 분석할 때 인용한 내용과 나중에 그 ID로 찾은 내용이 달라진다. 무엇을 보고 판단했는지 남지 않는다.

## 선택지

1. CVE마다 행 하나를 두고 덮어쓴다 — 가장 단순하고 행이 늘지 않는다 / 인용한 뒤 내용이 바뀌면 판단의 근거를 되짚을 수 없다.
2. ID는 `ev-kev-<CVE>`로 고정하고 이력 테이블을 따로 둔다 — ID를 읽기 쉽고 이력도 남는다 / ID만으로는 어느 내용을 인용했는지 알 수 없다. 인용하는 쪽마다 시각을 함께 남겨야 하고, 하나라도 빠뜨리면 그 인용이 어느 내용이었는지 알 수 없다.
3. 내용이 바뀔 때마다 ID가 다른 근거를 새로 넣는다 — ID 하나로 내용이 정해진다 / 행이 쌓인다. 지금 맞는 근거가 무엇인지는 따로 적어야 한다.

## 결정

3번으로 한다. 2번이면 분석 결과와 평가 데이터처럼 근거를 인용하는 쪽마다 시각을 챙겨야 한다. 그 일을 인용하는 쪽에 맡기지 않고 저장하는 쪽 한 곳에서 끝낸다.

- ID에 내용 해시를 넣는다: `ev-<소스>-<CVE>-<내용 SHA-256 앞 12자리>`. 순번과 달리 같은 내용이면 어느 DB에서나 ID가 같아서, 평가 데이터가 인용한 ID를 다른 환경에서도 쓸 수 있다. 앞 12자리가 겹치면 저장할 때 예외가 난다.
- `evidence`의 수정과 삭제는 DB 트리거로 막는다. 코드의 약속으로만 두지 않는다.
- 어느 때 어느 근거가 맞았는지는 `cve_observation`에 구간으로 적는다. 소스와 CVE마다 지금 것은 하나다. 내용이 같으면 확인한 시각만 고친다.
- 원문 전체가 아니라 판단에 쓰는 필드만 넣는다. 참조 링크 하나가 늘었다고 새 근거가 생기지 않는다.

## 결과

- 무엇을 저장하느냐가 행이 느는 속도를 정한다. EPSS 백분위는 이 때문에 뺐다. 다른 CVE의 점수가 바뀌어도 함께 움직이는 값이라서다. 2026-12-21과 22일의 파일을 견주니 KEV 등재 CVE 1,862건<!-- src: ../../experiments/probe-vulnerability-feeds/results/epss-daily-change.json :: kevCves.inBothFiles --> 가운데 확률이 바뀐 것은 34건<!-- src: ../../experiments/probe-vulnerability-feeds/results/epss-daily-change.json :: kevCves.probabilityChanged -->, 백분위가 바뀐 것은 1,183건<!-- src: ../../experiments/probe-vulnerability-feeds/results/epss-daily-change.json :: kevCves.percentileChanged -->이었다([실험](../../experiments/probe-vulnerability-feeds/README.md)). 백분위가 필요하면 그날의 파일에서 읽는다.
- 저장하는 필드나 JSON을 만드는 방법을 바꾸면 내용이 같아도 해시가 달라져, 대상 CVE마다 새 근거가 한 번씩 생긴다.
- 트리거는 테이블 전체에 걸려 WAF 로그 근거도 고치거나 지울 수 없다. 오래된 근거를 치우는 방법은 정하지 않았다. 필요해지면 새 ADR로 정한다.
- "KEV에 없음"은 근거만 보고 말할 수 없다. 그 시점의 파일을 빠짐없이 읽었는지 `collection_run`도 함께 봐야 한다.
