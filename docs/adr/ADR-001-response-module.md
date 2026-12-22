# ADR-001 · 적용·재검증·롤백 워커를 새 모듈 `response`에 둔다

- 날짜: 2026-12-22
- 상태: 승인
- 관련: [작업 큐](../design/job-queue.md)의 "완료와 펜싱", [상태 머신](../design/incident-state-machine.md), [WAF 어댑터](../design/waf-adapter.md)

## 배경

3단계부터 워커가 승인된 대응을 WAF에 적용하고 사건 상태를 옮긴다. 이때 `JobQueue.succeed`와 `IncidentTransitions.transition`을 한 트랜잭션에 묶어야 한다. 나누면 lease를 잃은 워커가 사건을 옮기거나, 작업은 끝났는데 사건이 그대로 남는다.

지금은 둘을 함께 부를 수 있는 모듈이 없다. `jobs`는 아무 데도 의존하지 않고, `incident`는 `jobs`를 모르고, `execution`은 `validation`만 안다. 모듈 경계는 `package-info.java`의 `allowedDependencies`로 정하고 테스트가 검사하므로, 어느 하나는 바꿔야 한다.

지켜야 할 조건은 둘이다.

- `analysis`(모델 출력을 받는 쪽)에서 `execution`으로 가는 길이 없어야 한다.
- 순환 의존이 없어야 한다.

## 선택지

1. 새 모듈 `response`가 `jobs`, `incident`, `execution`, `validation`에 의존한다 — 기존 모듈의 허용 의존을 바꾸지 않는다. WAF를 바꾸는 코드는 사건과 작업을 계속 모른다 / 모듈이 하나 는다.
2. `execution`에 `jobs`, `incident`를 허용한다 — 모듈이 늘지 않는다 / WAF 어댑터가 사건 상태까지 바꿀 수 있게 된다. 어댑터를 읽거나 시험할 때 사건과 작업까지 따라온다.
3. `jobs`가 `incident`에 의존한다 — 큐가 완료와 전이를 한 번에 처리한다 / 승인할 때 `incident`가 작업을 등록하려고 `jobs`를 부르면 순환 의존이 된다. 큐가 사건을 알게 돼 사건과 상관없는 작업(수집 등)에 맞지 않는다.

## 결정

1번으로 한다. `response`에 적용·재검증·롤백 워커를 두고, 작업 완료와 사건 전이를 이 모듈의 트랜잭션에서 묶는다.

- `execution`은 정책을 조회·적용·검증·롤백하는 일만 한다. 언제 부를지, 결과를 어느 상태로 옮길지는 `response`가 정한다.
- `jobs`는 계속 아무 모듈에도 의존하지 않는다. 다른 워커가 생겨도 같은 방식을 따른다. 워커를 둔 모듈이 `jobs`에 의존하고, 자기 트랜잭션에서 `succeed` 뒤에 전이한다.
- `analysis`의 허용 의존에 `response`를 넣지 않는다.

## 결과

- `execution`은 DB 없이 시험할 수 있다.
- 승인할 때 적용 작업을 등록하는 방법이 남는다. `incident`는 `response`를 부를 수 없다(순환). 승인 이벤트를 `response`가 같은 트랜잭션에서 동기로 받아 `JobQueue.enqueue`를 부르는 안을 먼저 검토한다. 워커를 만들 때 정한다.
- 다시 검토할 조건: `response`가 WAF 말고 GitOps·NetworkPolicy 대응까지 맡으면서 대상마다 절차가 크게 달라질 때.
