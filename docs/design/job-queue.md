# 작업 큐

분석·적용·검증 같은 작업을 PostgreSQL `job` 테이블로 나눠 처리하는 규칙이다.

- 구현은 [`JobQueue`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/jobs/JobQueue.java), 테이블은 [`V1__core_schema.sql`](../../services/control-plane/src/main/resources/db/migration/V1__core_schema.sql)의 `job`이다. 실행 시각(`run_after`)은 [`V5__policy_change.sql`](../../services/control-plane/src/main/resources/db/migration/V5__policy_change.sql)에서 더했다.
- 지금 이 큐를 쓰는 것은 [적용 워커](response-worker.md)뿐이다.
- 설계 배경(SKIP LOCKED만으로는 장애 복구가 안 되는 이유, lease·heartbeat·펜싱·reconcile)은 기획서 v0.4 10절과 기술선택 근거 4-4절에 있다. 이 문서는 지금 코드가 하는 일, 이 코드를 부르는 쪽이 지킬 규칙, 아직 남은 일을 적는다.

## 상태

`READY → RUNNING → SUCCEEDED` 또는 `FAILED`. 지금은 끝난 작업이 다시 `READY`로 돌아가지 않는다.

## 등록

- `enqueue(kind, incidentId, idempotencyKey, payload)`는 `READY` 작업을 넣는다. 마지막 인자로 `delay`를 주면 그만큼 지난 뒤에 청구할 수 있다(`run_after = now() + delay`, 트랜잭션이 시작한 시각 기준).
  - WAF 전파 확인처럼 기다렸다가 할 일은 작업 안에서 기다리지 않고, 지금 작업을 끝내면서 다음 작업을 지연 등록한다. 둘은 한 트랜잭션이다.
- 호출한 쪽에 트랜잭션이 있으면 거기에 참여한다. 사건 상태 전이와 다음 작업 등록을 한 트랜잭션에 묶을 수 있다.
  - 결과를 돌려받으면 호출한 쪽 트랜잭션을 계속 쓸 수 있다. 예외(인자 오류, 없는 사건 ID 같은 제약 위반)가 나면 호출한 쪽 트랜잭션은 롤백만 할 수 있다. `succeed`·`fail`도 같다.
- `idempotencyKey`가 같은 작업이 이미 있으면 새로 넣지 않고 그 작업의 ID를 돌려준다. 이때 `kind`·`incidentId`·`payload`가 같은지는 확인하지 않는다.
  - `ON CONFLICT DO NOTHING`이라 키가 겹쳐도 유니크 위반 오류가 나지 않는다.
  - 다른 트랜잭션이 같은 키로 넣고 아직 커밋하지 않았으면, 그 트랜잭션이 끝날 때까지 기다린다. 그쪽이 커밋하면 그 작업의 ID를, 롤백하면 새로 넣은 작업의 ID를 돌려준다.
  - READ COMMITTED(PostgreSQL 기본)를 전제로 한다. 호출한 쪽이 REPEATABLE READ 이상이면 같은 키를 동시에 등록할 때 직렬화 실패 예외가 난다.
- `idempotencyKey`가 null이면 중복을 막지 않는다. 빈 문자열은 받지 않는다(모든 작업이 같은 키를 쓰게 되므로).

## 청구

- `claim(kinds, owner, lease)`는 `kinds` 가운데 실행 시각이 됐고(`run_after <= now()`) 가장 먼저 들어온(`created_at`) `READY` 작업 하나를 가져온다. 미룬 작업은 다른 작업을 막지 않는다.
  - `created_at`은 넣은 트랜잭션의 시작 시각(`now()`)이다. 한 트랜잭션에서 넣은 작업끼리는 값이 같아서 그 사이 순서는 정해지지 않는다. 순서가 필요해지면 새 마이그레이션으로 기준을 더한다.
  - `SELECT … FOR UPDATE SKIP LOCKED`로 다른 트랜잭션이 잠근 행은 기다리지 않고 건너뛴다.
  - 같은 문장에서 `RUNNING`으로 바꾸고, `attempt`를 1 올리고, `lease_owner`와 `lease_expires_at`을 기록한다.
- 호출한 쪽 트랜잭션과 상관없이 따로 커밋한다(`REQUIRES_NEW`). 작업은 DB 트랜잭션 밖에서 외부 호출과 대기를 하므로 청구 트랜잭션을 그동안 열어 둘 수 없고, lease 기록이 남아 있어야 한다(기획서 10절).
- `claim`은 트랜잭션 밖에서 부른다. 트랜잭션 안에서 부르면 연결을 하나 더 쓰고, 호출한 쪽이 롤백해도 청구는 남는다. 그 작업을 처리하지 않으면 `RUNNING`으로 남는다.
- `lease_expires_at`은 DB 시계(`now() + lease`)로 정한다. 4단계에서 만료를 판단할 때도 DB 시계만 보면 되므로, 워커마다 시계가 달라도 상관없다.
- `lease`는 1초 이상이어야 한다. DB interval은 마이크로초 단위라 그보다 아주 짧으면 길이가 0이 된다.
- 워커는 자기가 처리할 `kind`만 청구한다. 모듈마다 자기 작업 종류를 가져가게 하려는 것이다.

## 완료와 펜싱

- `succeed(lease)`와 `fail(lease, error)`는 `WHERE id = ? AND state = 'RUNNING' AND lease_owner = ? AND attempt = ?` 조건으로만 작업을 끝낸다.
  - 결과가 `false`면 이 lease로는 끝낼 수 없다. 이미 끝났거나, 다른 시도로 넘어갔거나, 청구된 적이 없거나, 없는 작업이다. 이 시도의 결과는 반영하지 않아야 한다.
  - lease 만료 시각은 보지 않는다. 만료됐어도 아무도 다시 가져가지 않았다면 이 시도가 유일한 시도이기 때문이다. 다시 가져가면 `attempt`가 바뀌므로 완료가 막힌다.
- 호출한 쪽 트랜잭션에 참여한다. 사건 상태 전이와 묶는 일은 워커를 둔 모듈이 자기 트랜잭션에서 한다. 적용·재검증·롤백은 `response` 모듈이다([ADR-001](../adr/ADR-001-response-module.md)). 묶을 때는 다음 순서를 따른다.
  1. 같은 트랜잭션에서 `succeed(lease)`(또는 `fail`)를 먼저 부른다.
  2. `true`일 때만 `IncidentTransitions.transition(...)`을 부른다.
  3. 결과가 `APPLIED`면 커밋한다. 작업 행 잠금이 커밋까지 유지되므로, 그 사이 다른 워커가 이 작업을 가져갈 수 없다(4단계 재청구도 `SKIP LOCKED`로 가져간다는 전제).
  4. `TARGET_BUSY`면 사건은 그대로다. 같은 자산을 다른 사건이 바꾸는 중이라 나중에 다시 해야 한다. 같은 트랜잭션에서 이 작업을 끝내고 같은 내용의 작업을 지연 등록한다. 둘을 나누면 다시 할 작업이 사라질 수 있다.
  5. `STALE`·`NOT_FOUND`면 롤백한 뒤, 새 트랜잭션에서 `fail(lease, 사유)`로 작업을 끝낸다. 다시 하지 않는다. `STALE`은 다른 작업이 먼저 옮긴 것이므로 그 결과를 따르고([사건 상태 머신](incident-state-machine.md)의 "전이 규칙"), `NOT_FOUND`는 다시 해도 결과가 같다. 롤백하면 작업이 `RUNNING`으로 돌아가므로 같은 lease로 `fail`할 수 있다. 사건 행을 먼저 잠그고 상태를 확인하면 `STALE`은 나지 않는다. 적용 워커는 규칙을 정할 때(`PLAN`), 적용을 시작할 때(`APPLY`), 요청 세트를 보내기 전(`BASELINE`, `CONFIRM_PROPAGATION`), 정책을 쓰기 전(`CHANGE_POLICY`, `ROLLBACK`), 결과를 반영할 때(`BASELINE`, `CONFIRM_PROPAGATION`, `REVERIFY`) 이렇게 하고, 상태가 다르면 전이하지 않고 `fail`한다.
- 작업 상태 변화는 `audit_log`에 남기지 않는다. 스키마 주석("상태 전이는 모두 여기 남긴다", `subject_type` 예시의 `job`)과 다르게 정한 것이다.
  - `job` 행에 청구한 워커(`lease_owner`), 시도 번호(`attempt`), 실패 사유(`last_error`)가 남는다. 단 마지막 시도의 것만 남는다. `succeed`는 `last_error`를 비우고, 4단계 재청구는 `lease_owner`를 덮어쓴다.
  - 작업이 사건에 미친 변화는 사건 상태 전이로 감사 로그에 남는다.

## 아직 하지 않은 것(4단계 "작업 복구")

- heartbeat: lease 기간의 1/3 주기로 `WHERE id = ? AND state = 'RUNNING' AND lease_owner = ? AND attempt = ?` 조건으로 기한을 연장한다. 기획서 10절의 조건에 `state`를 더했다. `state` 조건이 없으면 시도 번호를 바꾸지 않고 끝낸 작업에도 연장이 성공해, 워커가 lease를 잃은 것을 알 수 없다.
- lease가 지난 `RUNNING` 작업의 재청구.
  - heartbeat 없이 재청구만 붙이면, 살아 있지만 느린 워커의 작업을 다른 워커가 가져가 외부 호출이 두 번 날 수 있다. 그래서 heartbeat·의도 기록·reconcile과 함께 붙인다.
  - 그때까지 워커가 죽거나, 청구한 쪽이 결과를 커밋하지 않고 끝나면 그 작업은 `RUNNING`으로 남는다.
- 재시도와 최대 시도 초과 처리.
  - `attempt = max_attempts`인 작업을 청구 대상에서 빼야 한다. 빼지 않으면 `job_attempt_within_max` CHECK 위반으로 청구 문장 전체가 실패한다. 그 작업이 청구 대상 kind들 가운데 가장 오래된 `READY` 작업인 동안, 그 kind를 넣은 청구는 모두 실패한다. 지금은 `READY` 작업이 등록으로만 생기고 그때 `attempt`는 0이라 이런 행이 생기지 않는다.
  - 최대 시도를 넘은 작업의 사건은 `MANUAL_REQUIRED`로 보낸다(기획서 10절).
- 외부 호출 전 의도 기록과 재수행 전 실제 상태 대조(reconcile).

## 아직 정하지 않은 것

- 작업 상태 변화를 감사 로그에 남길지. 재시도가 붙어 시도마다의 기록이 필요해지면 다시 정한다.
