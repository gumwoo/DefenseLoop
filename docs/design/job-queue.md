# 작업 큐

분석·적용·검증 같은 작업을 PostgreSQL `job` 테이블로 나눠 처리하는 규칙이다.

- 구현은 [`JobQueue`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/jobs/JobQueue.java), 테이블은 [`V1__core_schema.sql`](../../services/control-plane/src/main/resources/db/migration/V1__core_schema.sql)의 `job`이다. 실행 시각(`run_after`)은 [`V5__policy_change.sql`](../../services/control-plane/src/main/resources/db/migration/V5__policy_change.sql)에서 더했다.
- 이 큐를 쓰는 것은 WAF와 [네트워크 정책](network-policy-response.md)의 [적용 워커](response-worker.md)와, 분석 에이전트를 부르는 [`ANALYZE` 워커](analysis-agent.md#워커가-지키는-것)다. 서로 다른 작업 종류만 가져간다.
- 설계 배경(SKIP LOCKED만으로는 장애 복구가 안 되는 이유, lease·heartbeat·펜싱·reconcile)은 기획서 v0.4 10절과 기술선택 근거 4-4절에 있다. 이 문서는 지금 코드가 하는 일과 이 코드를 부르는 쪽이 지킬 규칙을 적는다. 워커가 죽었을 때 이어받는 규칙(heartbeat, 재청구, 의도 기록, 대조)과 정한 값은 [작업 복구](job-recovery.md)에 있다.

## 상태

`READY → RUNNING → SUCCEEDED` 또는 `FAILED`. 끝난 작업은 다시 실행하지 않는다. 끝나지 않은 채 lease가 지난 `RUNNING` 작업은 상태를 그대로 두고 시도 번호만 올려 다시 청구한다. `READY`로 돌아가는 길은 없다.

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

- `claim(kinds, owner, lease)`는 `kinds` 가운데 실행 시각이 됐고(`run_after <= now()`) 가장 먼저 들어온(`created_at`) `READY` 작업 하나를 가져온다. lease가 지난 `RUNNING` 작업도 같은 순서로 함께 고른다. 미룬 작업은 다른 작업을 막지 않는다.
  - 최대 시도를 다 쓴 작업(`attempt = max_attempts`)은 고르지 않는다. 고르면 `job_attempt_within_max` CHECK 위반으로 청구 문장 전체가 실패한다. 이런 작업은 `findExhausted`로 찾아 `failExhausted`로 끝낸다([작업 복구](job-recovery.md#재청구)).
  - `created_at`은 넣은 트랜잭션의 시작 시각(`now()`)이다. 한 트랜잭션에서 넣은 작업끼리는 값이 같아서 그 사이 순서는 정해지지 않는다. 순서가 필요해지면 새 마이그레이션으로 기준을 더한다.
  - `SELECT … FOR UPDATE SKIP LOCKED`로 다른 트랜잭션이 잠근 행은 기다리지 않고 건너뛴다.
  - 같은 문장에서 `RUNNING`으로 바꾸고, `attempt`를 1 올리고, `lease_owner`와 `lease_expires_at`을 기록한다.
- 호출한 쪽 트랜잭션과 상관없이 따로 커밋한다(`REQUIRES_NEW`). 작업은 DB 트랜잭션 밖에서 외부 호출과 대기를 하므로 청구 트랜잭션을 그동안 열어 둘 수 없고, lease 기록이 남아 있어야 한다(기획서 10절).
- `claim`은 트랜잭션 밖에서 부른다. 트랜잭션 안에서 부르면 연결을 하나 더 쓰고, 호출한 쪽이 롤백해도 청구는 남는다. 그 작업을 처리하지 않으면 lease가 지날 때까지 `RUNNING`으로 남고 시도 하나를 쓴다.
- `lease_expires_at`은 DB 시계(`now() + lease`)로 정하고, 지났는지도 DB 시계로 본다. 워커마다 시계가 달라도 상관없다.
- 처리하는 동안에는 `startHeartbeat`가 띄운 스레드가 lease를 늘린다. 처리가 끝나면 예외가 났더라도 닫는다. 닫지 않으면 끝내지 못한 작업을 아무도 다시 가져가지 못한다.
- `lease`는 1초 이상이어야 한다. DB interval은 마이크로초 단위라 그보다 아주 짧으면 길이가 0이 된다.
- 워커는 자기가 처리할 `kind`만 청구한다. 모듈마다 자기 작업 종류를 가져가게 하려는 것이다. 어느 역할의 프로세스에서 어느 워커가 도는지는 [역할별로 나눠 띄우기](process-roles.md)에 있다. 실행기 둘은 DB 계정으로도 나뉘어 서로의 작업을 보지 못한다([DB 계정](process-roles.md#db-계정)).

## 완료와 펜싱

- `succeed(lease)`와 `fail(lease, error)`, 기한을 늘리는 `extend(lease, length)`는 `WHERE id = ? AND state = 'RUNNING' AND lease_owner = ? AND attempt = ?` 조건으로만 작업을 바꾼다.
  - 결과가 `false`면 이 lease로는 바꿀 수 없다. 이미 끝났거나, 다른 시도로 넘어갔거나, 청구된 적이 없거나, 없는 작업이다. 이 시도의 결과는 반영하지 않아야 한다.
  - lease 만료 시각은 보지 않는다. 만료됐어도 아무도 다시 가져가지 않았다면 이 시도가 유일한 시도이기 때문이다. 다시 가져가면 `attempt`가 바뀌므로 완료가 막힌다.
- 호출한 쪽 트랜잭션에 참여한다. 사건 상태 전이와 묶는 일은 워커를 둔 모듈이 자기 트랜잭션에서 한다. 적용·재검증·롤백은 `response` 모듈이다([ADR-001](../adr/ADR-001-response-module.md)). 묶을 때는 다음 순서를 따른다.
  1. 사건 행을 먼저 잠그고 상태를 확인한다. 작업 행은 그다음에 잠근다. 순서가 섞이면 같은 작업을 쥔 두 시도가 서로를 기다린다.
  2. 같은 트랜잭션에서 `succeed(lease)`(또는 `fail`)를 부르고, `true`일 때만 `IncidentTransitions.transition(...)`을 부른다. 작업을 끝내지 않으면서 옮길 때는 `extend`로 lease를 확인한다.
  3. 결과가 `APPLIED`면 커밋한다. 작업 행 잠금이 커밋까지 유지되므로, 그 사이 다른 워커가 이 작업을 가져갈 수 없다(재청구도 `SKIP LOCKED`로 가져간다).
  4. `TARGET_BUSY`면 사건은 그대로다. 같은 자산을 다른 사건이 바꾸는 중이라 나중에 다시 해야 한다. 같은 트랜잭션에서 이 작업을 끝내고 같은 내용의 작업을 지연 등록한다. 둘을 나누면 다시 할 작업이 사라질 수 있다.
  5. `STALE`·`NOT_FOUND`면 롤백한 뒤, 새 트랜잭션에서 `fail(lease, 사유)`로 작업을 끝낸다. 다시 하지 않는다. `STALE`은 다른 작업이 먼저 옮긴 것이므로 그 결과를 따르고([사건 상태 머신](incident-state-machine.md)의 "전이 규칙"), `NOT_FOUND`는 다시 해도 결과가 같다. 롤백하면 작업이 `RUNNING`으로 돌아가므로 같은 lease로 `fail`할 수 있다. 1번처럼 사건 행을 먼저 잠그고 상태를 확인하면 `STALE`은 나지 않는다. 적용 워커는 외부 호출을 하기 전과 결과를 반영할 때마다 이렇게 하고, 상태나 대응안이 다르면 전이하지 않고 `fail`한다.
- 작업 상태 변화는 `audit_log`에 남기지 않는다. 스키마 주석("상태 전이는 모두 여기 남긴다", `subject_type` 예시의 `job`)과 다르게 정한 것이다.
  - `job` 행에 청구한 워커(`lease_owner`), 시도 번호(`attempt`), 실패 사유(`last_error`)가 남는다. 단 마지막 시도의 것만 남는다. `succeed`는 `last_error`를 비우고, 재청구는 `lease_owner`를 덮어쓴다.
  - 작업이 사건에 미친 변화는 사건 상태 전이로 감사 로그에 남는다.

## 아직 정하지 않은 것

- 작업 상태 변화를 감사 로그에 남길지. 지금은 몇 번째 시도에서 끝났는지만 `job` 행에 있고, 앞 시도가 왜 끝나지 않았는지는 앱 로그에만 있다. 분석 작업의 이유는 [`model_call`](analysis-agent.md#호출-기록)에 있다.
