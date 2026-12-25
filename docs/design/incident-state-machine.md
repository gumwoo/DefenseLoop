# 사건 상태 머신

사건(incident) 하나가 탐지부터 해결·롤백까지 거치는 상태와 전이 규칙이다.

- 기준은 코드 [`IncidentState`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentState.java)다. 이 문서의 전이표와 그림은 `IncidentStateTest`가 코드와 대조하므로, 한쪽만 바꾸면 테스트가 실패한다.
- DB는 상태 이름만 CHECK 제약으로 검사한다([`V1__core_schema.sql`](../../services/control-plane/src/main/resources/db/migration/V1__core_schema.sql)). 어떤 전이가 허용되는지는 애플리케이션이 판단한다.
- 상태 이름과 기본 흐름은 기획서 v0.4 5절을 따른다.

## 상태

| 상태              | 뜻                                                                          |
| ----------------- | --------------------------------------------------------------------------- |
| `DETECTED`        | 탐지 이벤트가 사건으로 등록됨                                               |
| `TRIAGED`         | 자산을 특정하고 근거를 붙여 분석할 준비가 됨                                |
| `PROPOSED`        | 분석 결과가 계약 스키마를 통과해 저장되고, control-plane이 대상 자산을 정함 |
| `VALIDATED`       | 결정적 검증기를 통과하고, 바꿀 규칙이 정해짐                                |
| `APPROVED`        | 사람이 승인함                                                               |
| `APPLYING`        | 바꾸기 전 기준을 재고 대상 정책을 바꾸는 중                                 |
| `VERIFYING`       | 전파를 확인하고 재검증하는 중                                               |
| `RESOLVED`        | 재검증을 통과했거나, 사람이 처리를 끝내고 닫음                              |
| `ROLLING_BACK`    | 변경 전 스냅샷으로 되돌리는 중                                              |
| `ROLLED_BACK`     | 되돌림을 마침(종료 상태)                                                    |
| `MANUAL_REQUIRED` | 자동 처리를 멈추고 사람이 처리함                                            |

## 전이표

| 현재              | 다음              | 언제                                                                                                                                                                                        |
| ----------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DETECTED`        | `TRIAGED`         | 자산을 특정하고 근거를 붙임                                                                                                                                                                 |
| `DETECTED`        | `MANUAL_REQUIRED` | 자산을 특정할 수 없음                                                                                                                                                                       |
| `TRIAGED`         | `PROPOSED`        | 분석 결과가 계약 스키마를 통과함                                                                                                                                                            |
| `TRIAGED`         | `MANUAL_REQUIRED` | 분석 결과가 계약 스키마를 통과하지 못함, 분석 결과가 `MANUAL_REQUIRED`나 `NO_ACTION`을 고름, 붙은 근거가 없음(분석을 요청하기 전에 확인), 대상 자산을 정할 수 없음                          |
| `PROPOSED`        | `VALIDATED`       | [결정적 검증](plan-validation.md)을 통과하고 [바꿀 규칙](rule-planning.md)을 정함                                                                                                           |
| `PROPOSED`        | `MANUAL_REQUIRED` | 결정적 검증 실패, 바꿀 규칙을 정할 수 없음, 최대 시도 초과                                                                                                                                  |
| `VALIDATED`       | `APPROVED`        | 승인자가 승인                                                                                                                                                                               |
| `VALIDATED`       | `MANUAL_REQUIRED` | 승인자가 반려                                                                                                                                                                               |
| `APPROVED`        | `APPLYING`        | 대상 자산 잠금을 얻음                                                                                                                                                                       |
| `APPROVED`        | `MANUAL_REQUIRED` | 적용 전에 사람이 중단함, 대상 자산을 바꿀 실행기나 바꿀 내용이 없음, 최대 시도 초과                                                                                                         |
| `APPLYING`        | `VERIFYING`       | 적용 성공, 또는 재수행 전 대조(reconcile)로 이미 반영된 것을 확인                                                                                                                           |
| `APPLYING`        | `PROPOSED`        | 바꿀 규칙을 정할 때의 사양 해시와 현재 사양 해시가 다름, 또는 정한 뒤 정상 요청에 걸린 규칙 목록이 바뀜(다시 정하고 다시 승인)                                                              |
| `APPLYING`        | `MANUAL_REQUIRED` | `LockToken` 충돌 재시도 실패, 현재 정책에 변경분을 적용할 수 없음, 정책을 읽지 못함, reconcile 결과가 어느 사양과도 다름, 최대 시도 초과, 재검증 기준을 재지 못함                           |
| `VERIFYING`       | `RESOLVED`        | 재검증 통과                                                                                                                                                                                 |
| `VERIFYING`       | `ROLLING_BACK`    | 재검증 실패 기준에 도달, 전파 확인 최대 대기 시간 초과                                                                                                                                      |
| `VERIFYING`       | `MANUAL_REQUIRED` | 확인하는 동안 다른 쪽이 정책을 바꿈, 재검증 결과를 알 수 없거나 사람이 판단해야 함, 최대 시도 초과                                                                                          |
| `RESOLVED`        | `ROLLING_BACK`    | 승인된 롤백 요청                                                                                                                                                                            |
| `ROLLING_BACK`    | `ROLLED_BACK`     | 지금 사양이 우리가 적용한 것과 같은지 해시로 보고 스냅샷으로 되돌림, 또는 이미 되돌아간 것을 확인                                                                                           |
| `ROLLING_BACK`    | `MANUAL_REQUIRED` | 현재 사양이 우리가 적용한 사양과 달라 자동 롤백하지 않음, WAF가 되돌리기를 거절함, 최대 시도 초과(되돌린 결과를 모를 수 있음), 전파 대기 시간 초과로 되돌림(켜지지 않은 원인을 사람이 확인) |
| `MANUAL_REQUIRED` | `TRIAGED`         | 사람이 재분석을 요청                                                                                                                                                                        |
| `MANUAL_REQUIRED` | `RESOLVED`        | 사람이 처리 완료로 닫음                                                                                                                                                                     |

```mermaid
stateDiagram-v2
    [*] --> DETECTED
    DETECTED --> TRIAGED
    DETECTED --> MANUAL_REQUIRED
    TRIAGED --> PROPOSED
    TRIAGED --> MANUAL_REQUIRED
    PROPOSED --> VALIDATED
    PROPOSED --> MANUAL_REQUIRED
    VALIDATED --> APPROVED
    VALIDATED --> MANUAL_REQUIRED
    APPROVED --> APPLYING
    APPROVED --> MANUAL_REQUIRED
    APPLYING --> VERIFYING
    APPLYING --> PROPOSED
    APPLYING --> MANUAL_REQUIRED
    VERIFYING --> RESOLVED
    VERIFYING --> ROLLING_BACK
    VERIFYING --> MANUAL_REQUIRED
    RESOLVED --> ROLLING_BACK
    ROLLING_BACK --> ROLLED_BACK
    ROLLING_BACK --> MANUAL_REQUIRED
    MANUAL_REQUIRED --> TRIAGED
    MANUAL_REQUIRED --> RESOLVED
    ROLLED_BACK --> [*]
```

## 전이 규칙

- 표의 사유는 WAF 대응을 기준으로 적었다. [네트워크 정책 대응](network-policy-response.md)은 두 가지가 다르다. 정책이 켜진 것을 확인하지 못해도 그것만으로는 되돌리지 않고, 되돌린 뒤에는 늘 `MANUAL_REQUIRED`로 간다.
- 전이는 `UPDATE incident SET state = :next … WHERE id = :id AND state = :expected`로만 한다. 바뀐 행이 0이면 다른 작업이 먼저 옮긴 것이므로 그 결과를 따른다.
- 모든 전이는 같은 트랜잭션에서 `audit_log`에 `from_state`, `to_state`, `actor`, `reason`을 남긴다. `MANUAL_REQUIRED`로 갈 때 직전 상태는 이 `from_state`로 보존된다.
- 리소스 잠금: 대상 자산 하나에 `APPLYING`·`VERIFYING`·`ROLLING_BACK` 사건은 하나만 있을 수 있다. DB의 부분 유니크 인덱스(`incident_one_change_per_target`)가 막는다. 잠금 구간으로 들어가는 전이(`APPROVED → APPLYING`, `RESOLVED → ROLLING_BACK`)가 이 인덱스에 걸리면 사건은 원래 상태에 머물고 나중에 다시 시도한다.
- 이 구간의 사건은 `target_asset_id`가 반드시 있다(`incident_changing_has_target`). NULL이면 유니크 인덱스를 빠져나가기 때문이다.
- 구현은 [`IncidentTransitions`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentTransitions.java)다.
  - 결과는 네 가지다. `APPLIED`(바꾸고 감사 로그를 남김), `STALE`(다른 작업이 먼저 옮김), `NOT_FOUND`, `TARGET_BUSY`(잠금 인덱스에 걸림)다.
  - 전이표에 없는 전이는 UPDATE 전에 예외로 막는다.
  - 결과를 돌려받으면 호출한 쪽 트랜잭션은 계속 쓸 수 있다. 예외(전이표 위반, CHECK 위반 등)가 나면 호출한 쪽 트랜잭션은 롤백만 할 수 있다.
  - `STALE`은 READ COMMITTED(PostgreSQL 기본)를 전제로 한다. 호출한 쪽이 REPEATABLE READ 이상이면 직렬화 실패 예외가 난다.
  - `now()`는 트랜잭션 시작 시각이다. 한 트랜잭션에서 여러 번 전이하면 `state_changed_at`과 `audit_log.occurred_at`이 같으므로, 순서는 `audit_log.id`로 본다.
  - 호출한 쪽에 트랜잭션이 있으면 거기에 참여한다. 그래서 lease를 확인하는 조건부 UPDATE(`JobQueue.succeed`, [작업 큐](job-queue.md)의 "완료와 펜싱")와 같은 트랜잭션에 묶을 수 있다. 펜싱 조건은 호출한 쪽이 건다. 적용·재검증·롤백에서는 `response` 모듈이 이 둘을 묶는다([ADR-001](../adr/ADR-001-response-module.md)).
  - UPDATE는 savepoint 안에서 실행한다. PostgreSQL은 문장 하나가 실패하면 그 트랜잭션을 더 쓰지 못하는데, savepoint 덕분에 `TARGET_BUSY` 뒤에도 호출한 쪽 트랜잭션을 계속 쓸 수 있다.
  - 감사 기록(`AuditLog.record`)은 트랜잭션 밖에서 부르면 예외가 난다.

## 기획서에 없어서 v1에서 정한 것

- 반려를 별도 상태로 두지 않고 `VALIDATED → MANUAL_REQUIRED`로 처리한다. 승인·반려 API는 [분석 결과 수신과 승인](approval-flow.md)에 있다.
- 잠금 구간을 기획서의 "APPLYING 작업 하나"보다 넓혀 `VERIFYING`·`ROLLING_BACK`까지 포함한다. 재검증하는 동안 같은 자산이 바뀌면 재검증 결과를 믿을 수 없기 때문이다.
- 모델이 끝내 답하지 않은 사건은 `MANUAL_REQUIRED`로 바로 보내지 않고 정해 둔 규칙으로 분석한다([분석 에이전트](analysis-agent.md#끝내-답이-없으면-규칙으로-분석한다)).
- `RESOLVED → ROLLING_BACK`을 둔다. 롤백 API(`POST /api/response-plans/{id}/rollback`)를 해결된 사건에도 쓸 수 있게 하기 위해서다.
- 전파 확인이 최대 대기 시간을 넘기면 변경 전으로 되돌린 뒤 `MANUAL_REQUIRED`로 보낸다. 그대로 두고 넘기면 WAF가 거절한 정책이 남는다([적용 워커](response-worker.md)).
- `MANUAL_REQUIRED`에서 나가는 길은 재분석(`TRIAGED`)과 사람이 닫기(`RESOLVED`) 두 가지다. 닫는 API는 [분석 결과 수신과 승인](approval-flow.md)에 있고, 재분석은 아직 없다.
- `ROLLED_BACK`에서 나가는 길은 두지 않는다. 같은 요청이 다시 오면 새 사건을 만든다([WAF 로그로 사건 만들기](waf-incident.md)).
