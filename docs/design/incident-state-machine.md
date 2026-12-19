# 사건 상태 머신

사건(incident) 하나가 탐지부터 해결·롤백까지 거치는 상태와 전이 규칙이다.

- 기준은 코드 [`IncidentState`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/incident/IncidentState.java)다. 이 문서의 전이표와 그림은 `IncidentStateTest`가 코드와 대조하므로, 한쪽만 바꾸면 테스트가 실패한다.
- DB는 상태 이름만 CHECK 제약으로 검사한다([`V1__core_schema.sql`](../../services/control-plane/src/main/resources/db/migration/V1__core_schema.sql)). 어떤 전이가 허용되는지는 애플리케이션이 판단한다.
- 상태 이름과 기본 흐름은 기획서 v0.4 5절을 따른다.

## 상태

| 상태              | 뜻                                                         |
| ----------------- | ---------------------------------------------------------- |
| `DETECTED`        | 탐지 이벤트가 사건으로 등록됨                              |
| `TRIAGED`         | 자산을 특정하고 근거를 붙여 분석할 준비가 됨               |
| `PROPOSED`        | 분석 결과(템플릿, 대상 자산)가 계약 스키마를 통과해 저장됨 |
| `VALIDATED`       | 결정적 검증기를 통과함                                     |
| `APPROVED`        | 사람이 승인함                                              |
| `APPLYING`        | 실행기가 대상 정책을 바꾸는 중                             |
| `VERIFYING`       | 전파를 확인하고 재검증하는 중                              |
| `RESOLVED`        | 재검증을 통과함                                            |
| `ROLLING_BACK`    | 변경 전 스냅샷으로 되돌리는 중                             |
| `ROLLED_BACK`     | 되돌림을 마침(종료 상태)                                   |
| `MANUAL_REQUIRED` | 자동 처리를 멈추고 사람이 처리함                           |

## 전이표

| 현재              | 다음              | 언제                                                                              |
| ----------------- | ----------------- | --------------------------------------------------------------------------------- |
| `DETECTED`        | `TRIAGED`         | 자산을 특정하고 근거를 붙임                                                       |
| `DETECTED`        | `MANUAL_REQUIRED` | 자산을 특정할 수 없음                                                             |
| `TRIAGED`         | `PROPOSED`        | 분석 결과가 계약 스키마를 통과함                                                  |
| `TRIAGED`         | `MANUAL_REQUIRED` | 분석 실패·타임아웃, 모델이 `MANUAL_REQUIRED`를 고름, 근거 없음                    |
| `PROPOSED`        | `VALIDATED`       | 결정적 검증 통과(근거 ID 실재, 허용 템플릿, 대상 소유, 변경 크기)                 |
| `PROPOSED`        | `MANUAL_REQUIRED` | 결정적 검증 실패                                                                  |
| `VALIDATED`       | `APPROVED`        | 승인자가 승인                                                                     |
| `VALIDATED`       | `MANUAL_REQUIRED` | 승인자가 반려                                                                     |
| `APPROVED`        | `APPLYING`        | 대상 자산 잠금을 얻음                                                             |
| `APPROVED`        | `MANUAL_REQUIRED` | 적용 전에 사람이 중단함                                                           |
| `APPLYING`        | `VERIFYING`       | 적용 성공, 또는 재수행 전 대조(reconcile)로 이미 반영된 것을 확인                 |
| `APPLYING`        | `PROPOSED`        | 승인 당시 기준 사양 해시와 현재 사양 해시가 다름(다시 검증·승인)                  |
| `APPLYING`        | `MANUAL_REQUIRED` | `LockToken` 충돌 재시도 실패, reconcile 결과가 어느 사양과도 다름, 최대 시도 초과 |
| `VERIFYING`       | `RESOLVED`        | 재검증 통과                                                                       |
| `VERIFYING`       | `ROLLING_BACK`    | 재검증 실패 기준에 도달                                                           |
| `VERIFYING`       | `MANUAL_REQUIRED` | 전파 확인 최대 대기 시간 초과                                                     |
| `RESOLVED`        | `ROLLING_BACK`    | 승인된 롤백 요청                                                                  |
| `ROLLING_BACK`    | `ROLLED_BACK`     | 스냅샷으로 되돌리고 해시를 확인함                                                 |
| `ROLLING_BACK`    | `MANUAL_REQUIRED` | 현재 사양이 우리가 적용한 사양과 달라 자동 롤백하지 않음                          |
| `MANUAL_REQUIRED` | `TRIAGED`         | 사람이 재분석을 요청                                                              |
| `MANUAL_REQUIRED` | `RESOLVED`        | 사람이 처리 완료로 닫음                                                           |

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

- 전이는 `UPDATE incident SET state = :next … WHERE id = :id AND state = :expected`로만 한다. 바뀐 행이 0이면 다른 작업이 먼저 옮긴 것이므로 그 결과를 따른다.
- 모든 전이는 같은 트랜잭션에서 `audit_log`에 `from_state`, `to_state`, `actor`, `reason`을 남긴다. `MANUAL_REQUIRED`로 갈 때 직전 상태는 이 `from_state`로 보존된다.
- 리소스 잠금: 대상 자산 하나에 `APPLYING`·`VERIFYING`·`ROLLING_BACK` 사건은 하나만 있을 수 있다. DB의 부분 유니크 인덱스(`incident_one_change_per_target`)가 막으므로, `APPROVED → APPLYING`이 이 인덱스에 걸리면 사건은 `APPROVED`에 머물고 나중에 다시 시도한다.
- 이 구간의 사건은 `target_asset_id`가 반드시 있다(`incident_changing_has_target`). NULL이면 유니크 인덱스를 빠져나가기 때문이다.

## 기획서에 없어서 v1에서 정한 것

- 반려를 별도 상태로 두지 않고 `VALIDATED → MANUAL_REQUIRED`로 처리한다.
- 잠금 구간을 기획서의 "APPLYING 작업 하나"보다 넓혀 `VERIFYING`·`ROLLING_BACK`까지 포함한다. 재검증하는 동안 같은 자산이 바뀌면 재검증 결과를 믿을 수 없기 때문이다.
- `RESOLVED → ROLLING_BACK`을 둔다. 롤백 API(`POST /api/response-plans/{id}/rollback`)를 해결된 사건에도 쓸 수 있게 하기 위해서다.
- `MANUAL_REQUIRED`에서 나가는 길은 재분석(`TRIAGED`)과 사람이 닫기(`RESOLVED`) 두 가지다.

## 아직 정하지 않은 것

- `ROLLED_BACK` 뒤에 다시 대응해야 할 때의 처리. `incident.dedup_key`가 유니크라 같은 탐지로 새 사건을 만들 수 없다. 2단계에서 상태 전이를 구현할 때 정한다.
