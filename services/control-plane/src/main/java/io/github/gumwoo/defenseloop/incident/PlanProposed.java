package io.github.gumwoo.defenseloop.incident;

import java.util.UUID;

/**
 * 분석 결과가 검증 규칙을 통과해 대응안이 됐다. 사건을 PROPOSED로 옮긴 트랜잭션에서 발행한다. 동기로 받는 쪽이 실패하면 분석 결과도 저장되지 않는다.
 *
 * @param planId 대응안({@code analysis_result.id})
 */
public record PlanProposed(UUID incidentId, UUID planId) {}
