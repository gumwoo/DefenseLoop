package io.github.gumwoo.defenseloop.incident;

import java.util.UUID;

/**
 * 사람이 대응안을 승인했다. 승인과 같은 트랜잭션에서 발행한다. 동기로 받는 쪽이 실패하면 승인도 롤백된다.
 *
 * @param planId 승인한 대응안({@code analysis_result.id})
 */
public record PlanApproved(UUID incidentId, UUID planId) {}
