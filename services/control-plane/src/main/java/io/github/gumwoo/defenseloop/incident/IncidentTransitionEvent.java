package io.github.gumwoo.defenseloop.incident;

import io.github.gumwoo.defenseloop.audit.AuditRecord;
import java.time.Instant;

/**
 * SSE {@code incident-transition} 이벤트의 data.
 *
 * @param sequence 같은 사건 안에서 클수록 나중 전이다. 스트림 순서는 같은 사건 안에서도 전이 순서와 다를 수 있으므로 이 값으로 정한다. 사건끼리는 비교하지 않는다.
 */
record IncidentTransitionEvent(
        String incidentId,
        long sequence,
        String fromState,
        String toState,
        String actor,
        String reason,
        Instant occurredAt) {

    static IncidentTransitionEvent from(AuditRecord record) {
        return new IncidentTransitionEvent(
                record.subjectId(),
                record.position().id(),
                record.fromState(),
                record.toState(),
                record.actor(),
                record.reason(),
                record.occurredAt());
    }
}
