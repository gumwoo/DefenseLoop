package io.github.gumwoo.defenseloop.audit;

import java.time.Instant;

/** audit_log에서 읽은 기록 한 줄. 위치와 시각 밖의 필드 뜻은 {@link AuditEntry}와 같다. */
public record AuditRecord(
        AuditPosition position,
        Instant occurredAt,
        String actor,
        String action,
        String subjectType,
        String subjectId,
        String fromState,
        String toState,
        String reason) {}
