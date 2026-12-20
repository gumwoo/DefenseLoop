package io.github.gumwoo.defenseloop.audit;

/**
 * 감사 로그 한 줄.
 *
 * @param actor 사용자 ID 또는 {@code system:<컴포넌트>}
 * @param action 예: {@code INCIDENT_TRANSITION}
 * @param fromState 상태가 없는 기록이면 null
 * @param toState 상태가 없는 기록이면 null
 * @param reason 없으면 null
 */
public record AuditEntry(
        String actor,
        String action,
        String subjectType,
        String subjectId,
        String fromState,
        String toState,
        String reason) {

    public AuditEntry {
        requireText(actor, "actor");
        requireText(action, "action");
        requireText(subjectType, "subjectType");
        requireText(subjectId, "subjectId");
    }

    private static void requireText(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " is required");
        }
    }
}
