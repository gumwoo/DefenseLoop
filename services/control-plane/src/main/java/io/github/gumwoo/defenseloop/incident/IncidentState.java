package io.github.gumwoo.defenseloop.incident;

import java.util.Map;
import java.util.Set;

/**
 * 사건 상태와 허용 전이. 전이 규칙의 기준이다.
 *
 * <p>docs/design/incident-state-machine.md의 전이표와 DB의 {@code incident_state_known} 제약이 이 목록을 따르며, 둘 다 테스트가 대조한다.
 */
public enum IncidentState {
    DETECTED,
    TRIAGED,
    PROPOSED,
    VALIDATED,
    APPROVED,
    APPLYING,
    VERIFYING,
    RESOLVED,
    ROLLING_BACK,
    ROLLED_BACK,
    MANUAL_REQUIRED;

    private static final Map<IncidentState, Set<IncidentState>> NEXT = Map.ofEntries(
            Map.entry(DETECTED, Set.of(TRIAGED, MANUAL_REQUIRED)),
            Map.entry(TRIAGED, Set.of(PROPOSED, MANUAL_REQUIRED)),
            Map.entry(PROPOSED, Set.of(VALIDATED, MANUAL_REQUIRED)),
            Map.entry(VALIDATED, Set.of(APPROVED, MANUAL_REQUIRED)),
            Map.entry(APPROVED, Set.of(APPLYING, MANUAL_REQUIRED)),
            Map.entry(APPLYING, Set.of(VERIFYING, PROPOSED, MANUAL_REQUIRED)),
            Map.entry(VERIFYING, Set.of(RESOLVED, ROLLING_BACK, MANUAL_REQUIRED)),
            Map.entry(RESOLVED, Set.of(ROLLING_BACK)),
            Map.entry(ROLLING_BACK, Set.of(ROLLED_BACK, MANUAL_REQUIRED)),
            Map.entry(ROLLED_BACK, Set.of()),
            Map.entry(MANUAL_REQUIRED, Set.of(TRIAGED, RESOLVED)));

    public Set<IncidentState> nextStates() {
        return NEXT.get(this);
    }

    public boolean canTransitionTo(IncidentState next) {
        return nextStates().contains(next);
    }
}
