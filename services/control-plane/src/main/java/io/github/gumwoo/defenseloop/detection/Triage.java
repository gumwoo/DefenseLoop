package io.github.gumwoo.defenseloop.detection;

import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;

/** 근거를 붙인 새 사건을 분석을 기다리는 상태로 옮긴다. */
final class Triage {

    private Triage() {}

    /** @param noTarget 대응을 적용할 자산이 등록돼 있지 않아 사람에게 넘길 때 요약 앞에 적을 이유 */
    static void move(
            JdbcClient jdbc, IncidentTransitions transitions, UUID id, String actor, String noTarget, String summary) {
        boolean hasTarget = jdbc.sql("SELECT target_asset_id IS NOT NULL FROM incident WHERE id = :id")
                .param("id", id)
                .query(Boolean.class)
                .single();
        IncidentTransitions.Result result = hasTarget
                ? transitions.transition(id, IncidentState.DETECTED, IncidentState.TRIAGED, actor, summary)
                : transitions.transition(
                        id, IncidentState.DETECTED, IncidentState.MANUAL_REQUIRED, actor, noTarget + ". " + summary);
        if (result != IncidentTransitions.Result.APPLIED) {
            throw new IllegalStateException("incident " + id + " was not moved: " + result);
        }
    }
}
