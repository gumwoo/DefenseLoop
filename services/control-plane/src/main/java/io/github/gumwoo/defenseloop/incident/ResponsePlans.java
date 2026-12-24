package io.github.gumwoo.defenseloop.incident;

import io.github.gumwoo.defenseloop.audit.AuditEntry;
import io.github.gumwoo.defenseloop.audit.AuditLog;
import io.github.gumwoo.defenseloop.validation.PlanValidator;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * 사건의 대응안(가장 최근에 받은 분석 결과)과 사람의 승인·반려. 규칙은 docs/design/approval-flow.md를 따른다.
 *
 * <p>사건 행을 잠근 뒤에 읽고 바꾼다. 그래서 검증하거나 승인하는 사이 다른 대응안으로 바뀌지 않는다. READ COMMITTED(PostgreSQL 기본)를 전제로 한다.
 */
@Service
public class ResponsePlans {

    /**
     * @param stateChangedAt 지금 상태가 된 때
     * @param sourceAssetId 탐지된 자산. 정해지지 않았으면 null
     * @param targetAssetId 대응을 적용할 자산. 정해지지 않았으면 null
     * @param planId 지금 대응안. 아직 없으면 null
     */
    public record LockedIncident(
            IncidentState state, Instant stateChangedAt, String sourceAssetId, String targetAssetId, UUID planId) {}

    enum Decision {
        /** 상태를 바꾸고 감사 로그를 남겼다. */
        APPLIED,
        /** 이 대응안을 쓰는 사건이 없다. 없는 ID이거나, 다시 분석했거나 바꿀 규칙을 다시 정해서 다른 대응안으로 바뀌었다. */
        NOT_FOUND,
        /** 지금은 결정할 수 없다. 이미 결정했거나, 검증을 통과하지 못했거나, 바꿀 규칙이 아직 정해지지 않았거나, 검증한 뒤 대상 자산이 바뀌었다(이때 반려는 된다). */
        CONFLICT
    }

    private static final String SUBJECT_TYPE = "response_plan";

    private final JdbcClient jdbc;
    private final IncidentTransitions transitions;
    private final AuditLog audit;
    private final PlanValidator validator;
    private final ApplicationEventPublisher events;

    ResponsePlans(
            JdbcClient jdbc,
            IncidentTransitions transitions,
            AuditLog audit,
            PlanValidator validator,
            ApplicationEventPublisher events) {
        this.jdbc = jdbc;
        this.transitions = transitions;
        this.audit = audit;
        this.validator = validator;
        this.events = events;
    }

    /** 사건 행을 호출한 쪽 트랜잭션이 끝날 때까지 잠그고 읽는다. */
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<LockedIncident> lock(UUID incidentId) {
        return jdbc.sql("""
                        SELECT state, state_changed_at, source_asset_id, target_asset_id, analysis_result_id
                        FROM incident WHERE id = :id FOR UPDATE
                        """)
                .param("id", incidentId)
                .query((rs, row) -> new LockedIncident(
                        IncidentState.valueOf(rs.getString("state")),
                        rs.getObject("state_changed_at", OffsetDateTime.class).toInstant(),
                        rs.getString("source_asset_id"),
                        rs.getString("target_asset_id"),
                        rs.getObject("analysis_result_id", UUID.class)))
                .optional();
    }

    /** 사건의 대응안을 이 분석 결과로 바꾼다. 사건을 {@link #lock}으로 잠근 트랜잭션에서 부른다. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void replace(UUID incidentId, UUID analysisResultId) {
        jdbc.sql("UPDATE incident SET analysis_result_id = :analysisResultId, updated_at = now() WHERE id = :id")
                .param("analysisResultId", analysisResultId)
                .param("id", incidentId)
                .update();
    }

    /** 대응안에서 고른 템플릿. 검증 규칙을 통과한 대응안에만 부른다. */
    public String templateIdOf(UUID planId) {
        String raw = jdbc.sql("SELECT raw FROM analysis_result WHERE id = :id")
                .param("id", planId)
                .query(String.class)
                .single();
        return validator.parse(raw).orElseThrow().getTemplateId();
    }

    /**
     * 지금 대응안을 같은 내용의 새 대응안으로 바꾼다. 바꿀 내용을 다시 정할 때 쓴다. 사건을 {@link #lock}으로 잠근 트랜잭션에서 부른다.
     *
     * <p>ID가 달라지므로, 앞서 승인할 때 열어 둔 화면의 요청으로는 새로 정한 내용을 승인할 수 없다.
     *
     * @return 새 대응안
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public UUID renew(UUID incidentId, UUID planId) {
        UUID renewed = jdbc.sql("""
                        INSERT INTO analysis_result (incident_id, raw, target_asset_id, received_at, analyzer)
                        SELECT incident_id, raw, target_asset_id, received_at, analyzer FROM analysis_result WHERE id = :id
                        RETURNING id
                        """).param("id", planId).query(UUID.class).single();
        replace(incidentId, renewed);
        return renewed;
    }

    @Transactional
    Decision approve(UUID planId, String actor, String reason) {
        return decide(planId, IncidentState.APPROVED, "PLAN_APPROVED", actor, reason);
    }

    @Transactional
    Decision reject(UUID planId, String actor, String reason) {
        return decide(planId, IncidentState.MANUAL_REQUIRED, "PLAN_REJECTED", actor, reason);
    }

    private Decision decide(UUID planId, IncidentState next, String action, String actor, String reason) {
        record Incident(UUID id, IncidentState state, boolean sameTarget) {}
        // 잠금을 기다리는 동안 대응안이 바뀌었으면 PostgreSQL이 WHERE를 다시 확인해 이 행을 뺀다.
        Optional<Incident> incident = jdbc.sql("""
                        SELECT i.id, i.state, i.target_asset_id IS NOT DISTINCT FROM a.target_asset_id AS same_target
                        FROM incident i
                        JOIN analysis_result a ON a.id = i.analysis_result_id
                        WHERE i.analysis_result_id = :planId
                        FOR UPDATE OF i
                        """)
                .param("planId", planId)
                .query((rs, row) -> new Incident(
                        rs.getObject("id", UUID.class),
                        IncidentState.valueOf(rs.getString("state")),
                        rs.getBoolean("same_target")))
                .optional();
        if (incident.isEmpty()) {
            return Decision.NOT_FOUND;
        }
        if (incident.get().state() != IncidentState.VALIDATED) {
            return Decision.CONFLICT;
        }
        // 다른 대상으로 검증한 대응안은 승인하지 않는다. 반려는 막지 않는다. 막으면 사건이 VALIDATED에 갇힌다.
        if (next == IncidentState.APPROVED && !incident.get().sameTarget()) {
            return Decision.CONFLICT;
        }
        IncidentTransitions.Result result =
                transitions.transition(incident.get().id(), IncidentState.VALIDATED, next, actor, reason);
        if (result != IncidentTransitions.Result.APPLIED) {
            throw new IllegalStateException("locked incident was not moved: " + result);
        }
        // 전이 기록에는 사건만 남는다. 어느 대응안을 결정했는지 따로 남긴다.
        audit.record(new AuditEntry(actor, action, SUBJECT_TYPE, planId.toString(), null, null, reason));
        if (next == IncidentState.APPROVED) {
            events.publishEvent(new PlanApproved(incident.get().id(), planId));
        }
        return Decision.APPLIED;
    }
}
