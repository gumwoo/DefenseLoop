package io.github.gumwoo.defenseloop.incident;

import io.github.gumwoo.defenseloop.audit.AuditFeed;
import io.github.gumwoo.defenseloop.audit.AuditRecord;
import io.github.gumwoo.defenseloop.contract.AnalysisResult;
import io.github.gumwoo.defenseloop.incident.IncidentViews.Analyzer;
import io.github.gumwoo.defenseloop.incident.IncidentViews.AssetRef;
import io.github.gumwoo.defenseloop.incident.IncidentViews.HistoryEntry;
import io.github.gumwoo.defenseloop.incident.IncidentViews.IncidentDetail;
import io.github.gumwoo.defenseloop.incident.IncidentViews.IncidentList;
import io.github.gumwoo.defenseloop.incident.IncidentViews.IncidentSummary;
import io.github.gumwoo.defenseloop.incident.IncidentViews.LookupClient;
import io.github.gumwoo.defenseloop.incident.IncidentViews.LookupClients;
import io.github.gumwoo.defenseloop.incident.IncidentViews.NetworkChange;
import io.github.gumwoo.defenseloop.incident.IncidentViews.ResponsePlan;
import io.github.gumwoo.defenseloop.incident.IncidentViews.RuleAction;
import io.github.gumwoo.defenseloop.incident.IncidentViews.RuleChange;
import io.github.gumwoo.defenseloop.validation.PlanValidator;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

/**
 * 콘솔이 읽는 사건 목록과 상세. 규칙은 docs/design/console.md.
 *
 * <p>한 요청의 여러 쿼리가 같은 시점을 보도록 REPEATABLE READ로 읽는다. 읽기만 하므로 트랜잭션 ID를 받지 않고, 그래서 SSE의 경계를 붙잡지 않는다.
 */
@Service
class IncidentQueries {

    /** 목록에 담는 사건 수. 넘으면 상태가 바뀐 지 오래된 것부터 뺀다. */
    static final int LIST_LIMIT = 200;

    /** 상세에 담는 IP 수. 넘으면 서로 다른 값을 적게 조회한 것부터 뺀다. */
    static final int LOOKUP_CLIENT_LIMIT = 100;

    private static final String INCIDENT = "incident";
    private static final String RESPONSE_PLAN = "response_plan";

    private final JdbcClient jdbc;
    private final PlanValidator validator;
    private final AuditFeed audit;

    IncidentQueries(JdbcClient jdbc, PlanValidator validator, AuditFeed audit) {
        this.jdbc = jdbc;
        this.validator = validator;
        this.audit = audit;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    IncidentList list() {
        List<IncidentSummary> incidents = jdbc.sql("""
                        SELECT i.id, i.title, i.state, i.state_changed_at,
                               t.id AS target_id, t.name AS target_name, t.kind AS target_kind, a.raw
                        FROM incident i
                        LEFT JOIN asset t ON t.id = i.target_asset_id
                        LEFT JOIN analysis_result a ON a.id = i.analysis_result_id
                        ORDER BY i.state_changed_at DESC, i.id
                        LIMIT :limit
                        """)
                .param("limit", LIST_LIMIT + 1)
                .query((rs, row) -> new IncidentSummary(
                        rs.getObject("id", UUID.class),
                        rs.getString("title"),
                        IncidentState.valueOf(rs.getString("state")),
                        instant(rs, "state_changed_at"),
                        asset(rs, "target"),
                        analysis(rs.getString("raw"))
                                .map(AnalysisResult::getRiskLevel)
                                .orElse(null)))
                .list();
        boolean truncated = incidents.size() > LIST_LIMIT;
        return new IncidentList(truncated ? incidents.subList(0, LIST_LIMIT) : incidents, truncated);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    Optional<IncidentDetail> detail(UUID id) {
        record Row(
                UUID id,
                String title,
                IncidentState state,
                Instant stateChangedAt,
                Instant createdAt,
                AssetRef source,
                AssetRef target,
                ResponsePlan plan) {}
        Optional<Row> found = jdbc.sql("""
                        SELECT i.id, i.title, i.state, i.state_changed_at, i.created_at,
                               s.id AS source_id, s.name AS source_name, s.kind AS source_kind,
                               t.id AS target_id, t.name AS target_name, t.kind AS target_kind,
                               a.id AS plan_id, a.received_at, a.target_asset_id AS plan_target, a.raw, a.analyzer,
                               c.rule_action, c.rule_ids, c.kept_rule_ids, c.uncovered_requests,
                               n.policy_name, n.destination, n.port, n.sources_before, n.sources_after
                        FROM incident i
                        LEFT JOIN asset s ON s.id = i.source_asset_id
                        LEFT JOIN asset t ON t.id = i.target_asset_id
                        LEFT JOIN analysis_result a ON a.id = i.analysis_result_id
                        LEFT JOIN policy_change c ON c.analysis_result_id = a.id
                        LEFT JOIN network_policy_change n ON n.analysis_result_id = a.id
                        WHERE i.id = :id
                        """)
                .param("id", id)
                .query((rs, row) -> new Row(
                        rs.getObject("id", UUID.class),
                        rs.getString("title"),
                        IncidentState.valueOf(rs.getString("state")),
                        instant(rs, "state_changed_at"),
                        instant(rs, "created_at"),
                        asset(rs, "source"),
                        asset(rs, "target"),
                        plan(rs)))
                .optional();
        return found.map(row -> new IncidentDetail(
                row.id(),
                row.title(),
                row.state(),
                row.stateChangedAt(),
                row.createdAt(),
                row.source(),
                row.target(),
                row.plan(),
                lookupClients(row.id()),
                history(row.id())));
    }

    /** @return 대량 조회의 사건이 아니면 null */
    private LookupClients lookupClients(UUID incidentId) {
        int total = jdbc.sql("SELECT count(*) FROM lookup_incident_client WHERE incident_id = :id")
                .param("id", incidentId)
                .query(Integer.class)
                .single();
        if (total == 0) {
            return null;
        }
        return new LookupClients(
                total,
                jdbc.sql("""
                                SELECT client, value_count, request_count, exceeded_at, limit_seconds, limit_values, last_at
                                FROM lookup_incident_client
                                WHERE incident_id = :id
                                ORDER BY value_count DESC, exceeded_at, client
                                LIMIT :limit
                                """)
                        .param("id", incidentId)
                        .param("limit", LOOKUP_CLIENT_LIMIT)
                        .query((rs, row) -> new LookupClient(
                                rs.getString("client"),
                                rs.getLong("value_count"),
                                rs.getLong("request_count"),
                                instant(rs, "exceeded_at"),
                                rs.getInt("limit_seconds"),
                                rs.getInt("limit_values"),
                                instant(rs, "last_at")))
                        .list());
    }

    /** 사건의 기록(전이, 반영 확인)과, 이 사건이 받은 모든 대응안의 승인·반려 기록. 지금 대응안이 아닌 옛 대응안의 기록도 담는다. */
    private List<HistoryEntry> history(UUID incidentId) {
        List<String> planIds = jdbc.sql("SELECT id::text FROM analysis_result WHERE incident_id = :id")
                .param("id", incidentId)
                .query(String.class)
                .list();
        List<AuditRecord> records = new ArrayList<>(audit.history(INCIDENT, List.of(incidentId.toString())));
        records.addAll(audit.history(RESPONSE_PLAN, planIds));
        return records.stream()
                .sorted(Comparator.comparingLong(record -> record.position().id()))
                .map(record -> new HistoryEntry(
                        record.position().id(),
                        record.occurredAt(),
                        record.actor(),
                        record.action(),
                        record.subjectType(),
                        state(record.fromState()),
                        state(record.toState()),
                        record.reason()))
                .toList();
    }

    private ResponsePlan plan(ResultSet rs) throws SQLException {
        UUID id = rs.getObject("plan_id", UUID.class);
        if (id == null) {
            return null;
        }
        String raw = rs.getString("raw");
        return new ResponsePlan(
                id,
                instant(rs, "received_at"),
                Analyzer.valueOf(rs.getString("analyzer")),
                rs.getString("plan_target"),
                raw,
                analysis(raw).orElse(null),
                change(rs),
                networkChange(rs));
    }

    private static RuleChange change(ResultSet rs) throws SQLException {
        String action = rs.getString("rule_action");
        return action == null
                ? null
                : new RuleChange(
                        RuleAction.valueOf(action),
                        strings(rs, "rule_ids"),
                        strings(rs, "kept_rule_ids"),
                        rs.getInt("uncovered_requests"));
    }

    private static NetworkChange networkChange(ResultSet rs) throws SQLException {
        String policy = rs.getString("policy_name");
        return policy == null
                ? null
                : new NetworkChange(
                        policy,
                        rs.getString("destination"),
                        rs.getInt("port"),
                        strings(rs, "sources_before"),
                        strings(rs, "sources_after"));
    }

    private static List<String> strings(ResultSet rs, String column) throws SQLException {
        return List.of((String[]) rs.getArray(column).getArray());
    }

    private Optional<AnalysisResult> analysis(String raw) {
        return raw == null ? Optional.empty() : validator.parse(raw);
    }

    private static AssetRef asset(ResultSet rs, String prefix) throws SQLException {
        String id = rs.getString(prefix + "_id");
        return id == null ? null : new AssetRef(id, rs.getString(prefix + "_name"), rs.getString(prefix + "_kind"));
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        return rs.getObject(column, OffsetDateTime.class).toInstant();
    }

    private static IncidentState state(String value) {
        return value == null ? null : IncidentState.valueOf(value);
    }
}
