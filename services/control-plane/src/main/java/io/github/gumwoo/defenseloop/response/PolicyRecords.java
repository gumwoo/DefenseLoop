package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.execution.IngressChange;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.RuleActionChange;
import java.sql.Array;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** 대응안이 바꿀 것(policy_change, network_policy_change), 쓰기 직전의 의도(policy_write_intent), 바꾸기 전후의 정책 사양(policy_revision)을 남기고 읽는다. */
@Repository
class PolicyRecords {

    enum Kind {
        BEFORE_CHANGE,
        APPLIED,
        ROLLED_BACK
    }

    /** 정책을 쓰는 일. 대응안마다 하나씩만 한다. */
    enum Write {
        APPLY(Kind.APPLIED),
        ROLLBACK(Kind.ROLLED_BACK);

        /** 쓴 뒤에 남기는 기록. */
        final Kind done;

        Write(Kind done) {
            this.done = done;
        }

        private String keyOf(UUID planId) {
            return name().toLowerCase(Locale.ROOT) + ":" + planId;
        }
    }

    /**
     * @param assetId 이 변경분을 정한 WAF. 처음 상태의 정책은 어느 WAF나 같아서 해시만으로는 대상이 바뀐 것을 알 수 없다
     * @param baseSha256 변경분을 정할 때의 정책 사양 해시. 적용할 때 정책이 이것과 다르면 쓰지 않는다
     */
    record PlannedChange(String assetId, RuleActionChange change, String baseSha256) {}

    /**
     * @param assetId 이 변경분을 정한 네임스페이스
     * @param baseSha256 {@link PlannedChange}와 같다
     * @param matrixSha256 변경분을 정할 때의 매트릭스. 적용할 때 다르면 쓰지 않는다
     */
    record PlannedIngress(String assetId, IngressChange change, String baseSha256, String matrixSha256) {}

    /** @param age 기록한 뒤 지난 시간. DB 시계로 잰다 */
    record Revision(String assetId, PolicySnapshot policy, Duration age) {}

    /**
     * 정책을 쓴 뒤 지난 시간. DB 시계로 잰다. 쓴 때는 의도를 남긴 뒤, 결과를 기록하기 전이라는 것만 안다. 보통은 둘이 거의 같고, 다른 시도가 이어받았으면 벌어진다.
     *
     * @param least 결과를 기록한 뒤 지난 시간
     * @param most 의도를 남긴 뒤 지난 시간
     */
    record SinceWrite(Duration least, Duration most) {}

    private final JdbcClient jdbc;

    PolicyRecords(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    Optional<PlannedChange> changeOf(UUID planId) {
        return jdbc.sql("""
                        SELECT asset_id, rule_action, rule_ids, base_sha256
                        FROM policy_change
                        WHERE analysis_result_id = :id
                        """)
                .param("id", planId)
                .query((rs, row) -> {
                    Array ruleIds = rs.getArray("rule_ids");
                    return new PlannedChange(
                            rs.getString("asset_id"),
                            new RuleActionChange(
                                    RuleActionChange.Action.valueOf(rs.getString("rule_action")),
                                    Set.copyOf(List.of((String[]) ruleIds.getArray()))),
                            rs.getString("base_sha256"));
                })
                .optional();
    }

    /** 대응안이 바꿀 것을 저장한다. 승인받기 전에, 사건을 VALIDATED로 옮기는 트랜잭션에서 부른다. */
    void addChange(UUID planId, String assetId, RulePlanner.Plan.Change planned, String baseSha256) {
        jdbc.sql("""
                        INSERT INTO policy_change
                            (analysis_result_id, asset_id, rule_action, rule_ids, kept_rule_ids, uncovered_requests, base_sha256)
                        VALUES (:planId, :assetId, :action, :ruleIds, :keptRuleIds, :uncoveredRequests, :baseSha256)
                        """)
                .param("planId", planId)
                .param("assetId", assetId)
                .param("action", planned.change().action().name())
                .param("ruleIds", sorted(planned.change().ruleIds()))
                .param("keptRuleIds", sorted(planned.keptRuleIds()))
                .param("uncoveredRequests", planned.uncoveredRequests())
                .param("baseSha256", baseSha256)
                .update();
    }

    Optional<PlannedIngress> ingressChangeOf(UUID planId) {
        return jdbc.sql("""
                        SELECT asset_id, destination, port, sources_after, base_sha256, matrix_sha256
                        FROM network_policy_change
                        WHERE analysis_result_id = :id
                        """)
                .param("id", planId)
                .query((rs, row) -> new PlannedIngress(
                        rs.getString("asset_id"),
                        new IngressChange(rs.getString("destination"), rs.getInt("port"), Set.of((String[])
                                rs.getArray("sources_after").getArray())),
                        rs.getString("base_sha256"),
                        rs.getString("matrix_sha256")))
                .optional();
    }

    /**
     * {@link #addChange}와 같다.
     *
     * @param sourcesBefore 지금 정책이 허용하는 출발지. 승인하는 사람이 무엇이 빠지는지 보게 남긴다
     */
    void addIngressChange(UUID planId, PlannedIngress planned, List<String> sourcesBefore) {
        jdbc.sql("""
                        INSERT INTO network_policy_change
                            (analysis_result_id, asset_id, policy_name, destination, port, sources_before,
                             sources_after, base_sha256, matrix_sha256)
                        VALUES (:planId, :assetId, :policy, :destination, :port, :before, :after, :baseSha256, :matrix)
                        """)
                .param("planId", planId)
                .param("assetId", planned.assetId())
                .param("policy", planned.change().policy())
                .param("destination", planned.change().destination())
                .param("port", planned.change().port())
                .param("before", sourcesBefore.toArray(String[]::new))
                .param("after", sorted(planned.change().sources()))
                .param("baseSha256", planned.baseSha256())
                .param("matrix", planned.matrixSha256())
                .update();
    }

    private static String[] sorted(Set<String> values) {
        return values.stream().sorted().toArray(String[]::new);
    }

    /**
     * 정책을 쓰기 직전에 무엇을 쓰려는지 남긴다. 다시 시도하는 것이면 처음 남긴 것을 그대로 둔다. 쓰기 전에 커밋해야 한다.
     *
     * @param fromSha256 쓰기 전 정책
     * @param toSha256 쓰려는 정책
     */
    void intend(Write write, UUID planId, UUID incidentId, String assetId, String fromSha256, String toSha256) {
        jdbc.sql("""
                        INSERT INTO policy_write_intent (idempotency_key, incident_id, asset_id, from_sha256, to_sha256)
                        VALUES (:key, :incidentId, :assetId, :from, :to)
                        ON CONFLICT (idempotency_key) DO NOTHING
                        """)
                .param("key", write.keyOf(planId))
                .param("incidentId", incidentId)
                .param("assetId", assetId)
                .param("from", fromSha256)
                .param("to", toSha256)
                .update();
    }

    /** 쓰려던 정책의 해시. 값이 있으면 이미 썼을 수도 있다. */
    Optional<String> intendedSha256(Write write, UUID planId) {
        return jdbc.sql("SELECT to_sha256 FROM policy_write_intent WHERE idempotency_key = :key")
                .param("key", write.keyOf(planId))
                .query(String.class)
                .optional();
    }

    /** 이 의도로 쓴 정책이 이미 기록됐는지. */
    boolean recorded(Write write, UUID planId, String sha256) {
        return jdbc.sql("""
                        SELECT EXISTS (
                            SELECT 1
                            FROM policy_write_intent i
                            JOIN policy_revision r ON r.incident_id = i.incident_id AND r.created_at >= i.created_at
                            WHERE i.idempotency_key = :key AND r.kind = :kind AND r.spec_sha256 = :sha256)
                        """)
                .param("key", write.keyOf(planId))
                .param("kind", write.done.name())
                .param("sha256", sha256)
                .query(Boolean.class)
                .single();
    }

    /** @param appliedId 이 대응안을 적용한 결과의 기록 */
    SinceWrite sinceApplied(UUID planId, UUID appliedId) {
        return jdbc.sql("""
                        SELECT extract(epoch FROM now() - r.created_at) * 1000 AS least_millis,
                               extract(epoch FROM now() - i.created_at) * 1000 AS most_millis
                        FROM policy_write_intent i
                        CROSS JOIN policy_revision r
                        WHERE i.idempotency_key = :key AND r.id = :appliedId
                        """)
                .param("key", Write.APPLY.keyOf(planId))
                .param("appliedId", appliedId)
                .query((rs, row) -> new SinceWrite(
                        Duration.ofMillis(rs.getLong("least_millis")), Duration.ofMillis(rs.getLong("most_millis"))))
                .single();
    }

    UUID add(Kind kind, String assetId, UUID incidentId, PolicySnapshot policy) {
        return jdbc.sql("""
                        INSERT INTO policy_revision (asset_id, incident_id, kind, spec, spec_sha256, lock_token)
                        VALUES (:assetId, :incidentId, :kind, CAST(:spec AS jsonb), :sha256, :lockToken)
                        RETURNING id
                        """)
                .param("assetId", assetId)
                .param("incidentId", incidentId)
                .param("kind", kind.name())
                .param("spec", policy.spec())
                .param("sha256", policy.sha256())
                .param("lockToken", policy.lockToken())
                .query(UUID.class)
                .single();
    }

    Revision revision(UUID id) {
        return jdbc.sql("""
                        SELECT asset_id, spec::text AS spec, lock_token,
                               extract(epoch FROM now() - created_at) * 1000 AS age_millis
                        FROM policy_revision
                        WHERE id = :id
                        """)
                .param("id", id)
                .query((rs, row) -> new Revision(
                        rs.getString("asset_id"),
                        new PolicySnapshot(rs.getString("spec"), rs.getString("lock_token")),
                        Duration.ofMillis(rs.getLong("age_millis"))))
                .single();
    }
}
