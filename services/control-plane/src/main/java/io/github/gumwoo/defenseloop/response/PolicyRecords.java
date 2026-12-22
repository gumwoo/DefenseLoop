package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.RuleActionChange;
import java.sql.Array;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** 대응안이 바꿀 것(policy_change)과, 바꾸기 전후의 정책 사양(policy_revision)을 남기고 읽는다. */
@Repository
class PolicyRecords {

    enum Kind {
        BEFORE_CHANGE,
        APPLIED,
        ROLLED_BACK
    }

    /**
     * @param assetId 이 변경분을 정한 WAF. 처음 상태의 정책은 어느 WAF나 같아서 해시만으로는 대상이 바뀐 것을 알 수 없다
     * @param baseSha256 변경분을 정할 때의 정책 사양 해시. 적용할 때 정책이 이것과 다르면 쓰지 않는다
     */
    record PlannedChange(String assetId, RuleActionChange change, String baseSha256) {}

    /** @param age 기록한 뒤 지난 시간. DB 시계로 잰다 */
    record Revision(String assetId, PolicySnapshot policy, Duration age) {}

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

    private static String[] sorted(Set<String> ruleIds) {
        return ruleIds.stream().sorted().toArray(String[]::new);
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
