package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import java.util.EnumSet;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * V1 마이그레이션이 만든 제약이 설계대로 막는지, outbox 테이블을 Spring Modulith가 쓸 수 있는지 확인한다.
 * 테스트끼리 DB를 공유하므로 키는 매번 새로 만든다.
 */
@Import({TestcontainersConfiguration.class, SchemaV1Test.SampleListener.class})
@SpringBootTest
class SchemaV1Test {

    record SampleEvent(String marker) {}

    public static class SampleListener {

        @TransactionalEventListener
        public void on(SampleEvent event) {}
    }

    @Autowired
    JdbcClient jdbc;

    @Autowired
    ApplicationEventPublisher events;

    @Autowired
    TransactionTemplate transaction;

    /** 적용한 작업과 되돌리는 작업은 DB를 거쳐 스냅샷을 주고받는다. JSONB는 키 순서와 공백을 바꾼다. */
    @Test
    void policySnapshotKeepsItsHashThroughPolicyRevision() {
        PolicySnapshot written = new PolicySnapshot("{\"rules\":[{\"b\":1,\"a\":\"x y\"}],\"id\":\"w\"}", "token");
        UUID id = jdbc.sql("""
                        INSERT INTO policy_revision (asset_id, kind, spec, spec_sha256, lock_token)
                        VALUES (:asset, 'APPLIED', :spec::jsonb, :sha256, :token) RETURNING id
                        """)
                .param("asset", newAsset())
                .param("spec", written.spec())
                .param("sha256", written.sha256())
                .param("token", written.lockToken())
                .query(UUID.class)
                .single();

        String stored = jdbc.sql("SELECT spec::text FROM policy_revision WHERE id = :id")
                .param("id", id)
                .query(String.class)
                .single();
        assertThat(stored).isNotEqualTo(written.spec());
        assertThat(new PolicySnapshot(stored, "token")).isEqualTo(written);
    }

    @Test
    void incidentStateConstraintAcceptsExactlyTheEnumValues() {
        Set<IncidentState> changing =
                EnumSet.of(IncidentState.APPLYING, IncidentState.VERIFYING, IncidentState.ROLLING_BACK);

        for (IncidentState state : IncidentState.values()) {
            insertIncident(state.name(), changing.contains(state) ? newAsset() : null);
        }

        assertThatThrownBy(() -> insertIncident("UNKNOWN", null))
                .isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining("incident_state_known");
    }

    @Test
    void onlyOneIncidentChangesATargetAssetAtATime() {
        String asset = newAsset();
        UUID first = insertIncident("APPROVED", asset);
        UUID second = insertIncident("APPROVED", asset);

        assertThat(transition(first, "APPROVED", "APPLYING")).isEqualTo(1);
        assertThatThrownBy(() -> transition(second, "APPROVED", "APPLYING"))
                .isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining("incident_one_change_per_target");

        assertThat(transition(first, "APPLYING", "VERIFYING")).isEqualTo(1);
        assertThatThrownBy(() -> transition(second, "APPROVED", "APPLYING"))
                .hasMessageContaining("incident_one_change_per_target");

        assertThat(transition(first, "VERIFYING", "RESOLVED")).isEqualTo(1);
        assertThat(transition(second, "APPROVED", "APPLYING")).isEqualTo(1);
    }

    @Test
    void conditionalTransitionDoesNothingWhenStateMoved() {
        UUID incident = insertIncident("DETECTED", null);

        assertThat(transition(incident, "DETECTED", "TRIAGED")).isEqualTo(1);
        assertThat(transition(incident, "DETECTED", "TRIAGED")).isZero();
    }

    @Test
    void changingIncidentMustHaveTarget() {
        assertThatThrownBy(() -> insertIncident("APPLYING", null))
                .isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining("incident_changing_has_target");
    }

    @Test
    void runningJobMustHoldLeaseAndStayWithinAttempts() {
        assertThatThrownBy(() -> jdbc.sql("INSERT INTO job (kind, state, attempt) VALUES ('APPLY', 'RUNNING', 1)")
                        .update())
                .hasMessageContaining("job_running_has_lease");

        assertThatThrownBy(() -> jdbc.sql("INSERT INTO job (kind, attempt, max_attempts) VALUES ('APPLY', 4, 3)")
                        .update())
                .hasMessageContaining("job_attempt_within_max");
    }

    @Test
    void auditLogAndPolicySnapshotsAreAppendOnly() {
        String asset = newAsset();
        jdbc.sql(
                        "INSERT INTO audit_log (actor, action, subject_type, subject_id) VALUES ('system:test', 'TEST', 'asset', ?)")
                .param(asset)
                .update();
        jdbc.sql("INSERT INTO policy_revision (asset_id, kind, spec, spec_sha256) VALUES (?, 'BEFORE_CHANGE', '{}', ?)")
                .params(asset, "a".repeat(64))
                .update();

        for (String table : new String[] {"audit_log", "policy_revision"}) {
            assertThatThrownBy(() -> jdbc.sql("DELETE FROM " + table).update())
                    .isInstanceOf(DataAccessException.class)
                    .hasMessageContaining(table + " is append-only");
        }
        assertThatThrownBy(() ->
                        jdbc.sql("UPDATE audit_log SET reason = 'changed'").update())
                .hasMessageContaining("audit_log is append-only");
    }

    /** 승인한 뒤에 바꿀 내용이 달라지면 안 된다. 잘못된 값은 적용할 때가 아니라 넣을 때 막는다. */
    @Test
    void policyChangeIsCheckedOnInsertAndNeverChanges() {
        UUID incident = insertIncident("VALIDATED", newAsset());
        String sha256 = "a".repeat(64);
        assertThat(insertPolicyChange(incident, "BLOCK", "{942270}", sha256)).isEqualTo(1);

        assertThatThrownBy(() -> insertPolicyChange(incident, "DELETE", "{942270}", sha256))
                .hasMessageContaining("policy_change_rule_action_check");
        for (String ruleIds : new String[] {"{}", "{942270,NULL}"}) {
            assertThatThrownBy(() -> insertPolicyChange(incident, "BLOCK", ruleIds, sha256))
                    .hasMessageContaining("policy_change_rule_ids_check");
        }
        assertThatThrownBy(() -> insertPolicyChange(incident, "BLOCK", "{942270}", "short"))
                .hasMessageContaining("policy_change_base_sha256_check");
        assertThatThrownBy(() -> insertPolicyChange(incident, "BLOCK", "{942270}", sha256, "{942100,NULL}"))
                .hasMessageContaining("policy_change_kept_rule_ids_check");
        for (String sql : new String[] {
            "UPDATE policy_change SET rule_ids = '{941100}'", "DELETE FROM policy_change", "TRUNCATE policy_change"
        }) {
            assertThatThrownBy(() -> jdbc.sql(sql).update()).hasMessageContaining("policy_change is append-only");
        }
    }

    /** 정책을 썼는지 가리는 근거다. 대응안마다 하나씩만 있고, 남긴 뒤에는 달라지지 않는다. */
    @Test
    void policyWriteIntentIsKeptOnceAndNeverChanges() {
        UUID incident = insertIncident("APPLYING", newAsset());
        String key = "apply:" + UUID.randomUUID();
        String sha256 = "a".repeat(64);
        assertThat(insertIntent(key, incident, sha256, sha256)).isEqualTo(1);

        assertThatThrownBy(() -> insertIntent(key, incident, sha256, sha256)).isInstanceOf(DuplicateKeyException.class);
        assertThatThrownBy(() -> insertIntent("apply:other", incident, "short", sha256))
                .hasMessageContaining("policy_write_intent_from_sha256_check");
        assertThatThrownBy(() -> insertIntent("apply:other", incident, sha256, "short"))
                .hasMessageContaining("policy_write_intent_to_sha256_check");
        for (String sql : new String[] {
            "UPDATE policy_write_intent SET to_sha256 = from_sha256",
            "DELETE FROM policy_write_intent",
            "TRUNCATE policy_write_intent"
        }) {
            assertThatThrownBy(() -> jdbc.sql(sql).update()).hasMessageContaining("policy_write_intent is append-only");
        }
    }

    private int insertIntent(String key, UUID incident, String from, String to) {
        return jdbc.sql(
                        "INSERT INTO policy_write_intent (idempotency_key, incident_id, asset_id, from_sha256, to_sha256)"
                                + " SELECT ?, id, target_asset_id, ?, ? FROM incident WHERE id = ?")
                .params(key, from, to, incident)
                .update();
    }

    /** 바꿀 규칙은 이 연결을 따라가 정한다. 없는 이벤트나 WAF 로그가 아닌 근거에는 붙일 수 없다. */
    @Test
    void onlyWafLogEvidencePointsToAnExistingEvent() {
        String insert = "INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at,"
                + " waf_event_id) VALUES (?, ?, 'test', 'test', repeat('0', 64), now(), -1)";

        assertThatThrownBy(() -> jdbc.sql(insert)
                        .params(UUID.randomUUID().toString(), "WAF_LOG")
                        .update())
                .hasMessageContaining("evidence_waf_event_id_fkey");
        assertThatThrownBy(() -> jdbc.sql(insert)
                        .params(UUID.randomUUID().toString(), "KEV")
                        .update())
                .hasMessageContaining("evidence_waf_event_is_waf_log");
    }

    @Test
    void outboxRecordsPublicationAndCompletesItAfterCommit() {
        String marker = UUID.randomUUID().toString();

        transaction.executeWithoutResult(status -> events.publishEvent(new SampleEvent(marker)));

        Boolean completed = jdbc.sql(
                        "SELECT completion_date IS NOT NULL FROM event_publication WHERE serialized_event LIKE ?")
                .param("%" + marker + "%")
                .query(Boolean.class)
                .single();
        assertThat(completed).isTrue();
    }

    private String newAsset() {
        String id = "asset-" + UUID.randomUUID();
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, 'WAF_WEB_ACL', 'test', 'LOCAL')")
                .param(id)
                .update();
        return id;
    }

    private int insertPolicyChange(UUID incident, String action, String ruleIds, String baseSha256) {
        return insertPolicyChange(incident, action, ruleIds, baseSha256, "{942100}");
    }

    private int insertPolicyChange(
            UUID incident, String action, String ruleIds, String baseSha256, String keptRuleIds) {
        return jdbc.sql("""
                        WITH plan AS (INSERT INTO analysis_result (incident_id, raw) VALUES (?, '{}') RETURNING id)
                        INSERT INTO policy_change
                            (analysis_result_id, asset_id, rule_action, rule_ids, base_sha256, kept_rule_ids)
                        SELECT plan.id, incident.target_asset_id, ?, CAST(? AS text[]), ?, CAST(? AS text[])
                        FROM plan, incident
                        WHERE incident.id = ?
                        """)
                .params(incident, action, ruleIds, baseSha256, keptRuleIds, incident)
                .update();
    }

    private UUID insertIncident(String state, String targetAsset) {
        return jdbc.sql("INSERT INTO incident (dedup_key, title, state, target_asset_id) VALUES (?, 'test', ?, ?)"
                        + " RETURNING id")
                .params(UUID.randomUUID().toString(), state, targetAsset)
                .query(UUID.class)
                .single();
    }

    private int transition(UUID incident, String expected, String next) {
        return jdbc.sql("UPDATE incident SET state = ?, state_changed_at = now() WHERE id = ? AND state = ?")
                .params(next, incident, expected)
                .update();
    }
}
