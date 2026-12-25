package io.github.gumwoo.defenseloop.response;

import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;

/** 적용 워커를 작업 하나씩 돌려 보는 테스트가 함께 쓰는 단계. */
interface ResponseSteps {

    record Incident(UUID id, UUID plan) {}

    /** 준비하고 살펴보는 연결. */
    JdbcClient jdbc();

    ResponseWorker worker();

    /** 실행할 때가 된 작업을 모두 돌린다. */
    default void runDue() {
        for (int i = 0; i < 10; i++) {
            if (!worker().runNext()) {
                return;
            }
        }
        throw new AssertionError("jobs never end");
    }

    default void makeDue() {
        jdbc().sql("UPDATE job SET run_after = now() WHERE state = 'READY'").update();
    }

    /** 정책 사양은 고칠 수 없으므로, age 전에 남긴 행을 새로 넣고 기다리는 작업이 그 행을 보게 한다. */
    default void backdate(Incident incident, String kind, String payloadField, String age) {
        jdbc().sql("""
                        WITH old AS (
                            INSERT INTO policy_revision
                                (asset_id, incident_id, kind, spec, spec_sha256, lock_token, created_at)
                            SELECT asset_id, incident_id, kind, spec, spec_sha256, lock_token,
                                   now() - CAST(:age AS interval)
                            FROM policy_revision
                            WHERE incident_id = :incident AND kind = :kind
                            ORDER BY created_at DESC LIMIT 1
                            RETURNING id
                        )
                        UPDATE job SET payload = jsonb_set(payload, ARRAY[:field], to_jsonb(old.id::text))
                        FROM old
                        WHERE job.incident_id = :incident AND job.state = 'READY'
                        """)
                .param("incident", incident.id())
                .param("kind", kind)
                .param("field", payloadField)
                .param("age", age)
                .update();
    }

    default String stateOf(Incident incident) {
        return jdbc().sql("SELECT state FROM incident WHERE id = ?")
                .param(incident.id())
                .query(String.class)
                .single();
    }

    default List<String> history(Incident incident) {
        return jdbc().sql("SELECT action, to_state, reason FROM audit_log WHERE subject_id = ? ORDER BY id")
                .param(incident.id().toString())
                .query((rs, row) ->
                        rs.getString("action") + " " + rs.getString("to_state") + " " + rs.getString("reason"))
                .list();
    }
}
