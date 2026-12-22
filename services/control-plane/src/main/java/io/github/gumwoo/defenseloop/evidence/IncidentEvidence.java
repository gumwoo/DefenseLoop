package io.github.gumwoo.defenseloop.evidence;

import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** 사건 분석에 제공한 근거(incident_evidence). */
@Repository
public class IncidentEvidence {

    private final JdbcClient jdbc;

    IncidentEvidence(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public Set<String> idsOf(UUID incidentId) {
        return jdbc.sql("SELECT evidence_id FROM incident_evidence WHERE incident_id = :incidentId")
                .param("incidentId", incidentId)
                .query(String.class)
                .set();
    }

    /** 사건에 붙은 WAF 로그 근거가 가리키는 이벤트({@code waf_event.id}). */
    public Set<Long> wafEventIdsOf(UUID incidentId) {
        return jdbc.sql("""
                        SELECT e.waf_event_id
                        FROM incident_evidence i
                        JOIN evidence e ON e.id = i.evidence_id
                        WHERE i.incident_id = :incidentId AND e.waf_event_id IS NOT NULL
                        """).param("incidentId", incidentId).query(Long.class).set();
    }
}
