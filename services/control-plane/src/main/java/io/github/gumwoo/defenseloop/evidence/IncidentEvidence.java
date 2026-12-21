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
}
