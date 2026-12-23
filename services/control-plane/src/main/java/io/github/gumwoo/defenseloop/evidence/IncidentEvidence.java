package io.github.gumwoo.defenseloop.evidence;

import java.time.ZoneOffset;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** 사건 분석에 제공한 근거(incident_evidence). */
@Repository
public class IncidentEvidence {

    /**
     * @param source 근거가 나온 곳({@code evidence.source})
     * @param content 근거의 내용. 요청을 보낸 쪽이 쓴 값이 들어 있을 수 있다
     */
    public record Item(String id, String source, String content) {}

    private final JdbcClient jdbc;

    IncidentEvidence(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** 사건에 붙은 근거 모두. ID 순서다. */
    public List<Item> of(UUID incidentId) {
        return jdbc.sql("""
                        SELECT e.id, e.source, e.content
                        FROM incident_evidence i
                        JOIN evidence e ON e.id = i.evidence_id
                        WHERE i.incident_id = :incidentId
                        ORDER BY e.id
                        """)
                .param("incidentId", incidentId)
                .query((rs, row) -> new Item(rs.getString("id"), rs.getString("source"), rs.getString("content")))
                .list();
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

    /** 주어진 이벤트({@code waf_event.id}) 가운데 이미 근거로 쓴 것. */
    public Set<Long> usedWafEvents(Collection<Long> wafEventIds) {
        return jdbc.sql("SELECT waf_event_id FROM evidence WHERE waf_event_id = ANY(:ids)")
                .param("ids", wafEventIds.toArray(Long[]::new))
                .query(Long.class)
                .set();
    }

    /** WAF 로그를 근거로 넣고 사건에 붙인다. 근거 ID는 ev-waf-&lt;waf_event.id&gt;다. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void attach(UUID incidentId, List<WafLogFact> facts) {
        for (WafLogFact fact : facts) {
            jdbc.sql("""
                            WITH added AS (
                                INSERT INTO evidence
                                    (id, source, source_ref, content, content_sha256, collected_at, waf_event_id)
                                VALUES (:id, 'WAF_LOG', :sourceRef, :content,
                                        encode(sha256(convert_to(:content, 'UTF8')), 'hex'), :collectedAt, :wafEventId)
                                RETURNING id
                            )
                            INSERT INTO incident_evidence (incident_id, evidence_id) SELECT :incidentId, id FROM added
                            """)
                    .param("id", "ev-waf-" + fact.wafEventId())
                    .param("sourceRef", fact.sourceRef())
                    .param("content", fact.content())
                    .param("collectedAt", fact.collectedAt().atOffset(ZoneOffset.UTC))
                    .param("wafEventId", fact.wafEventId())
                    .param("incidentId", incidentId)
                    .update();
        }
    }
}
