package io.github.gumwoo.defenseloop.evidence;

import java.time.Instant;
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

    /** 사건에서 모은 근거. 분석 에이전트가 찾아 붙인 문서는 뺀다. ID 순서다. */
    public List<Item> collectedFor(UUID incidentId) {
        return jdbc.sql("""
                        SELECT e.id, e.source, e.content
                        FROM incident_evidence i
                        JOIN evidence e ON e.id = i.evidence_id
                        WHERE i.incident_id = :incidentId AND e.source <> 'KNOWLEDGE'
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

    /**
     * 분석 에이전트가 찾아 모델에게 준 문서를 사건에 붙인다.
     *
     * <p>이미 저장된 문서만 붙이고 나머지 ID는 건너뛴다. 그래서 에이전트의 답으로 다른 사건의 로그를 붙이거나 없는 근거를 만들 수 없다.
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public void attachKnowledge(UUID incidentId, Collection<String> evidenceIds) {
        jdbc.sql("""
                        INSERT INTO incident_evidence (incident_id, evidence_id)
                        SELECT :incidentId, id FROM evidence WHERE source = 'KNOWLEDGE' AND id = ANY(:ids)
                        ON CONFLICT DO NOTHING
                        """)
                .param("incidentId", incidentId)
                .param("ids", evidenceIds.toArray(String[]::new))
                .update();
    }

    /** WAF 로그를 근거로 넣고 사건에 붙인다. 근거 ID는 ev-waf-&lt;waf_event.id&gt;다. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void attach(UUID incidentId, List<WafLogFact> facts) {
        for (WafLogFact fact : facts) {
            attach(
                    incidentId,
                    new Item("ev-waf-" + fact.wafEventId(), "WAF_LOG", fact.content()),
                    fact.sourceRef(),
                    fact.collectedAt(),
                    fact.wafEventId());
        }
    }

    /** 연결 시험의 결과를 근거로 넣고 사건에 붙인다. 근거 ID는 ev-net-&lt;시험 실행 ID&gt;-&lt;시험 이름&gt;이다. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void attachConnectivity(UUID incidentId, List<ConnectivityFact> facts) {
        for (ConnectivityFact fact : facts) {
            String check = fact.runId() + "-" + fact.checkName();
            attach(
                    incidentId,
                    new Item("ev-net-" + check, "CONNECTIVITY", fact.content()),
                    check,
                    fact.testedAt(),
                    null);
        }
    }

    /**
     * 대량 조회의 요약을 근거로 넣고 사건에 붙인다. 사건마다 하나이고 근거 ID는 ev-lookup-&lt;사건 ID&gt;다.
     *
     * @param collectedAt 센 요청 가운데 마지막 것의 시각
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public void attachLookup(UUID incidentId, String content, Instant collectedAt) {
        attach(
                incidentId,
                new Item("ev-lookup-" + incidentId, "LOOKUP", content),
                incidentId.toString(),
                collectedAt,
                null);
    }

    private void attach(UUID incidentId, Item item, String sourceRef, Instant collectedAt, Long wafEventId) {
        jdbc.sql("""
                        WITH added AS (
                            INSERT INTO evidence
                                (id, source, source_ref, content, content_sha256, collected_at, waf_event_id)
                            VALUES (:id, :source, :sourceRef, :content,
                                    encode(sha256(convert_to(:content, 'UTF8')), 'hex'), :collectedAt,
                                    CAST(:wafEventId AS bigint))
                            RETURNING id
                        )
                        INSERT INTO incident_evidence (incident_id, evidence_id) SELECT :incidentId, id FROM added
                        """)
                .param("id", item.id())
                .param("source", item.source())
                .param("sourceRef", sourceRef)
                .param("content", item.content())
                .param("collectedAt", collectedAt.atOffset(ZoneOffset.UTC))
                .param("wafEventId", wafEventId)
                .param("incidentId", incidentId)
                .update();
    }
}
