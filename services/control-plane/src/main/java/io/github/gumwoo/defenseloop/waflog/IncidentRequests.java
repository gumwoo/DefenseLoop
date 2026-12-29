package io.github.gumwoo.defenseloop.waflog;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import tools.jackson.databind.json.JsonMapper;

/** 저장한 이벤트를 사건으로 묶는 데 쓴다. {@link RequestRules}와 달리 요청을 보낸 쪽이 쓴 값(메서드, 경로, 쿼리, 규칙에 걸린 값)도 준다. */
@Repository
public class IncidentRequests {

    /**
     * 아직 어느 사건의 요청인지 정하지 않은 이벤트.
     *
     * @param id {@code waf_event.id}
     * @param testId 시험 ID. 없으면 null
     * @param firstOfTestId 같은 시험 ID의 이벤트 가운데 가장 이르면 true. 시험 ID가 없으면 false
     * @param clientIp 요청을 보낸 IP. 없으면 null
     * @param accountHmac {@link WafEvent#accountHmac}
     * @param responseStatus {@link WafEvent#responseStatus}
     */
    public record Ungrouped(
            long id,
            Instant occurredAt,
            String testId,
            boolean firstOfTestId,
            String method,
            String path,
            String query,
            String clientIp,
            String accountHmac,
            Integer responseStatus,
            RequestRules.Request rules) {}

    /**
     * 사건의 근거로 고른 이벤트.
     *
     * @param sourceEventId 원본 로그의 ID({@link WafEvent#sourceEventId})
     * @param matchedData 규칙에 걸린 요청 값({@link WafEvent#matchedData})
     */
    public record Picked(
            long id,
            String sourceEventId,
            Instant occurredAt,
            Instant ingestedAt,
            String method,
            String path,
            String query,
            RequestRules.Request rules,
            List<WafEvent.MatchedData> matchedData) {}

    /** @param kinds 사건의 요청이 서로 다른 몇 가지인지. 고른 것만 센 수가 아니다 */
    public record Selection(int kinds, List<Picked> picked) {}

    private final JdbcClient jdbc;
    private final JsonMapper json;

    IncidentRequests(JdbcClient jdbc, JsonMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    /** 이른 요청부터 limit개. */
    public List<Ungrouped> ungrouped(WafLogFormat source, int limit) {
        return jdbc.sql("SELECT e.id, e.occurred_at, e.test_id, e.http_method, e.path, e.query, e.client_ip, "
                        + "e.account_hmac, e.response_status, "
                        + RequestRules.COLUMNS
                        + """
                        , e.test_id IS NOT NULL AND NOT EXISTS (
                            SELECT 1 FROM waf_event o
                            WHERE o.test_id = e.test_id AND (o.occurred_at, o.id) < (e.occurred_at, e.id)
                        ) AS first_of_test_id
                        FROM waf_event e
                        WHERE e.source = :source AND e.grouped_at IS NULL
                        ORDER BY e.occurred_at, e.id
                        LIMIT :limit
                        """)
                .param("source", source.name())
                .param("limit", limit)
                .query((rs, row) -> new Ungrouped(
                        rs.getLong("id"),
                        instant(rs, "occurred_at"),
                        rs.getString("test_id"),
                        rs.getBoolean("first_of_test_id"),
                        rs.getString("http_method"),
                        rs.getString("path"),
                        rs.getString("query"),
                        rs.getString("client_ip"),
                        rs.getString("account_hmac"),
                        rs.getObject("response_status", Integer.class),
                        RequestRules.request(rs)))
                .list();
    }

    /**
     * 계정의 해시는 여기서 비운다. 남기면 계정마다 무엇을 봤는지 쌓인다. 셀 요청의 것은 그 전에 {@link LookupRequests#mark}가 옮겨 적는다.
     *
     * @param incidentId 이 이벤트를 센 사건. 사건으로 만들지 않는 이벤트면 null
     */
    public void markGrouped(Collection<Long> eventIds, UUID incidentId) {
        jdbc.sql("""
                        UPDATE waf_event
                        SET grouped_at = now(), incident_id = CAST(:incidentId AS uuid), account_hmac = NULL
                        WHERE id = ANY(:ids)
                        """)
                .param("incidentId", incidentId)
                .param("ids", eventIds.toArray(Long[]::new))
                .update();
    }

    /**
     * 사건의 요청에서 서로 다른 것이 되도록 많이 들어가게 고른다. 시각과 IP를 빼고 저장한 값이 모두 같으면 같은 요청으로 본다.
     *
     * <p>가짓수가 limit보다 많거나 같은 요청이 여럿이면 사건 ID를 섞은 해시 순으로 고른다. 먼저 온 요청에 치우치지 않고, 보내는 쪽이 무엇이 뽑힐지 미리 알 수 없다.
     */
    public Selection select(UUID incidentId, int limit) {
        record Row(int kinds, Picked picked) {}
        List<Row> rows = jdbc.sql(
                        "SELECT e.*, count(*) FILTER (WHERE nth = 1) OVER () AS kinds, " + RequestRules.COLUMNS + """
                        FROM (
                            SELECT w.*, md5(w.incident_id::text || w.id) AS shuffled,
                                   row_number() OVER (
                                       PARTITION BY http_method, path, query, action, matched_rules, matched_data,
                                                    terminating_rule_id, terminating_group_rule_id
                                       ORDER BY md5(w.incident_id::text || w.id)) AS nth
                            FROM waf_event w
                            WHERE w.incident_id = :incidentId
                        ) e
                        ORDER BY nth, shuffled
                        LIMIT :limit
                        """)
                .param("incidentId", incidentId)
                .param("limit", limit)
                .query((rs, row) -> new Row(
                        rs.getInt("kinds"),
                        new Picked(
                                rs.getLong("id"),
                                rs.getString("source_event_id"),
                                instant(rs, "occurred_at"),
                                instant(rs, "ingested_at"),
                                rs.getString("http_method"),
                                rs.getString("path"),
                                rs.getString("query"),
                                RequestRules.request(rs),
                                List.of(json.readValue(rs.getString("matched_data"), WafEvent.MatchedData[].class)))))
                .list();
        return new Selection(
                rows.isEmpty() ? 0 : rows.getFirst().kinds(),
                rows.stream().map(Row::picked).toList());
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        return rs.getObject(column, OffsetDateTime.class).toInstant();
    }
}
