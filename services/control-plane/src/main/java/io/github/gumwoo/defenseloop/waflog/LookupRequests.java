package io.github.gumwoo.defenseloop.waflog;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** 대량 조회를 세는 데 쓰는 {@code waf_event}의 열을 쓰고 읽는다. 무엇을 셀지와 기준값은 detection이 정한다(docs/design/lookup-incident.md). */
@Repository
public class LookupRequests {

    /**
     * 요청 하나가 조회한 값.
     *
     * @param eventId {@code waf_event.id}
     * @param api 설정에 적은 API ID
     * @param client 요청을 보낸 IP. IPv6면 /64 네트워크
     */
    public record Lookup(long eventId, String api, String client, String valueSha256) {}

    /** IP 하나가 1분 안에 같은 값을 조회한 요청들. 시각은 처음과 마지막 요청의 것이다. */
    public record Repeated(String api, String client, String valueSha256, long requests, Instant first, Instant last) {}

    /** @param after 이 뒤에 조회한 적이 있는지 본다 */
    public record Value(String client, String valueSha256, Instant after) {}

    /** @param after 이 시각의 요청은 넣지 않는다 */
    public record Range(String client, Instant after, Instant until) {}

    /** @param values 서로 다른 값의 수 */
    public record Total(String client, long requests, long values, Instant last) {}

    public record Seen(Instant at, String valueSha256) {}

    /** 질의 하나가 시간 제한(application.yaml의 socketTimeout)에 걸리지 않게 나눈다. 넘으면 다음에도 같은 자리에서 다시 넘어 세는 일이 멈춘다. */
    private static final int CLIENTS_AT_ONCE = 100;

    private final JdbcClient jdbc;

    LookupRequests(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public void mark(Collection<Lookup> lookups) {
        jdbc.sql("""
                        UPDATE waf_event e
                        SET lookup_api = l.api, lookup_client = l.client, lookup_value_sha256 = l.value, lookup_pending = true
                        FROM unnest(:ids, :apis, :clients, :values) AS l (id, api, client, value)
                        WHERE e.id = l.id
                        """)
                .param("ids", lookups.stream().map(Lookup::eventId).toArray(Long[]::new))
                .param("apis", texts(lookups, Lookup::api))
                .param("clients", texts(lookups, Lookup::client))
                .param("values", texts(lookups, Lookup::valueSha256))
                .update();
    }

    /** 아직 세지 않은 요청을 limit개까지 센 것으로 적는다. 같은 트랜잭션에서 사건까지 반영해야 앱이 꺼져도 빠지지 않는다. */
    public List<Repeated> takeUncounted(WafLogFormat source, int limit) {
        return jdbc.sql("""
                        WITH taken AS (
                            UPDATE waf_event SET lookup_pending = false
                            WHERE id IN (
                                SELECT id FROM waf_event
                                WHERE source = :source AND lookup_pending
                                ORDER BY id
                                LIMIT :limit)
                            RETURNING lookup_api, lookup_client, lookup_value_sha256, occurred_at
                        )
                        SELECT lookup_api, lookup_client, lookup_value_sha256, count(*) AS requests,
                               min(occurred_at) AS first_at, max(occurred_at) AS last_at
                        FROM taken
                        GROUP BY lookup_api, lookup_client, lookup_value_sha256, date_trunc('minute', occurred_at, 'UTC')
                        """)
                .param("source", source.name())
                .param("limit", limit)
                .query((rs, row) -> new Repeated(
                        rs.getString("lookup_api"),
                        rs.getString("lookup_client"),
                        rs.getString("lookup_value_sha256"),
                        rs.getLong("requests"),
                        instant(rs, "first_at"),
                        instant(rs, "last_at")))
                .list();
    }

    /** 센 요청에 더한다. 아래의 물음은 모두 여기에 더한 것만 본다. */
    public void add(WafLogFormat source, String api, Collection<Repeated> lookups) {
        jdbc.sql("""
                        INSERT INTO lookup_minute AS m
                            (source, api, client, value_sha256, minute, first_at, last_at, request_count)
                        SELECT :source, :api, l.client, l.value, date_trunc('minute', l.first_at, 'UTC'),
                               l.first_at, l.last_at, l.requests
                        FROM unnest(:clients, :values, CAST(:first AS timestamptz[]), CAST(:last AS timestamptz[]),
                                    :requests) AS l (client, value, first_at, last_at, requests)
                        ON CONFLICT (source, api, client, value_sha256, minute) DO UPDATE
                            SET first_at = LEAST(m.first_at, excluded.first_at),
                                last_at = GREATEST(m.last_at, excluded.last_at),
                                request_count = m.request_count + excluded.request_count
                        """)
                .param("source", source.name())
                .param("api", api)
                .param("clients", texts(lookups, Repeated::client))
                .param("values", texts(lookups, Repeated::valueSha256))
                .param("first", texts(lookups, it -> it.first().toString()))
                .param("last", texts(lookups, it -> it.last().toString()))
                .param("requests", lookups.stream().map(Repeated::requests).toArray(Long[]::new))
                .update();
    }

    /** @return 그 IP가 처음 조회한 값 */
    public List<Value> neverSeen(WafLogFormat source, String api, Collection<Value> values) {
        return jdbc.sql("""
                        SELECT v.client, v.value, v.after
                        FROM unnest(:clients, :values, CAST(:after AS timestamptz[])) AS v (client, value, after)
                        WHERE NOT EXISTS (
                            SELECT 1 FROM lookup_minute m
                            WHERE m.source = :source AND m.api = :api AND m.client = v.client
                              AND m.value_sha256 = v.value
                              AND m.minute >= date_trunc('minute', v.after, 'UTC') AND m.last_at > v.after)
                        """)
                .param("source", source.name())
                .param("api", api)
                .param("clients", texts(values, Value::client))
                .param("values", texts(values, Value::valueSha256))
                .param("after", texts(values, value -> value.after().toString()))
                .query((rs, row) -> new Value(rs.getString("client"), rs.getString("value"), instant(rs, "after")))
                .list();
    }

    /**
     * 기간 안에 조회한 서로 다른 값이 values보다 많을 수 있는 IP. IP마다 따로 묻지 않고 여럿을 한 번에 거른다.
     *
     * <p>기간의 양 끝은 1분 단위로 넉넉하게 본다. 정확한 것은 {@link #seen}으로 정한다.
     */
    public Set<String> clientsAbove(WafLogFormat source, String api, Collection<Range> ranges, int values) {
        List<Range> all = List.copyOf(ranges);
        Set<String> above = new HashSet<>();
        for (int from = 0; from < all.size(); from += CLIENTS_AT_ONCE) {
            List<Range> some = all.subList(from, Math.min(from + CLIENTS_AT_ONCE, all.size()));
            above.addAll(jdbc.sql("""
                            SELECT r.client
                            FROM unnest(:clients, CAST(:after AS timestamptz[]), CAST(:until AS timestamptz[]))
                                AS r (client, after, until)
                            WHERE (SELECT count(DISTINCT m.value_sha256) FROM lookup_minute m
                                   WHERE m.source = :source AND m.api = :api AND m.client = r.client
                                     AND m.minute >= date_trunc('minute', r.after, 'UTC') AND m.minute <= r.until) > :values
                            """)
                    .param("source", source.name())
                    .param("api", api)
                    .param("clients", texts(some, Range::client))
                    .param("after", texts(some, range -> range.after().toString()))
                    .param("until", texts(some, range -> range.until().toString()))
                    .param("values", values)
                    .query(String.class)
                    .set());
        }
        return above;
    }

    /**
     * IP 하나가 기간 안에 조회한 값을 시각 순서로 준다.
     *
     * <p>같은 값은 1분마다 처음과 마지막만 준다. 1분 이상의 시간 안에 서로 다른 값이 몇인지 세는 데는 그것으로 충분하다.
     */
    public List<Seen> seen(WafLogFormat source, String api, Range range) {
        return jdbc.sql("""
                        WITH minutes AS (
                            SELECT value_sha256 AS value, first_at, last_at FROM lookup_minute
                            WHERE source = :source AND api = :api AND client = :client
                              AND minute >= date_trunc('minute', :after, 'UTC') AND minute <= :until
                        )
                        SELECT first_at AS at, value FROM minutes WHERE first_at > :after AND first_at <= :until
                        UNION
                        SELECT last_at, value FROM minutes WHERE last_at > :after AND last_at <= :until
                        ORDER BY at, value
                        """)
                .param("source", source.name())
                .param("api", api)
                .param("client", range.client())
                .param("after", range.after().atOffset(ZoneOffset.UTC))
                .param("until", range.until().atOffset(ZoneOffset.UTC))
                .query((rs, row) -> new Seen(instant(rs, "at"), rs.getString("value")))
                .list();
    }

    /**
     * IP 하나가 after 뒤에 보낸 조회의 합계. 요청이 하나 이상 있을 때만 부른다.
     *
     * <p>요청 수는 1분 단위로 더한다. after와 같은 1분 안에서 앞서 보낸 요청이 섞일 수 있다.
     */
    public Total total(WafLogFormat source, String api, String client, Instant after) {
        return jdbc.sql("""
                        SELECT sum(request_count) AS requests, count(DISTINCT value_sha256) AS distinct_values,
                               max(last_at) AS last_at
                        FROM lookup_minute
                        WHERE source = :source AND api = :api AND client = :client
                          AND minute >= date_trunc('minute', :after, 'UTC') AND last_at > :after
                        """)
                .param("source", source.name())
                .param("api", api)
                .param("client", client)
                .param("after", after.atOffset(ZoneOffset.UTC))
                .query((rs, row) -> new Total(
                        client, rs.getLong("requests"), rs.getLong("distinct_values"), instant(rs, "last_at")))
                .single();
    }

    private static <T> String[] texts(Collection<T> items, Function<T, String> text) {
        return items.stream().map(text).toArray(String[]::new);
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        return rs.getObject(column, OffsetDateTime.class).toInstant();
    }
}
