package io.github.gumwoo.defenseloop.detection;

import io.github.gumwoo.defenseloop.detection.LookupProperties.Endpoint;
import io.github.gumwoo.defenseloop.detection.LookupProperties.Limit;
import io.github.gumwoo.defenseloop.detection.WafIncidents.Waf;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.DetectedIncidents;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.waflog.LookupRequests;
import io.github.gumwoo.defenseloop.waflog.LookupRequests.Range;
import io.github.gumwoo.defenseloop.waflog.LookupRequests.Repeated;
import io.github.gumwoo.defenseloop.waflog.LookupRequests.Seen;
import io.github.gumwoo.defenseloop.waflog.LookupRequests.Total;
import io.github.gumwoo.defenseloop.waflog.LookupRequests.Value;
import io.github.gumwoo.defenseloop.waflog.WafLogFormat;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.BinaryOperator;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * IP 하나가 서로 다른 값을 기준보다 많이 조회하면 사건을 만든다. 규칙은 docs/design/lookup-incident.md를 따른다.
 *
 * <p>요청에서 값을 뽑아 적는 것은 {@link WafIncidents}가 한다. 여기서는 적어 둔 것만 센다. 여러 곳에서 동시에 불러도 된다. WAF마다 하나씩만 돈다.
 */
class LookupIncidents {

    /** 처음 기준을 넘었을 때의 근거. 사건이 열려 있는 동안 바뀌는 수는 lookup_incident_client에 있다. 조회한 값과 계정은 넣지 않는다. 읽는 쪽은 analysis의 LookupRuleAnalysis다. */
    private record LookupLog(
            String api,
            String method,
            String path,
            boolean account,
            String client,
            Instant exceededAt,
            Instant lastAt,
            long requests,
            long values,
            long limitSeconds,
            int limitValues) {}

    /**
     * 이 API로 지금까지 만든 사건.
     *
     * @param open 아직 끝나지 않은 사건. 없으면 null
     * @param endedAt 마지막으로 끝난 시각. 그때까지의 요청은 다시 세지 않는다. 끝난 사건이 없으면 null
     */
    private record Earlier(int count, UUID open, Instant endedAt) {}

    /** @param countedAfter 이 뒤의 요청이 기준을 넘긴 것이다 */
    private record Exceeded(String client, Limit limit, Instant at, Instant countedAfter) {}

    private static final String ACTOR = "system:detection";
    private static final int BATCH = 10_000;

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final Waf waf;
    private final LookupProperties properties;
    private final LookupRequests requests;
    private final IncidentEvidence evidence;
    private final DetectedIncidents incidents;
    private final IncidentTransitions transitions;
    private final JdbcClient jdbc;
    private final TransactionTemplate transaction;

    LookupIncidents(
            Waf waf,
            LookupProperties properties,
            LookupRequests requests,
            IncidentEvidence evidence,
            DetectedIncidents incidents,
            IncidentTransitions transitions,
            JdbcClient jdbc,
            TransactionTemplate transaction) {
        this.waf = waf;
        this.properties = properties;
        this.requests = requests;
        this.evidence = evidence;
        this.incidents = incidents;
        this.transitions = transitions;
        this.jdbc = jdbc;
        this.transaction = transaction;
    }

    void update() {
        int seen;
        do {
            seen = transaction.execute(status -> countBatch());
        } while (seen == BATCH);
    }

    /** @return 이번에 센 요청 수 */
    private int countBatch() {
        // 둘이 돌면 같은 API의 사건을 두 개 만든다.
        jdbc.sql("SELECT pg_advisory_xact_lock(hashtext('lookup_incident:' || :source))")
                .param("source", waf.source().name())
                .query(rs -> {});
        List<Repeated> arrived = requests.takeUncounted(waf.source(), BATCH);
        Map<String, List<Repeated>> byApi = arrived.stream().collect(Collectors.groupingBy(Repeated::api));
        properties.endpoints().stream()
                .filter(endpoint -> byApi.containsKey(endpoint.id()))
                .forEach(endpoint -> count(endpoint, byApi.get(endpoint.id())));
        return arrived.stream().mapToInt(it -> (int) it.requests()).sum();
    }

    private void count(Endpoint endpoint, List<Repeated> arrived) {
        Earlier earlier = earlier(endpoint);
        UUID open = earlier.open();
        Map<String, Instant> listed = open == null ? Map.of() : listed(open, arrived);
        // 이미 적은 IP는 처음부터 다시 세지 않고 새로 온 것만 더한다. 다시 세면 많이 보낼수록 느려진다.
        List<Total> more = more(endpoint, arrived, listed);
        requests.add(waf.source(), endpoint.id(), arrived);
        if (!more.isEmpty()) {
            refresh(open, more);
        }

        List<Exceeded> exceeded = exceeded(
                endpoint,
                arrived.stream().filter(it -> !listed.containsKey(it.client())).toList(),
                earlier.endedAt());
        if (open != null) {
            exceeded.forEach(it -> list(open, endpoint, it));
        } else if (!exceeded.isEmpty()) {
            create(endpoint, earlier.count() + 1, exceeded);
        }
    }

    private Earlier earlier(Endpoint endpoint) {
        return jdbc.sql("""
                        SELECT count(*) AS incidents,
                               (array_agg(i.id) FILTER (WHERE i.state NOT IN ('RESOLVED', 'ROLLED_BACK')))[1] AS open,
                               max(i.state_changed_at) FILTER (WHERE i.state IN ('RESOLVED', 'ROLLED_BACK')) AS ended_at
                        FROM lookup_incident l
                        JOIN incident i ON i.id = l.incident_id
                        WHERE l.source = :source AND l.api = :api
                        """)
                .param("source", waf.source().name())
                .param("api", endpoint.id())
                .query((rs, row) -> {
                    OffsetDateTime endedAt = rs.getObject("ended_at", OffsetDateTime.class);
                    return new Earlier(
                            rs.getInt("incidents"),
                            rs.getObject("open", UUID.class),
                            endedAt == null ? null : endedAt.toInstant());
                })
                .single();
    }

    // ---- 기준을 넘은 IP

    /**
     * @param endedAt {@link Earlier#endedAt}
     * @return 먼저 넘은 순서
     */
    private List<Exceeded> exceeded(Endpoint endpoint, List<Repeated> arrived, Instant endedAt) {
        return properties.limits(endpoint).stream()
                .flatMap(limit -> exceeded(endpoint, limit, arrived, endedAt))
                .collect(Collectors.toMap(
                        Exceeded::client, it -> it, BinaryOperator.minBy(Comparator.comparing(Exceeded::at))))
                .values()
                .stream()
                .sorted(Comparator.comparing(Exceeded::at).thenComparing(Exceeded::client))
                .toList();
    }

    /**
     * 새로 온 요청의 앞뒤를 함께 본다. 늦게 온 로그가 먼저 온 로그보다 이른 시각일 수 있어, 앞쪽만 보면 둘을 합쳐 세지 못한다.
     *
     * <p>기준마다 그 기준의 시간만큼만 본다. 긴 시간으로 한 번에 거르면 하루에 조금씩 조회한 IP가 모두 걸려, 하나씩 창을 밀어 보느라 1분 안에 끝나지 않는다.
     */
    private Stream<Exceeded> exceeded(Endpoint endpoint, Limit limit, List<Repeated> arrived, Instant endedAt) {
        Map<String, Range> ranges = arrived.stream()
                .filter(it -> endedAt == null || it.last().isAfter(endedAt))
                .map(it -> new Range(
                        it.client(),
                        later(it.first().minus(limit.window()), endedAt),
                        it.last().plus(limit.window())))
                .collect(Collectors.toMap(Range::client, range -> range, LookupIncidents::both));
        return requests.clientsAbove(waf.source(), endpoint.id(), ranges.values(), limit.values()).stream()
                .map(ranges::get)
                .flatMap(range -> firstExceeded(limit, requests.seen(waf.source(), endpoint.id(), range)).stream()
                        .map(at -> new Exceeded(
                                range.client(), limit, at, later(at.minus(limit.window()), range.after()))));
    }

    /** @param seen 시각 순서 */
    static Optional<Instant> firstExceeded(Limit limit, List<Seen> seen) {
        Deque<Seen> window = new ArrayDeque<>();
        Map<String, Integer> times = new HashMap<>();
        for (Seen next : seen) {
            Instant after = next.at().minus(limit.window());
            while (!window.isEmpty() && !window.getFirst().at().isAfter(after)) {
                times.computeIfPresent(window.removeFirst().valueSha256(), (value, n) -> n == 1 ? null : n - 1);
            }
            window.addLast(next);
            times.merge(next.valueSha256(), 1, Integer::sum);
            if (times.size() > limit.values()) {
                return Optional.of(next.at());
            }
        }
        return Optional.empty();
    }

    private static Range both(Range one, Range other) {
        return new Range(
                one.client(),
                one.after().isBefore(other.after()) ? one.after() : other.after(),
                later(one.until(), other.until()));
    }

    private static Instant later(Instant time, Instant other) {
        return other != null && other.isAfter(time) ? other : time;
    }

    // ---- 사건에 적기

    /** 새로 온 요청의 IP 가운데 이미 이 사건에 적은 것과, 언제부터 세는지. */
    private Map<String, Instant> listed(UUID incidentId, List<Repeated> arrived) {
        Map<String, Instant> listed = new HashMap<>();
        jdbc.sql("""
                        SELECT client, counted_after FROM lookup_incident_client
                        WHERE incident_id = :id AND client = ANY(:clients)
                        """)
                .param("id", incidentId)
                .param(
                        "clients",
                        arrived.stream().map(Repeated::client).distinct().toArray(String[]::new))
                .query(rs -> {
                    listed.put(
                            rs.getString("client"),
                            rs.getObject("counted_after", OffsetDateTime.class).toInstant());
                });
        return listed;
    }

    /**
     * 이미 적은 IP가 이번에 더 보낸 것. 값은 그 IP가 처음 조회한 것만 센다. 새로 온 요청을 {@link LookupRequests#add}로 더하기 전에 불러야 한다.
     *
     * @param listed IP마다 언제부터 세는지
     */
    private List<Total> more(Endpoint endpoint, List<Repeated> arrived, Map<String, Instant> listed) {
        Map<String, List<Repeated>> byClient = arrived.stream()
                .filter(it -> listed.containsKey(it.client()) && it.last().isAfter(listed.get(it.client())))
                .collect(Collectors.groupingBy(Repeated::client));
        if (byClient.isEmpty()) {
            return List.of();
        }
        Set<Value> values = byClient.values().stream()
                .flatMap(List::stream)
                .map(it -> new Value(it.client(), it.valueSha256(), listed.get(it.client())))
                .collect(Collectors.toSet());
        Map<String, Long> neverSeen = requests.neverSeen(waf.source(), endpoint.id(), values).stream()
                .collect(Collectors.groupingBy(Value::client, Collectors.counting()));
        return byClient.entrySet().stream()
                .map(it -> new Total(
                        it.getKey(),
                        it.getValue().stream().mapToLong(Repeated::requests).sum(),
                        neverSeen.getOrDefault(it.getKey(), 0L),
                        it.getValue().stream()
                                .map(Repeated::last)
                                .max(Comparator.naturalOrder())
                                .orElseThrow()))
                .toList();
    }

    private void refresh(UUID incidentId, List<Total> more) {
        jdbc.sql("""
                        UPDATE lookup_incident_client c
                        SET last_at = GREATEST(c.last_at, m.last_at),
                            request_count = c.request_count + m.requests,
                            value_count = c.value_count + m.values
                        FROM unnest(:clients, :requests, :values, CAST(:lastAt AS timestamptz[]))
                            AS m (client, requests, values, last_at)
                        WHERE c.incident_id = :id AND c.client = m.client
                        """)
                .param("clients", more.stream().map(Total::client).toArray(String[]::new))
                .param("requests", more.stream().map(Total::requests).toArray(Long[]::new))
                .param("values", more.stream().map(Total::values).toArray(Long[]::new))
                .param("lastAt", more.stream().map(it -> it.last().toString()).toArray(String[]::new))
                .param("id", incidentId)
                .update();
    }

    private Total list(UUID incidentId, Endpoint endpoint, Exceeded exceeded) {
        Total total = requests.total(waf.source(), endpoint.id(), exceeded.client(), exceeded.countedAfter());
        jdbc.sql("""
                        INSERT INTO lookup_incident_client
                            (incident_id, client, exceeded_at, limit_seconds, limit_values, counted_after, last_at,
                             request_count, value_count)
                        VALUES (:id, :client, :exceededAt, :limitSeconds, :limitValues, :countedAfter, :lastAt,
                                :requests, :values)
                        """)
                .param("id", incidentId)
                .param("client", exceeded.client())
                .param("exceededAt", exceeded.at().atOffset(ZoneOffset.UTC))
                .param("limitSeconds", exceeded.limit().window().toSeconds())
                .param("limitValues", exceeded.limit().values())
                .param("countedAfter", exceeded.countedAfter().atOffset(ZoneOffset.UTC))
                .param("lastAt", total.last().atOffset(ZoneOffset.UTC))
                .param("requests", total.requests())
                .param("values", total.values())
                .update();
        return total;
    }

    /**
     * @param number 이 API의 몇 번째 사건인지. 같은 번호의 사건은 둘이 될 수 없다
     * @param exceeded 먼저 넘은 순서. 하나 이상이다
     */
    private void create(Endpoint endpoint, int number, List<Exceeded> exceeded) {
        Exceeded first = exceeded.getFirst();
        UUID id = incidents.add(
                "lookup:%s:%s:%d".formatted(waf.source(), endpoint.id(), number),
                title(endpoint),
                waf.appAssetId(),
                waf.wafAssetId());
        jdbc.sql("INSERT INTO lookup_incident (incident_id, source, api) VALUES (:id, :source, :api)")
                .param("id", id)
                .param("source", waf.source().name())
                .param("api", endpoint.id())
                .update();
        Total total = list(id, endpoint, first);
        exceeded.stream().skip(1).forEach(it -> list(id, endpoint, it));
        evidence.attachLookup(
                id,
                JSON.writeValueAsString(new LookupLog(
                        endpoint.id(),
                        endpoint.method(),
                        endpoint.path(),
                        endpoint.account(),
                        first.client(),
                        first.at(),
                        total.last(),
                        total.requests(),
                        total.values(),
                        first.limit().window().toSeconds(),
                        first.limit().values())),
                total.last());
        Triage.move(
                jdbc,
                transitions,
                id,
                ACTOR,
                "대상 WAF가 등록된 자산이 아님(" + waf.wafAssetId() + ")",
                reason(endpoint, first.limit()));
    }

    /** 앱이 토큰을 받아 줬는지 모를 때가 있어 "여러 계정 접근"이라고 쓰지 않는다. */
    private static String title(Endpoint endpoint) {
        return (endpoint.account() ? "여러 계정 번호 사용: " : "대량 조회: ") + endpoint.method() + " " + endpoint.path();
    }

    private String reason(Endpoint endpoint, Limit limit) {
        if (!endpoint.account()) {
            return "IP 하나가 %s 안에 서로 다른 값을 %d가지 넘게 조회함".formatted(text(limit.window()), limit.values());
        }
        String reason = "IP 하나가 %s 안에 서로 다른 계정 번호가 적힌 토큰을 %d가지 넘게 보냄".formatted(text(limit.window()), limit.values());
        return waf.source() == WafLogFormat.AWS_WAF ? reason + ". 앱이 받아 줬는지는 확인하지 못함" : reason;
    }

    private static String text(Duration window) {
        if (window.toSecondsPart() != 0) {
            return window.toSeconds() + "초";
        }
        return window.toMinutesPart() != 0 ? window.toMinutes() + "분" : window.toHours() + "시간";
    }
}
