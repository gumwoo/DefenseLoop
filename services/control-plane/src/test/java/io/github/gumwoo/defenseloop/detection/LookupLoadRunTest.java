package io.github.gumwoo.defenseloop.detection;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.detection.LookupProperties.Endpoint;
import io.github.gumwoo.defenseloop.detection.LookupProperties.Limit;
import io.github.gumwoo.defenseloop.detection.WafIncidents.Limits;
import io.github.gumwoo.defenseloop.detection.WafIncidents.Waf;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.DetectedIncidents;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests;
import io.github.gumwoo.defenseloop.waflog.LookupRequests;
import io.github.gumwoo.defenseloop.waflog.WafLogFormat;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * 조회를 세는 API로 초당 200건이 10분 이어질 때 1분마다 도는 일이 얼마나 걸리는지 잰다(experiments/measure-lookup-count).
 *
 * <p>환경 변수: DEFENSELOOP_LOOKUP_RESULTS(결과 파일의 절대 경로). 로그를 읽어 넣는 시간은 재지 않는다. 요청은 SQL로 넣는다.
 */
@EnabledIfEnvironmentVariable(named = "DEFENSELOOP_LOOKUP_RESULTS", matches = ".+")
@Import(TestcontainersConfiguration.class)
@SpringBootTest(properties = "spring.application.name=lookup-load-run")
class LookupLoadRunTest {

    private static final int MINUTES = 10;
    private static final int PER_MINUTE = 200 * 60;

    /**
     * @param clients IP의 수
     * @param values IP 하나가 조회하는 서로 다른 값의 수. 0이면 요청마다 다르다
     * @param hoursBefore 앞서 이만큼의 시간 동안 IP마다 1분에 한 번씩, 1시간마다 다른 값을 조회했다. 하루면 24가지라 어느 기준도 넘지 않는다
     */
    private record Load(String name, boolean listed, int clients, int values, int hoursBefore) {}

    @Autowired
    IncidentRequests requests;

    @Autowired
    LookupRequests lookupRequests;

    @Autowired
    IncidentEvidence evidence;

    @Autowired
    DetectedIncidents incidents;

    @Autowired
    IncidentTransitions transitions;

    @Autowired
    Environment environment;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    TransactionTemplate transaction;

    @Test
    void measure() throws IOException {
        List<Map<String, Object>> results = new ArrayList<>();
        // 첫 번째는 JVM과 DB가 데워지기 전이라 버린다.
        for (Load load : List.of(
                new Load("warm-up", true, 1, 10, 0),
                new Load("not-listed", false, 1, 10, 0),
                new Load("one-client-ten-values", true, 1, 10, 0),
                new Load("one-client-new-value-each-time", true, 1, 0, 0),
                new Load("12000-clients-ten-values", true, 12_000, 10, 0),
                new Load("1000-clients-new-value-each-time", true, 1_000, 0, 0),
                new Load("1000-clients-after-a-day", true, 1_000, 10, 24))) {
            results.add(run(load));
        }
        results.removeFirst();
        Files.writeString(
                Path.of(System.getenv("DEFENSELOOP_LOOKUP_RESULTS")),
                JsonMapper.builder().build().writerWithDefaultPrettyPrinter().writeValueAsString(results) + "\n");
    }

    private Map<String, Object> run(Load load) {
        Endpoint endpoint = new Endpoint(load.name(), "GET", "/lookup/" + load.name(), "email", false, List.of());
        List<Limit> shippedLimits = Binder.get(environment)
                .bind("defenseloop.detection.lookup", LookupProperties.class)
                .get()
                .limits();
        Waf waf = new Waf(WafLogFormat.CORAZA_AUDIT_JSON, "asset-waf", "asset-app");
        WafIncidents grouping = new WafIncidents(
                waf,
                new Limits(Duration.ofHours(1), 20, 10),
                new LookupValues(load.listed() ? List.of(endpoint) : List.of()),
                requests,
                lookupRequests,
                evidence,
                incidents,
                transitions,
                jdbc,
                transaction);
        LookupIncidents counting = new LookupIncidents(
                waf,
                new LookupProperties(shippedLimits, List.of(endpoint)),
                lookupRequests,
                evidence,
                incidents,
                transitions,
                jdbc,
                transaction);

        before(load, endpoint);
        List<Long> groupMillis = new ArrayList<>();
        List<Long> countMillis = new ArrayList<>();
        for (int minute = 0; minute < MINUTES; minute++) {
            arrive(load, endpoint, minute);
            groupMillis.add(millis(grouping::update));
            countMillis.add(millis(counting::update));
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("load", load);
        result.put("requests", MINUTES * PER_MINUTE);
        result.put("groupMillis", groupMillis);
        result.put("countMillis", countMillis);
        result.put(
                "clientsListed",
                jdbc.sql(
                                "SELECT count(*) FROM lookup_incident_client c JOIN lookup_incident l USING (incident_id) WHERE l.api = ?")
                        .param(endpoint.id())
                        .query(Integer.class)
                        .single());
        return result;
    }

    private void before(Load load, Endpoint endpoint) {
        // 한 번에 넣으면 질의 하나가 시간 제한(application.yaml의 socketTimeout)을 넘는다.
        for (int hour = 0; hour < load.hoursBefore(); hour++) {
            jdbc.sql("""
                            INSERT INTO lookup_minute (source, api, client, value_sha256, minute, first_at, last_at, request_count)
                            SELECT 'CORAZA_AUDIT_JSON', :api, '10.0.' || c / 250 || '.' || c % 250,
                                   encode(sha256(convert_to('user' || :hour || '@shop.example', 'UTF8')), 'hex'), at, at, at, 1
                            FROM generate_series(1, 60) AS m, generate_series(0, :clients - 1) AS c,
                                 LATERAL (SELECT TIMESTAMPTZ '2026-12-23T00:00:00Z' - (:hour * 60 + m) * INTERVAL '1 minute') AS t (at)
                            """)
                    .param("api", endpoint.id())
                    .param("hour", hour)
                    .param("clients", load.clients())
                    .update();
        }
        jdbc.sql("ANALYZE lookup_minute").update();
    }

    private void arrive(Load load, Endpoint endpoint, int minute) {
        jdbc.sql("""
                        INSERT INTO waf_event (source, source_event_id, occurred_at, action, http_method, path, query, client_ip)
                        SELECT 'CORAZA_AUDIT_JSON', :name || '-' || n,
                               TIMESTAMPTZ '2026-12-23T00:00:00Z' + n * INTERVAL '5 milliseconds', 'ALLOW', 'GET', :path,
                               'email=user' || CASE WHEN :values = 0 THEN n ELSE (n / :clients) % :values END || '%40shop.example',
                               '10.0.' || (n % :clients) / 250 || '.' || (n % :clients) % 250
                        FROM generate_series(:first, :last) AS n
                        """)
                .param("name", load.name())
                .param("path", endpoint.path())
                .param("values", load.values())
                .param("clients", load.clients())
                .param("first", minute * PER_MINUTE)
                .param("last", (minute + 1) * PER_MINUTE - 1)
                .update();
        // 운영에서는 autovacuum이 한다. 통계가 없으면 처음 몇 번의 실행 계획이 달라진다.
        jdbc.sql("ANALYZE waf_event").update();
    }

    private static long millis(Runnable work) {
        long start = System.nanoTime();
        work.run();
        return Duration.ofNanos(System.nanoTime() - start).toMillis();
    }
}
