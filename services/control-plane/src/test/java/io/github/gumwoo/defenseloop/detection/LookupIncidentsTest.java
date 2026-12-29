package io.github.gumwoo.defenseloop.detection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.detection.LookupProperties.Endpoint;
import io.github.gumwoo.defenseloop.detection.LookupProperties.Limit;
import io.github.gumwoo.defenseloop.detection.WafIncidents.Limits;
import io.github.gumwoo.defenseloop.detection.WafIncidents.Waf;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.DetectedIncidents;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.waflog.CorazaLog;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests;
import io.github.gumwoo.defenseloop.waflog.LookupRequests;
import io.github.gumwoo.defenseloop.waflog.WafLogFormat;
import io.github.gumwoo.defenseloop.waflog.WafLogIngest;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * 대량 조회로 사건이 언제, 무엇으로 만들어지는지 본다(docs/design/lookup-incident.md). 요청은 WAF 로그로 넣는다.
 *
 * <p>근거로 쓴 사건은 지울 수 없어, 시험마다 API ID를 다르게 해서 나눈다.
 */
@Import(TestcontainersConfiguration.class)
@SpringBootTest(properties = "spring.application.name=lookup-incidents-test")
class LookupIncidentsTest {

    private static final String WAF = "asset-test-waf";
    private static final String APP = "asset-test-app";
    private static final String PATH = "/rest/user/security-question";
    private static final String IP = "192.0.2.1";
    private static final String OTHER_IP = "192.0.2.2";
    private static final Instant START = Instant.parse("2026-12-23T00:00:00Z");
    private static final String ACCOUNT_PATH = "/api/Addresss";
    private static final Limit TEN_MINUTES = new Limit(Duration.ofMinutes(10), 10);
    private static final Limit SHORT = new Limit(Duration.ofMinutes(30), 10);
    private static final Limit DAY = new Limit(Duration.ofHours(24), 50);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private record Incident(UUID id, String title, String state, String source, String target) {}

    private record Client(
            String client,
            Instant exceededAt,
            Duration window,
            int limit,
            Instant lastAt,
            long requests,
            long values) {}

    @Autowired
    WafLogIngest ingest;

    @Autowired
    ApplicationContext app;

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
    JdbcClient jdbc;

    @Autowired
    TransactionTemplate transaction;

    private final String api = "api-" + UUID.randomUUID();

    @BeforeEach
    void registerAssets() {
        jdbc.sql("""
                        INSERT INTO asset (id, kind, name, environment)
                        VALUES (?, 'WAF_WEB_ACL', 'waf', 'LOCAL'), (?, 'WEB_APP', 'app', 'LOCAL')
                        ON CONFLICT DO NOTHING
                        """).params(WAF, APP).update();
    }

    // ---- 기준

    @Test
    void elevenValuesInThirtyMinutesMakeAnIncident() {
        lookups(IP, minutes(0), 1, 10);
        run();
        assertThat(all()).isEmpty();

        lookups(IP, minutes(20), 11, 11);
        run();
        Incident incident = all().getFirst();
        assertThat(all()).hasSize(1);
        assertThat(incident)
                .extracting(Incident::title, Incident::state, Incident::source, Incident::target)
                .containsExactly("대량 조회: GET " + PATH, "TRIAGED", APP, WAF);
        assertThat(clientsOf(incident))
                .containsExactly(new Client(IP, minutes(20), SHORT.window(), 10, minutes(20), 11, 11));
        assertThat(reasons(incident)).containsExactly("IP 하나가 30분 안에 서로 다른 값을 10가지 넘게 조회함");
    }

    /** 근거는 고칠 수 없으므로 조회한 값을 남기지 않는다. */
    @Test
    void evidenceIsASummaryWithoutTheValues() {
        lookups(IP, minutes(0), 1, 12);
        run();

        Incident incident = all().getFirst();
        assertThat(evidence.collectedFor(incident.id())).singleElement().satisfies(item -> {
            assertThat(item.id()).isEqualTo("ev-lookup-" + incident.id());
            assertThat(item.source()).isEqualTo("LOOKUP");
            assertThat(item.content()).doesNotContain("user1", "%40", "@");
            assertThat(JSON.readTree(item.content()))
                    .isEqualTo(JSON.valueToTree(new TreeMap<>(Map.ofEntries(
                            Map.entry("api", api),
                            Map.entry("method", "GET"),
                            Map.entry("path", PATH),
                            Map.entry("account", false),
                            Map.entry("client", IP),
                            Map.entry("exceededAt", minutes(0).plusSeconds(10).toString()),
                            Map.entry("lastAt", minutes(0).plusSeconds(11).toString()),
                            Map.entry("requests", 12),
                            Map.entry("values", 12),
                            Map.entry("limitSeconds", 1800),
                            Map.entry("limitValues", 10)))));
        });
    }

    /** 30분이 지난 요청은 세지 않는다. */
    @Test
    void valuesFurtherApartThanTheWindowAreNotAddedUp() {
        IntStream.rangeClosed(0, 40).forEach(i -> lookups(IP, minutes(i * 3), i, i));
        run();
        assertThat(all()).isEmpty();

        // 11번째보다 29분 59초 앞선 요청까지는 함께 센다.
        lookups(OTHER_IP, minutes(0).plusSeconds(10), 1, 1);
        lookups(OTHER_IP, minutes(30), 2, 11);
        run();
        assertThat(clientsOf(all().getFirst()))
                .extracting(Client::client, Client::exceededAt)
                .containsExactly(tuple(OTHER_IP, minutes(30).plusSeconds(9)));
    }

    @Test
    void fiftyOneValuesSpreadOverADayMakeAnIncident() {
        IntStream.range(0, 50).forEach(i -> lookups(IP, minutes(i * 28), i, i));
        run();
        assertThat(all()).isEmpty();

        lookups(IP, minutes(50 * 28), 50, 50);
        run();
        assertThat(clientsOf(all().getFirst()))
                .containsExactly(new Client(IP, minutes(1400), DAY.window(), 50, minutes(1400), 51, 51));
        assertThat(reasons(all().getFirst())).containsExactly("IP 하나가 24시간 안에 서로 다른 값을 50가지 넘게 조회함");
    }

    @Test
    void theSameValueIsCountedOnceHoweverOften() {
        send(IntStream.range(0, 1000).mapToObj(i -> line(IP, START.plusSeconds(i), "GET", uri("same"))));
        run();
        assertThat(uncounted()).isZero();
        assertThat(all()).isEmpty();

        // 되풀이해 보내도 1분에 한 줄이다. 늘면 다음에 셀 때 읽는 양도 는다.
        send(IntStream.range(0, 1000).mapToObj(i -> line(IP, START.plusSeconds(i), "GET", uri("same"))));
        run();
        assertThat(jdbc.sql("SELECT request_count FROM lookup_minute WHERE api = ? ORDER BY minute")
                        .param(api)
                        .query(Integer.class)
                        .list())
                .hasSize(17)
                .startsWith(120)
                .endsWith(80);
    }

    /** 읽을 양을 줄이려고 같은 값은 1분마다 처음과 마지막만 읽는다. 다 읽어 센 것과 같아야 한다. */
    @Test
    void readingOnlyTheFirstAndLastOfAMinuteCountsTheSame() {
        Random random = new Random(20261228);
        Map<String, List<LookupRequests.Seen>> sent = new TreeMap<>();
        List<String> lines = new ArrayList<>();
        for (int client = 0; client < 12; client++) {
            String ip = "198.51.100." + client;
            // 자주 보낼수록 기준을 넘는다. 넘는 IP와 넘지 않는 IP가 섞이게 한다.
            int howMany = 20 + client * 12;
            List<LookupRequests.Seen> seen = new ArrayList<>();
            for (int i = 0; i < howMany; i++) {
                Instant at = START.plusMillis(random.nextInt(4 * 3600 * 1000));
                String value = "v" + random.nextInt(20);
                seen.add(new LookupRequests.Seen(at, value));
                lines.add(line(ip, at, "GET", uri(value)));
            }
            seen.sort(Comparator.comparing(LookupRequests.Seen::at));
            sent.put(ip, seen);
        }
        send(lines.stream());
        run();

        Map<String, Instant> expected = new TreeMap<>();
        sent.forEach((ip, seen) -> byCountingAgainForEachRequest(SHORT, seen).ifPresent(at -> expected.put(ip, at)));
        assertThat(expected).hasSizeBetween(3, 9);
        assertThat(clientsOf(all().getFirst()).stream().collect(Collectors.toMap(Client::client, Client::exceededAt)))
                .isEqualTo(expected);
    }

    private static Optional<Instant> byCountingAgainForEachRequest(Limit limit, List<LookupRequests.Seen> seen) {
        return seen.stream()
                .map(LookupRequests.Seen::at)
                .filter(until -> seen.stream()
                                .filter(it -> it.at().isAfter(until.minus(limit.window()))
                                        && !it.at().isAfter(until))
                                .map(LookupRequests.Seen::valueSha256)
                                .distinct()
                                .count()
                        > limit.values())
                .findFirst();
    }

    /** 이미 적은 IP는 새로 온 것만 더한다. 늦게 온 로그가 섞여도 처음부터 다시 센 것과 같아야 한다. */
    @Test
    void addingOnlyWhatIsNewCountsTheSame() {
        lookups(IP, START, 1, 11);
        run();
        Random random = new Random(20261229);
        for (int round = 0; round < 4; round++) {
            send(random.ints(700 * (round + 1), 0, 3 * 3600)
                    .mapToObj(second -> line(
                            random.nextInt(5) == 0 ? OTHER_IP : IP,
                            START.plusSeconds(second),
                            "GET",
                            uri("v" + random.nextInt(4000)))));
            run();
        }

        assertThat(clientsOf(all().getFirst()))
                .filteredOn(client -> client.client().equals(IP))
                .extracting(Client::requests, Client::values, Client::lastAt)
                .containsExactly(jdbc.sql("""
                                SELECT count(*), count(DISTINCT lookup_value_sha256), max(occurred_at)
                                FROM waf_event WHERE lookup_api = ? AND lookup_client = ?
                                """)
                        .params(api, IP)
                        .query((rs, row) -> tuple(
                                rs.getLong(1),
                                rs.getLong(2),
                                rs.getObject(3, OffsetDateTime.class).toInstant()))
                        .single());
    }

    // ---- 셀 요청

    /** 문자열을 그대로 비교하면 하나도 세지 못한다. */
    @Test
    void differentlyWrittenLookupsAreAddedUp() {
        String query = "?email=user";
        send(Stream.of(
                line(IP, minutes(0), "GET", PATH + query + 0),
                line(IP, minutes(1), "HEAD", PATH + query + 1),
                line(IP, minutes(2), "GET", "/REST/User/Security-Question" + query + 2),
                line(IP, minutes(3), "GET", "//rest//user/security-question/" + query + 3),
                line(IP, minutes(4), "GET", "http://shop.example" + PATH + query + 4),
                line(IP, minutes(5), "GET", "/rest/user/security%2Dquestion" + query + 5),
                line(IP, minutes(6), "GET", PATH + "?%65mail=user6"),
                line(IP, minutes(7), "GET", PATH + "?email[]=user7"),
                line(IP, minutes(8), "GET", PATH + "?email%5B0%5D=user8"),
                line(IP, minutes(9), "GET", PATH + "?x=1&email=user9"),
                line(IP, minutes(10), "GET", PATH + "?email=%75ser10"),
                // 같은 값을 다르게 쓴 것은 더해지지 않는다.
                line(IP, minutes(11), "GET", PATH + "?email=%75%73er10")));
        run();
        assertThat(clientsOf(all().getFirst()))
                .extracting(Client::requests, Client::values)
                .containsExactly(tuple(12L, 11L));
    }

    /** 디코딩할 수 없는 요청 하나 때문에 함께 온 요청의 사건을 만들지 못하면 안 된다. */
    @Test
    void valuesThatCannotBeDecodedStopNothing() {
        jdbc.sql("DELETE FROM waf_incident").update();
        send(Stream.of(
                line(IP, minutes(0), "GET", uri("%zz")),
                line(IP, minutes(1), "GET", uri("%")),
                line(IP, minutes(2), "GET", uri("%ff")),
                line(IP, minutes(3), "GET", uri("%fe"), "942100"),
                line(IP, minutes(4), "GET", "/rest/%zz", "942100")));
        lookups(IP, minutes(5), 1, 7);
        run();

        assertThat(jdbc.sql("SELECT request_count FROM waf_incident")
                        .query(Integer.class)
                        .list())
                .containsExactly(1, 1);
        assertThat(clientsOf(all().getFirst())).extracting(Client::values).containsExactly(11L);
    }

    @Test
    void oneRequestWithManyValuesIsOneValue() {
        send(Stream.of(line(
                IP,
                START,
                "GET",
                PATH
                        + IntStream.range(0, 20)
                                .mapToObj(i -> "email=user" + i)
                                .collect(Collectors.joining("&", "?", "")))));
        run();
        assertThat(uncounted()).isZero();
        assertThat(all()).isEmpty();
    }

    @Test
    void requestsTheWafStoppedAreNotLookups() {
        send(IntStream.range(0, 20)
                .mapToObj(i -> CorazaLog.lineFrom(IP, minutes(i), true, "GET", uri("user" + i), null, "942100")));
        run();
        assertThat(all()).isEmpty();
    }

    /** 재검증이 보낸 요청은 뺀다. 그 ID를 베껴 보낸 요청은 센다. */
    @Test
    void replayedRequestsAreLeftOutButCopiesOfTheirIdAreNot() {
        WafIncidentsTest.replayRequest(jdbc, WAF, "lookup-replay");
        send(IntStream.range(0, 11)
                .mapToObj(i -> CorazaLog.lineFrom(IP, minutes(i), false, "GET", uri("user" + i), "lookup-replay")));
        run();
        assertThat(all()).isEmpty();

        lookups(IP, minutes(11), 11, 11);
        run();
        assertThat(clientsOf(all().getFirst())).extracting(Client::values).containsExactly(11L);
    }

    @Test
    void addressesOfOneIpv6NetworkAreOneClient() {
        send(IntStream.range(0, 11)
                .mapToObj(
                        i -> line("2001:db8:0:1::" + Integer.toHexString(i + 1), minutes(i), "GET", uri("user" + i))));
        run();
        assertThat(clientsOf(all().getFirst())).extracting(Client::client).containsExactly("2001:db8:0:1:0:0:0:0/64");
    }

    // ---- 로그가 오는 순서

    @Test
    void lateLogsAreAddedToTheOnesThatCameFirst() {
        lookups(IP, minutes(20), 1, 6);
        run();
        assertThat(all()).isEmpty();

        lookups(IP, minutes(10), 7, 11);
        run();
        assertThat(clientsOf(all().getFirst()))
                .containsExactly(new Client(
                        IP,
                        minutes(20).plusSeconds(5),
                        SHORT.window(),
                        10,
                        minutes(20).plusSeconds(5),
                        11,
                        11));
    }

    /** 뽑기만 하고 꺼졌거나 세다가 실패했으면, 다음에 켠 앱이 이어서 센다. */
    @Test
    void requestsNotYetCountedAreCountedAfterARestart() {
        lookups(IP, minutes(0), 1, 11);
        group();
        assertThat(uncounted()).isEqualTo(11);

        IncidentEvidence broken = mock();
        doThrow(new IllegalStateException("database down")).when(broken).attachLookup(any(), any(), any());
        assertThatThrownBy(() -> lookupIncidents(WAF, broken).update()).hasMessage("database down");
        assertThat(uncounted()).isEqualTo(11);
        assertThat(all()).isEmpty();

        lookupIncidents(WAF, evidence).update();
        assertThat(uncounted()).isZero();
        assertThat(all()).hasSize(1);
        lookupIncidents(WAF, evidence).update();
        assertThat(all()).hasSize(1);
    }

    @Test
    void runsAtOnceMakeOneIncident() {
        for (int round = 0; round < 5; round++) {
            lookups(IP, minutes(round), round * 11, round * 11 + 10);
            lookups(OTHER_IP, minutes(round), round * 11, round * 11 + 10);
            CompletableFuture.allOf(
                            CompletableFuture.runAsync(this::run),
                            CompletableFuture.runAsync(this::run),
                            CompletableFuture.runAsync(this::run))
                    .join();
        }
        assertThat(all()).hasSize(1);
        assertThat(clientsOf(all().getFirst()))
                .extracting(Client::client, Client::requests, Client::values)
                .containsExactly(tuple(IP, 55L, 55L), tuple(OTHER_IP, 55L, 55L));
    }

    // ---- 열린 사건과 끝난 사건

    @Test
    void anotherClientIsAddedToTheOpenIncident() {
        lookups(IP, minutes(0), 1, 11);
        lookups(OTHER_IP, minutes(0), 1, 10);
        run();
        Incident incident = all().getFirst();
        assertThat(clientsOf(incident)).extracting(Client::client).containsExactly(IP);

        lookups(IP, minutes(5), 11, 13);
        lookups(OTHER_IP, minutes(6), 11, 11);
        run();
        assertThat(all()).containsExactly(incident);
        assertThat(clientsOf(incident))
                .containsExactly(
                        new Client(
                                IP,
                                minutes(0).plusSeconds(10),
                                SHORT.window(),
                                10,
                                minutes(5).plusSeconds(2),
                                14,
                                13),
                        new Client(OTHER_IP, minutes(6), SHORT.window(), 10, minutes(6), 11, 11));
        assertThat(reasons(incident)).as("상태는 다시 바꾸지 않는다").hasSize(1);
        assertThat(evidence.collectedFor(incident.id())).hasSize(1);
    }

    @Test
    void onlyRequestsAfterTheEndMakeANewIncident() {
        lookups(IP, minutes(0), 1, 11);
        lookups(OTHER_IP, minutes(1), 1, 10);
        run();
        Incident first = all().getFirst();
        end(first, minutes(10));

        // 끝나기 전의 요청이 늦게 왔다. 다른 IP의 것도 앞 사건에서 이미 볼 수 있었다.
        lookups(IP, minutes(9), 12, 30);
        lookups(OTHER_IP, minutes(9), 11, 30);
        run();
        lookups(IP, minutes(11), 31, 40);
        run();
        assertThat(all()).hasSize(1);
        assertThat(clientsOf(first)).extracting(Client::requests).containsExactly(11L);

        lookups(IP, minutes(12), 41, 41);
        run();
        assertThat(all()).hasSize(2);
        Incident second = all().getLast();
        assertThat(clientsOf(second))
                .containsExactly(new Client(IP, minutes(12), SHORT.window(), 10, minutes(12), 11, 11));

        // 새 사건이 열린 뒤에도 앞 사건이 끝나기 전의 요청은 더하지 않는다.
        lookups(OTHER_IP, minutes(13), 50, 50);
        run();
        assertThat(clientsOf(second)).extracting(Client::client).containsExactly(IP);

        end(second, minutes(20));
        lookups(IP, minutes(21), 60, 70);
        run();
        assertThat(all()).hasSize(3);
    }

    @Test
    void incidentWithoutARegisteredWafGoesToAPerson() {
        lookups(IP, minutes(0), 1, 11);
        group();
        lookupIncidents("asset-unknown", evidence).update();

        Incident incident = all().getFirst();
        assertThat(incident).extracting(Incident::state, Incident::target).containsExactly("MANUAL_REQUIRED", null);
        assertThat(reasons(incident))
                .containsExactly("대상 WAF가 등록된 자산이 아님(asset-unknown). IP 하나가 30분 안에 서로 다른 값을 10가지 넘게 조회함");
    }

    /** 목록에서 뺀 API의 요청이 세지 않은 채로 남아 있을 수 있다. */
    @Test
    void requestsOfAnApiNoLongerListedAreLeftAlone() {
        lookups(IP, minutes(0), 1, 11);
        group();
        new LookupIncidents(
                        waf(WAF),
                        new LookupProperties(List.of(SHORT), List.of(endpoint("another"))),
                        lookupRequests,
                        evidence,
                        incidents,
                        transitions,
                        jdbc,
                        transaction)
                .update();
        assertThat(uncounted()).isZero();
        assertThat(all()).isEmpty();
    }

    // ---- 토큰에 적힌 계정 번호

    /** 이 API에만 적은 기준을 쓴다. 같은 계정으로 다시 온 요청과 앱이 거절한 토큰은 수를 늘리지 않는다. */
    @Test
    void elevenAccountsInTenMinutesMakeAnIncident() {
        accounts(minutes(0), 1, 10, 200);
        accounts(minutes(1), 1, 10, 200);
        accounts(minutes(2), 11, 30, 401);
        runAccounts(WafLogFormat.CORAZA_AUDIT_JSON);
        assertThat(all()).isEmpty();

        accounts(minutes(9), 31, 31, 200);
        runAccounts(WafLogFormat.CORAZA_AUDIT_JSON);

        Incident incident = all().getFirst();
        assertThat(incident)
                .extracting(Incident::title, Incident::state)
                .containsExactly("여러 계정 번호 사용: GET " + ACCOUNT_PATH, "TRIAGED");
        assertThat(clientsOf(incident))
                .containsExactly(new Client(IP, minutes(9), TEN_MINUTES.window(), 10, minutes(9), 21, 11));
        assertThat(reasons(incident)).containsExactly("IP 하나가 10분 안에 서로 다른 계정 번호가 적힌 토큰을 10가지 넘게 보냄");
        assertThat(evidence.collectedFor(incident.id())).singleElement().satisfies(item -> {
            assertThat(JSON.readTree(item.content()).path("account").asBoolean())
                    .isTrue();
            assertThat(item.content()).doesNotContainPattern("[0-9a-f]{64}");
        });
    }

    /** AWS WAF 로그로는 앱이 토큰을 받아 줬는지 모른다. */
    @Test
    void awsIncidentSaysThatTheAppMayHaveRefused() {
        accounts(minutes(0), 1, 11, 200);
        jdbc.sql("UPDATE waf_event SET source = 'AWS_WAF', response_status = NULL WHERE grouped_at IS NULL")
                .update();
        runAccounts(WafLogFormat.AWS_WAF);

        assertThat(reasons(all().getFirst()))
                .containsExactly("IP 하나가 10분 안에 서로 다른 계정 번호가 적힌 토큰을 10가지 넘게 보냄. 앱이 받아 줬는지는 확인하지 못함");
    }

    /** 남기면 계정마다 무엇을 봤는지 쌓인다. 셀 요청의 것만 조회 값 자리로 옮긴다. */
    @Test
    void hashOfTheAccountIsClearedWhenGrouped() {
        String other = "/other/" + api;
        String token = CorazaLog.bearer("{\"data\":{\"id\":7}}");
        WafLogIngest reading = CorazaLog.readingAccounts(app);
        WafIncidentsTest.store(reading, CorazaLog.withToken(IP, minutes(0), other, token, 200));
        accounts(minutes(0), 7, 7, 200);
        String hashes = "SELECT count(account_hmac) FROM waf_event WHERE path = ? OR path = ?";
        String counted = "SELECT count(lookup_value_sha256) FROM waf_event WHERE path = ? OR lookup_api = ?";
        assertThat(count(hashes, other, ACCOUNT_PATH)).isEqualTo(2);

        runAccounts(WafLogFormat.CORAZA_AUDIT_JSON);
        assertThat(count(hashes, other, ACCOUNT_PATH)).isZero();
        assertThat(count(counted, other, api)).isEqualTo(1);
    }

    private int count(String sql, Object... params) {
        return jdbc.sql(sql).params(params).query(Integer.class).single();
    }

    /** from번부터 to번까지의 계정으로 1초에 하나씩 연다. */
    private void accounts(Instant start, int from, int to, int status) {
        WafIncidentsTest.store(
                CorazaLog.readingAccounts(app),
                IntStream.rangeClosed(from, to)
                        .mapToObj(id -> CorazaLog.withToken(
                                IP,
                                start.plusSeconds(id - from),
                                ACCOUNT_PATH,
                                CorazaLog.bearer("{\"data\":{\"id\":" + id + "}}"),
                                status))
                        .collect(Collectors.joining("\n")));
    }

    private void runAccounts(WafLogFormat format) {
        Endpoint endpoint = new Endpoint(api, "GET", ACCOUNT_PATH, null, true, List.of(TEN_MINUTES, DAY));
        Waf from = new Waf(format, WAF, APP);
        new WafIncidents(
                        from,
                        new Limits(Duration.ofHours(1), 20, 10),
                        new LookupValues(List.of(endpoint)),
                        requests,
                        lookupRequests,
                        evidence,
                        incidents,
                        transitions,
                        jdbc,
                        transaction)
                .update();
        new LookupIncidents(
                        from,
                        new LookupProperties(List.of(SHORT), List.of(endpoint)),
                        lookupRequests,
                        evidence,
                        incidents,
                        transitions,
                        jdbc,
                        transaction)
                .update();
    }

    // ---- 도우미

    private static Waf waf(String assetId) {
        return new Waf(WafLogFormat.CORAZA_AUDIT_JSON, assetId, APP);
    }

    private static Endpoint endpoint(String id) {
        return new Endpoint(id, "GET", PATH, "email", false, List.of());
    }

    /** 요청에서 값을 뽑기까지. */
    private void group() {
        new WafIncidents(
                        waf(WAF),
                        new Limits(Duration.ofHours(1), 20, 10),
                        new LookupValues(List.of(endpoint(api))),
                        requests,
                        lookupRequests,
                        evidence,
                        incidents,
                        transitions,
                        jdbc,
                        transaction)
                .update();
    }

    private LookupIncidents lookupIncidents(String wafAssetId, IncidentEvidence evidence) {
        return new LookupIncidents(
                waf(wafAssetId),
                new LookupProperties(List.of(SHORT, DAY), List.of(endpoint(api))),
                lookupRequests,
                evidence,
                incidents,
                transitions,
                jdbc,
                transaction);
    }

    private void run() {
        group();
        lookupIncidents(WAF, evidence).update();
    }

    private static Instant minutes(int minutes) {
        return START.plus(Duration.ofMinutes(minutes));
    }

    private static String uri(String value) {
        return PATH + "?email=" + value;
    }

    private static String line(String ip, Instant at, String method, String uri, String... rules) {
        return CorazaLog.lineFrom(ip, at, false, method, uri, null, rules);
    }

    /** from번부터 to번까지의 이메일을 1초에 하나씩 조회한다. */
    private void lookups(String ip, Instant start, int from, int to) {
        send(IntStream.rangeClosed(from, to)
                .mapToObj(i -> line(ip, start.plusSeconds(i - from), "GET", uri("user" + i + "%40shop.example"))));
    }

    private void send(Stream<String> lines) {
        WafIncidentsTest.store(ingest, lines.collect(Collectors.joining("\n")));
    }

    private void end(Incident incident, Instant at) {
        jdbc.sql("UPDATE incident SET state = 'RESOLVED', state_changed_at = ? WHERE id = ?")
                .params(at.atOffset(ZoneOffset.UTC), incident.id())
                .update();
    }

    private int uncounted() {
        return jdbc.sql("SELECT count(*) FROM waf_event WHERE lookup_api = ? AND lookup_pending")
                .param(api)
                .query(Integer.class)
                .single();
    }

    private List<Incident> all() {
        return jdbc.sql("""
                        SELECT i.id, i.title, i.state, i.source_asset_id AS source, i.target_asset_id AS target
                        FROM incident i JOIN lookup_incident l ON l.incident_id = i.id
                        WHERE l.api = ? ORDER BY i.created_at
                        """).param(api).query(Incident.class).list();
    }

    private List<Client> clientsOf(Incident incident) {
        return jdbc.sql("SELECT * FROM lookup_incident_client WHERE incident_id = ? ORDER BY exceeded_at, client")
                .param(incident.id())
                .query((rs, row) -> new Client(
                        rs.getString("client"),
                        rs.getObject("exceeded_at", OffsetDateTime.class).toInstant(),
                        Duration.ofSeconds(rs.getInt("limit_seconds")),
                        rs.getInt("limit_values"),
                        rs.getObject("last_at", OffsetDateTime.class).toInstant(),
                        rs.getLong("request_count"),
                        rs.getLong("value_count")))
                .list();
    }

    private List<String> reasons(Incident incident) {
        return jdbc.sql("SELECT reason FROM audit_log WHERE subject_id = ? ORDER BY id")
                .param(incident.id().toString())
                .query(String.class)
                .list();
    }
}
