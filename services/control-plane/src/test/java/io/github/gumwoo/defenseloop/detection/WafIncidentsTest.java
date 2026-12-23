package io.github.gumwoo.defenseloop.detection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.detection.WafIncidents.Limits;
import io.github.gumwoo.defenseloop.detection.WafIncidents.Waf;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.DetectedIncidents;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.waflog.IncidentRequests;
import io.github.gumwoo.defenseloop.waflog.WafLogFormat;
import io.github.gumwoo.defenseloop.waflog.WafLogIngest;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.StringReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;
import org.yaml.snakeyaml.Yaml;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * 로그를 실제 입구({@link WafLogIngest})로 넣고 사건과 근거를 본다. 규칙은 docs/design/waf-incident.md.
 *
 * <p>근거로 쓴 waf_event는 지울 수 없어 waf_event를 비우는 WafLogIngestTest와 DB를 나눈다(설정이 다르면 컨텍스트와 DB가 다르다).
 */
@Import(TestcontainersConfiguration.class)
@SpringBootTest(properties = "spring.application.name=waf-incidents-test")
class WafIncidentsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Path MEASURED = Path.of("../../experiments/probe-coraza-policy-reload/results/requests.jsonl");

    private static final String WAF = "asset-test-waf";
    private static final String APP = "asset-test-app";
    private static final Duration LONG = Duration.ofHours(1);
    private static final Instant START = Instant.parse("2026-12-23T00:00:00Z");

    private record Incident(
            UUID id,
            String title,
            String state,
            String source,
            String target,
            int requests,
            int attached,
            int unattached) {}

    @Autowired
    WafLogIngest ingest;

    @Autowired
    IncidentRequests requests;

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

    private int second;

    @BeforeEach
    void forgetEarlierTests() {
        jdbc.sql("UPDATE waf_event SET grouped_at = now() WHERE grouped_at IS NULL")
                .update();
        jdbc.sql("DELETE FROM waf_incident").update();
        jdbc.sql("""
                        INSERT INTO asset (id, kind, name, environment)
                        VALUES (?, 'WAF_WEB_ACL', 'waf', 'LOCAL'), (?, 'WEB_APP', 'app', 'LOCAL')
                        ON CONFLICT DO NOTHING
                        """).params(WAF, APP).update();
    }

    // ---- 묶기

    @Test
    void sameKindOfRequestIsOneIncident() {
        passed("GET", "/rest/products/1/reviews?a=1", "942100", "949110");
        passed("GET", "/rest/products/2/reviews?a=2", "942100");
        passed("GET", "/rest/products/2/reviews", "942100", "942190");
        passed("GET", "/rest/products/2/reviews");
        group();
        passed("GET", "/rest/products/3/reviews", "942100");
        group();
        group();

        assertThat(all())
                .extracting(Incident::title, Incident::state, Incident::source, Incident::target, Incident::requests)
                .containsExactly(
                        tuple("WAF를 통과한 요청: GET /rest/products/{n}/reviews 규칙 942100", "DETECTED", APP, WAF, 3),
                        tuple(
                                "WAF를 통과한 요청: GET /rest/products/{n}/reviews 규칙 942100, 942190",
                                "DETECTED",
                                APP,
                                WAF,
                                1));
        assertThat(ungrouped()).isZero();
    }

    /** 원자료: experiments/probe-coraza-policy-reload. 요청의 메서드와 경로는 그때 보낸 요청 세트에서 읽는다. */
    @Test
    void measuredRequestsBecomeAFewDozenIncidents() throws IOException {
        measured("observe");
        group();
        assertThat(all()).hasSize(36).extracting(Incident::requests).satisfies(counts -> {
            assertThat(counts.stream().mapToInt(Integer::intValue).sum()).isEqualTo(106);
            assertThat(counts.stream().filter(count -> count == 1)).hasSize(28);
            assertThat(Collections.max(counts)).isEqualTo(60);
        });

        jdbc.sql("DELETE FROM waf_incident").update();
        measured("block");
        group();
        assertThat(all()).hasSize(28);
    }

    @Test
    void moreRequestsThanOneBatchAreAllCounted() {
        String log = IntStream.range(0, 2_500)
                .mapToObj(i -> auditLog(START, false, "GET", "/a/" + i, null, "942100"))
                .collect(Collectors.joining("\n"));
        ingest(log);
        group();
        assertThat(all()).singleElement().extracting(Incident::requests).isEqualTo(2_500);
    }

    @Test
    void twoRunsAtOnceMakeOneIncident() {
        IntStream.range(0, 20).forEach(i -> passed("GET", "/a/" + i, "942100"));
        List<CompletableFuture<Void>> runs = IntStream.range(0, 4)
                .mapToObj(i -> CompletableFuture.runAsync(() -> run(Duration.ZERO)))
                .toList();
        runs.forEach(CompletableFuture::join);
        assertThat(all()).singleElement().satisfies(incident -> {
            assertThat(incident.requests()).isEqualTo(20);
            assertThat(incident.attached()).isEqualTo(20);
            assertThat(incident.state()).isEqualTo("TRIAGED");
        });
    }

    @Test
    void awsLogsAreGroupedTheSameWay() throws IOException {
        try (InputStream log = new ClassPathResource("waflog/aws-waf.log").getInputStream()) {
            ingest.ingest(WafLogFormat.AWS_WAF, new BufferedReader(new InputStreamReader(log, StandardCharsets.UTF_8)));
        }
        group();
        assertThat(all()).as("Coraza의 로그만 본다").isEmpty();

        incidents(new Waf(WafLogFormat.AWS_WAF, WAF, APP), LONG).update();
        assertThat(all())
                .extracting(Incident::title)
                .contains(
                        "WAF가 막은 요청: GET /rest/products/search 규칙 lab-rate-limit",
                        "WAF를 통과한 요청: GET /rest/products/search 규칙 SQLi_QUERYARGUMENTS, lab-sqli-count");
        assertThat(all()).extracting(Incident::title).noneMatch(title -> title.contains("Default_Action"));
    }

    // ---- 여러 경로

    @Test
    void newPathsShareOneIncidentOnceTenAreOpen() {
        IntStream.rangeClosed(1, 10).forEach(i -> passed("GET", "/scan-" + i, "913100"));
        passed("GET", "/another-rule", "942100");
        blocked("GET", "/blocked", "913100");
        group();
        assertThat(all()).hasSize(12).noneMatch(incident -> incident.title().contains("여러 경로"));

        passed("GET", "/scan-11", "913100");
        passed("POST", "/scan-12", "913100");
        passed("GET", "/scan-1", "913100");
        group();
        passed("GET", "/scan-13", "913100");
        group();
        assertThat(all()).hasSize(13);
        assertThat(titled("WAF를 통과한 요청: 여러 경로 규칙 913100").requests()).isEqualTo(3);
        assertThat(titled("WAF를 통과한 요청: GET /scan-1 규칙 913100").requests()).isEqualTo(2);

        // 경로마다 만든 사건이 끝나 열 개보다 적어져도, 모으는 사건이 열려 있으면 거기에 센다.
        end(titled("WAF를 통과한 요청: GET /scan-1 규칙 913100"), "RESOLVED", START.plusSeconds(second));
        passed("GET", "/scan-11", "913100");
        passed("GET", "/scan-14", "913100");
        group();
        assertThat(all()).hasSize(13);
        assertThat(titled("WAF를 통과한 요청: 여러 경로 규칙 913100").requests()).isEqualTo(5);

        // 자기 사건이 끝난 경로에 다시 온 요청은 모으는 사건에 묻히지 않는다.
        passed("GET", "/scan-1", "913100");
        group();
        assertThat(all())
                .hasSize(14)
                .filteredOn(incident -> incident.title().equals("WAF를 통과한 요청: GET /scan-1 규칙 913100"))
                .extracting(Incident::state, Incident::requests)
                .containsExactly(tuple("RESOLVED", 2), tuple("DETECTED", 1));
        end(all().getLast(), "RESOLVED", START.plusSeconds(second));

        // 모으는 사건도 끝나면 그 뒤의 요청은 다시 따로 묶는다. 끝나기 전의 요청이 늦게 들어온 것은 거기에 센다.
        Instant ended = START.plusSeconds(++second);
        end(titled("WAF를 통과한 요청: 여러 경로 규칙 913100"), "RESOLVED", ended);
        ingest(auditLog(ended, false, "GET", "/scan-11", null, "913100"));
        group();
        assertThat(all()).hasSize(14);
        assertThat(titled("WAF를 통과한 요청: 여러 경로 규칙 913100").requests()).isEqualTo(6);
        passed("GET", "/scan-11", "913100");
        group();
        assertThat(titled("WAF를 통과한 요청: GET /scan-11 규칙 913100").requests()).isEqualTo(1);
    }

    // ---- 사건으로 만들지 않는 요청

    @Test
    void replayedRequestsAreLeftOutButCopiesOfTheirIdAreNot() {
        String replayed = UUID.randomUUID() + "-attack-0001";
        replayRequest(replayed);
        String notReplayed = UUID.randomUUID() + "-attack-0001";
        send(false, "GET", "/a", replayed, "942100");
        group();
        assertThat(all()).isEmpty();

        send(false, "GET", "/copied", replayed, "942100");
        send(false, "GET", "/made-up", notReplayed, "942100");
        group();
        assertThat(all())
                .extracting(Incident::title)
                .containsExactly("WAF를 통과한 요청: GET /copied 규칙 942100", "WAF를 통과한 요청: GET /made-up 규칙 942100");
    }

    /** 재검증 요청과 베낀 요청의 로그가 한꺼번에 들어와도 같다. */
    @Test
    void onlyTheEarliestRequestWithAReplayedIdIsLeftOut() {
        String replayed = UUID.randomUUID() + "-attack-0001";
        replayRequest(replayed);
        ingest(auditLog(START.plusSeconds(1), false, "GET", "/copied", replayed, "942100"));
        ingest(auditLog(START, false, "GET", "/replayed", replayed, "942100"));
        group();
        assertThat(all()).extracting(Incident::title).containsExactly("WAF를 통과한 요청: GET /copied 규칙 942100");
    }

    @Test
    void probesAndRequestsAlreadyUsedAsEvidenceAreLeftOut() {
        blocked("GET", "/", "10000");
        String used = send(false, "GET", "/a", null, "942100");
        jdbc.sql("""
                        INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at, waf_event_id)
                        SELECT 'ev-waf-by-hand-' || id, 'WAF_LOG', 'x', 'x', repeat('0', 64), now(), id
                        FROM waf_event WHERE source_event_id = ?
                        """).param(used).update();
        group();
        assertThat(all()).isEmpty();
        assertThat(ungrouped()).isZero();
    }

    // ---- 근거

    @Test
    void evidenceIsAttachedAfterGatheringAndNeverAddedLater() {
        String first = send(false, "POST", "/login?next=%2F", null, "942100", "942190");
        run(LONG);
        assertThat(all()).singleElement().extracting(Incident::state).isEqualTo("DETECTED");
        blocked("GET", "/elsewhere", "930120");
        run(Duration.ZERO);

        Incident login = all().getFirst();
        assertThat(login).extracting(Incident::state, Incident::attached).containsExactly("TRIAGED", 1);
        assertThat(reasons(login)).containsExactly("요청 1건(서로 다른 요청 1가지) 가운데 1건을 근거로 붙이고 0건은 붙이지 않음");
        Map<String, Object> attached = jdbc.sql("""
                        SELECT e.*, w.id AS event, w.source_event_id
                        FROM incident_evidence i JOIN evidence e ON e.id = i.evidence_id
                        JOIN waf_event w ON w.id = e.waf_event_id
                        WHERE i.incident_id = ?
                        """).param(login.id()).query().singleRow();
        assertThat(attached)
                .containsEntry("id", "ev-waf-" + attached.get("event"))
                .containsEntry("source", "WAF_LOG")
                .containsEntry("source_ref", first)
                .containsEntry("source_event_id", first);
        assertThat(JSON.readTree((String) attached.get("content"))).isEqualTo(JSON.readTree("""
                {"occurredAt": "2026-12-23T00:00:01Z", "method": "POST", "path": "/login", "query": "next=%2F",
                 "action": "ALLOW", "stoppedBy": null, "matchedRules": ["942100", "942190"], "matchedData": []}"""));
        assertThat(evidence.wafEventIdsOf(login.id())).containsExactly((Long) attached.get("event"));

        // 근거를 붙인 뒤에 온 요청은 수만 센다.
        passed("POST", "/login?next=%2Fadmin", "942100", "942190");
        run(Duration.ZERO);
        assertThat(all().getFirst())
                .extracting(Incident::state, Incident::requests, Incident::attached, Incident::unattached)
                .containsExactly("TRIAGED", 2, 1, 1);
        assertThat(reasons(login)).hasSize(1);
    }

    /** 먼저 온 스무 건이 아니다. 같은 요청이 앞에 몰려 있어도 끝에 온 다른 요청이 들어간다. */
    @Test
    void differentRequestsAreAttachedEvenWhenTheyComeLast() {
        IntStream.range(0, 58).forEach(i -> passed("PUT", "/rest/products/1/reviews", "911100"));
        passed("PUT", "/rest/products/1/reviews?x=1", "911100");
        passed("PUT", "/rest/products/2/reviews", "911100");
        run(Duration.ZERO);

        Incident incident = all().getFirst();
        assertThat(incident)
                .extracting(Incident::requests, Incident::attached, Incident::unattached)
                .containsExactly(60, 20, 40);
        assertThat(attachedUris(incident))
                .hasSize(20)
                .containsOnlyOnce("/rest/products/1/reviews?x=1", "/rest/products/2/reviews");
        assertThat(reasons(incident)).containsExactly("요청 60건(서로 다른 요청 3가지) 가운데 20건을 근거로 붙이고 40건은 붙이지 않음");
    }

    /** 막은 규칙이 다르면 바꿀 규칙도 달라진다. */
    @Test
    void requestsStoppedByDifferentRulesAreDifferent() {
        IntStream.range(0, 30).forEach(i -> send(true, "GET", "/a", null, "942100", "942190"));
        String other = send(true, "GET", "/a", null, "942190", "942100");
        run(Duration.ZERO);
        Incident incident = all().getFirst();
        assertThat(incident.requests()).isEqualTo(31);
        assertThat(jdbc.sql("""
                        SELECT e.source_ref FROM incident_evidence i JOIN evidence e ON e.id = i.evidence_id
                        WHERE i.incident_id = ?
                        """).param(incident.id()).query(String.class).list())
                .contains(other);
    }

    /** 요청 본문은 로그에 없다. 규칙에 걸린 값이 본문만 다른 요청을 가른다. */
    @Test
    void valuesThatMatchedARuleAreEvidenceAndTellRequestsApart() {
        IntStream.range(0, 30).forEach(i -> passedWithData("POST", "/login", "942100", "ARGS:json.email: a' OR 1=1--"));
        passedWithData("POST", "/login", "942100", "ARGS:json.email: \"<b>[data \n");
        run(Duration.ZERO);

        Incident incident = all().getFirst();
        assertThat(incident.requests()).isEqualTo(31);
        assertThat(reasons(incident)).containsExactly("요청 31건(서로 다른 요청 2가지) 가운데 20건을 근거로 붙이고 11건은 붙이지 않음");
        List<JsonNode> matched = jdbc.sql("""
                        SELECT e.content FROM incident_evidence i JOIN evidence e ON e.id = i.evidence_id
                        WHERE i.incident_id = ?
                        """).param(incident.id()).query(String.class).list().stream()
                .map(content -> JSON.readTree(content).path("matchedData"))
                .toList();
        JsonNode repeated = JSON.readTree("""
                [{"ruleId": "942100", "text": "ARGS:json.email: a' OR 1=1--"}]""");
        JsonNode other = JSON.readTree("""
                [{"ruleId": "942100", "text": "ARGS:json.email: \\"<b>[data \\n"}]""");
        assertThat(matched).hasSize(20).contains(repeated).containsOnlyOnce(other);
    }

    @Test
    void whenThereAreTooManyKindsWhichOnesArePickedDependsOnTheIncident() {
        List<String> uris = IntStream.range(0, 40).mapToObj(i -> "/a?q=" + i).toList();
        uris.forEach(uri -> passed("GET", uri, "942100"));
        run(Duration.ZERO);
        Incident incident = all().getFirst();
        // 아래 세 가지가 우연히 어긋날 확률은 각각 1천억분의 1보다 작다.
        assertThat(attachedUris(incident))
                .hasSize(20)
                .doesNotHaveDuplicates()
                .anyMatch(uri -> uris.indexOf(uri) >= 20)
                .anyMatch(uri -> uris.indexOf(uri) < 20);

        // 같은 요청이라도 사건 ID가 다르면 다르게 뽑힌다. 사건 ID는 보내는 쪽이 알 수 없다.
        List<Long> picked = pickedOf(incident.id());
        UUID other = jdbc.sql("INSERT INTO incident (dedup_key, title) VALUES (?, 'other') RETURNING id")
                .param(UUID.randomUUID().toString())
                .query(UUID.class)
                .single();
        jdbc.sql("UPDATE waf_event SET incident_id = ? WHERE incident_id = ?")
                .params(other, incident.id())
                .update();
        assertThat(pickedOf(other)).hasSize(20).isNotEqualTo(picked);
    }

    private List<Long> pickedOf(UUID incidentId) {
        return requests.select(incidentId, 20).picked().stream()
                .map(IncidentRequests.Picked::id)
                .sorted()
                .toList();
    }

    /**
     * 기록에서 가장 큰 묶음(리뷰 작성 60건). 로그로 구분되는 것은 경로뿐이라 21가지다. 공격 두 건은 정상 요청 하나와 경로까지 같아 로그로는 구분할 수 없다.
     *
     * <p>이 한계는 docs/design/waf-incident.md에 적었다.
     */
    @Test
    void largestMeasuredIncidentGetsTwentyDifferentPaths() throws IOException {
        Map<String, String> uriOfTest = measured("observe");
        run(Duration.ZERO);
        Incident reviews = titled("WAF를 통과한 요청: PUT /rest/products/{n}/reviews 규칙 911100");
        assertThat(reviews)
                .extracting(Incident::requests, Incident::attached, Incident::unattached)
                .containsExactly(60, 20, 40);
        assertThat(attachedUris(reviews)).hasSize(20).doesNotHaveDuplicates();
        assertThat(reasons(reviews)).containsExactly("요청 60건(서로 다른 요청 21가지) 가운데 20건을 근거로 붙이고 40건은 붙이지 않음");
        assertThat(uriOfTest)
                .containsEntry("attack-0030", "/rest/products/16/reviews")
                .containsEntry("attack-0032", "/rest/products/16/reviews")
                .containsEntry("benign-flow-0072", "/rest/products/16/reviews");
    }

    @Test
    void incidentWithoutARegisteredWafGoesToAPerson() {
        passed("GET", "/a", "942100");
        incidents(new Waf(WafLogFormat.CORAZA_AUDIT_JSON, "asset-unknown", APP), Duration.ZERO)
                .update();
        Incident incident = all().getFirst();
        assertThat(incident)
                .extracting(Incident::state, Incident::target, Incident::attached)
                .containsExactly("MANUAL_REQUIRED", null, 1);
        assertThat(reasons(incident))
                .containsExactly(
                        "대상 WAF가 등록된 자산이 아님(asset-unknown)." + " 요청 1건(서로 다른 요청 1가지) 가운데 1건을 근거로 붙이고 0건은 붙이지 않음");
    }

    // ---- 다시 온 요청

    @Test
    void requestsAfterTheEndAreANewIncidentAndLateLogsAreNot() {
        passed("GET", "/a", "942100");
        run(Duration.ZERO);
        Incident incident = all().getFirst();

        for (String open : List.of("PROPOSED", "APPLYING", "MANUAL_REQUIRED")) {
            end(incident, open, START);
            passed("GET", "/a", "942100");
            group();
        }
        assertThat(all()).singleElement().extracting(Incident::requests).isEqualTo(4);

        end(incident, "ROLLED_BACK", START.plusSeconds(600));
        ingest(auditLog(START.plusSeconds(600), false, "GET", "/a", null, "942100"));
        group();
        assertThat(all())
                .as("끝나기 전의 요청이 늦게 들어옴")
                .singleElement()
                .satisfies(late -> assertThat(late.requests()).isEqualTo(5));

        ingest(auditLog(START.plusSeconds(601), false, "GET", "/a", null, "942100"));
        group();
        ingest(auditLog(START.plusSeconds(602), false, "GET", "/a", null, "942100"));
        group();
        assertThat(all())
                .extracting(Incident::state, Incident::requests)
                .containsExactly(tuple("ROLLED_BACK", 5), tuple("DETECTED", 2));
    }

    // ---- 도우미

    private WafIncidents incidents(Waf waf, Duration gathering) {
        return new WafIncidents(
                waf, new Limits(gathering, 20, 10), requests, evidence, incidents, transitions, jdbc, transaction);
    }

    private void run(Duration gathering) {
        incidents(new Waf(WafLogFormat.CORAZA_AUDIT_JSON, WAF, APP), gathering).update();
    }

    /** 근거를 붙일 때가 되지 않게 하고 묶기만 한다. */
    private void group() {
        run(LONG);
    }

    private void passed(String method, String uri, String... rules) {
        send(false, method, uri, null, rules);
    }

    private void blocked(String method, String uri, String... rules) {
        send(true, method, uri, null, rules);
    }

    /** 규칙 하나에 걸린 값이 로그에 남은 요청. Coraza처럼 값의 따옴표와 줄바꿈을 바꿔 적는다. */
    private void passedWithData(String method, String uri, String rule, String data) {
        ObjectNode log =
                (ObjectNode) JSON.readTree(auditLog(START.plusSeconds(++second), false, method, uri, null, rule));
        ObjectNode message = (ObjectNode) log.at("/messages/0");
        String written = data.replace("\"", "\\\"").replace("\n", "\\n");
        message.put("error_message", message.path("error_message").asString() + " [data \"" + written + "\"]");
        ingest(JSON.writeValueAsString(log));
    }

    /** 앞의 요청보다 1초 뒤의 요청. @return 원본 로그 ID */
    private String send(boolean blocked, String method, String uri, String testId, String... rules) {
        String line = auditLog(START.plusSeconds(++second), blocked, method, uri, testId, rules);
        ingest(line);
        return JSON.readTree(line).at("/transaction/id").asString();
    }

    private void ingest(String log) {
        try {
            assertThat(ingest.ingest(WafLogFormat.CORAZA_AUDIT_JSON, new BufferedReader(new StringReader(log)))
                            .stored())
                    .isEqualTo((int) log.lines().count());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** 막혔으면 rules의 마지막이 막은 규칙이다. */
    private static String auditLog(
            Instant at, boolean blocked, String method, String uri, String testId, String... rules) {
        List<Map<String, String>> messages = new ArrayList<>();
        for (int i = 0; i < rules.length; i++) {
            boolean stopped = blocked && i == rules.length - 1;
            messages.add(Map.of(
                    "error_message",
                    "[client \"192.0.2.1\"] Coraza: %s [id \"%s\"]"
                            .formatted(stopped ? "Access denied" : "Warning", rules[i])));
        }
        return JSON.writeValueAsString(Map.of(
                "transaction",
                Map.of(
                        "id",
                        UUID.randomUUID().toString(),
                        "unix_timestamp",
                        at.getEpochSecond() * 1_000_000_000 + at.getNano(),
                        "is_interrupted",
                        blocked,
                        "client_ip",
                        "192.0.2.1",
                        "request",
                        Map.of(
                                "method",
                                method,
                                "uri",
                                uri,
                                "headers",
                                testId == null ? Map.of() : Map.of("x-defenseloop-test-id", List.of(testId)))),
                "messages",
                messages));
    }

    /**
     * 요청 세트를 실제 Coraza에 보내 잰 기록을 로그로 넣는다.
     *
     * @return 시험 ID마다 보낸 주소
     */
    private Map<String, String> measured(String run) throws IOException {
        Map<String, String> methods = new HashMap<>();
        Map<String, String> uris = new HashMap<>();
        for (String file : List.of("benign-flow", "hard-negative", "attack")) {
            JsonNode set;
            try (InputStream yaml = new ClassPathResource("requests/" + file + ".yaml").getInputStream()) {
                set = JSON.valueToTree(new Yaml().load(yaml));
            }
            for (JsonNode test : set.path("tests")) {
                JsonNode input = test.at("/stages/0/input");
                String id = input.at("/headers/X-DefenseLoop-Test-Id").asString();
                methods.put(id, input.path("method").asString());
                uris.put(id, input.path("uri").asString());
            }
        }
        try (Stream<String> lines = Files.lines(MEASURED)) {
            lines.map(JSON::readTree)
                    .filter(row -> row.path("run").asString().equals(run))
                    .forEach(row -> {
                        String id = row.path("testId").asString();
                        send(
                                row.path("blocked").asBoolean(),
                                methods.get(id),
                                uris.get(id),
                                null,
                                row.path("rules")
                                        .valueStream()
                                        .map(JsonNode::asString)
                                        .toArray(String[]::new));
                    });
        }
        return uris;
    }

    private void replayRequest(String testId) {
        jdbc.sql("""
                        WITH revision AS (
                            INSERT INTO policy_revision (asset_id, kind, spec, spec_sha256)
                            VALUES (:asset, 'BEFORE_CHANGE', '{}', repeat('0', 64)) RETURNING id
                        ), sent AS (
                            INSERT INTO replay (policy_revision_id, request_set_sha256)
                            SELECT id, repeat('0', 64) FROM revision RETURNING id
                        )
                        INSERT INTO replay_request (replay_id, request_id, test_id, attack)
                        SELECT id, 'attack-0001', :testId, true FROM sent
                        """).param("asset", WAF).param("testId", testId).update();
    }

    private void end(Incident incident, String state, Instant at) {
        jdbc.sql("UPDATE incident SET state = :state, state_changed_at = :at WHERE id = :id")
                .param("state", state)
                .param("at", at.atOffset(ZoneOffset.UTC))
                .param("id", incident.id())
                .update();
    }

    /** 만든 순서대로. */
    private List<Incident> all() {
        return jdbc.sql("""
                        SELECT i.*, w.request_count, w.attached_count, w.unattached_count
                        FROM waf_incident w JOIN incident i ON i.id = w.incident_id
                        ORDER BY i.created_at, split_part(i.dedup_key, ':', 2)::bigint
                        """)
                .query((rs, row) -> new Incident(
                        rs.getObject("id", UUID.class),
                        rs.getString("title"),
                        rs.getString("state"),
                        rs.getString("source_asset_id"),
                        rs.getString("target_asset_id"),
                        rs.getInt("request_count"),
                        rs.getInt("attached_count"),
                        rs.getInt("unattached_count")))
                .list();
    }

    private Incident titled(String title) {
        return all().stream()
                .filter(incident -> incident.title().equals(title))
                .findFirst()
                .orElseThrow();
    }

    private int ungrouped() {
        return jdbc.sql("SELECT count(*) FROM waf_event WHERE grouped_at IS NULL")
                .query(Integer.class)
                .single();
    }

    private List<String> attachedUris(Incident incident) {
        return jdbc.sql("""
                        SELECT w.path || COALESCE('?' || w.query, '')
                        FROM incident_evidence i JOIN evidence e ON e.id = i.evidence_id
                        JOIN waf_event w ON w.id = e.waf_event_id
                        WHERE i.incident_id = ?
                        """).param(incident.id()).query(String.class).list();
    }

    private List<String> reasons(Incident incident) {
        return jdbc.sql("SELECT reason FROM audit_log WHERE subject_id = ? AND actor = 'system:detection' ORDER BY id")
                .param(incident.id().toString())
                .query(String.class)
                .list();
    }
}
