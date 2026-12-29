package io.github.gumwoo.defenseloop.waflog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.io.UncheckedIOException;
import java.sql.Connection;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.LongStream;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 같은 DB를 쓰는 다른 테스트가 waf_event를 넣지 않으므로 테스트마다 비운다. ResponseWorkerTest는 컨텍스트가 달라 DB도 다르다. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest
@ExtendWith(OutputCaptureExtension.class)
class WafLogIngestTest {

    @Autowired
    WafLogIngest ingest;

    @Autowired
    ApplicationContext app;

    @Autowired
    RequestRules requestRules;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    DataSource dataSource;

    @BeforeEach
    void clear() {
        jdbc.sql("DELETE FROM waf_event").update();
    }

    private IngestResult ingest(WafLogFormat format, String text) throws IOException {
        return ingest.ingest(format, new BufferedReader(new StringReader(text)));
    }

    private Map<String, Object> row(String testId) {
        return jdbc.sql("SELECT * FROM waf_event WHERE test_id = :testId")
                .param("testId", testId)
                .query()
                .singleRow();
    }

    private static JsonNode json(Object jsonb) {
        return JsonMapper.shared().readTree(jsonb.toString());
    }

    private int count() {
        return jdbc.sql("SELECT count(*) FROM waf_event").query(Integer.class).single();
    }

    /** 통과한 요청과 막힌 요청에서 걸린 규칙을, 부탁한 이벤트만 돌려준다. */
    @Test
    void rulesOfStoredRequestsCanBeReadBack() throws IOException {
        String log = """
                {"transaction": {"id": "a", "unix_timestamp": 1, "is_interrupted": false}, "messages": [
                 {"error_message": "[id \\"942100\\"]"}, {"error_message": "[id \\"942270\\"]"}]}
                {"transaction": {"id": "b", "unix_timestamp": 2, "is_interrupted": true}, "messages": [
                 {"error_message": "[id \\"911100\\"]"},
                 {"error_message": "[client \\"192.0.2.1\\"] Coraza: Access denied [id \\"942270\\"]"}]}
                {"transaction": {"id": "c", "unix_timestamp": 3, "is_interrupted": false}}
                """.replace("\n ", " ");
        assertThat(ingest(WafLogFormat.CORAZA_AUDIT_JSON, log)).isEqualTo(new IngestResult(3, 0, 0, 0));

        assertThat(requestRules.of(ids("a", "b")))
                .containsExactly(
                        new RequestRules.Request("ALLOW", null, Set.of("942100", "942270")),
                        new RequestRules.Request("BLOCK", "942270", Set.of("911100")));
        assertThat(requestRules.of(ids("c"))).containsExactly(new RequestRules.Request("ALLOW", null, Set.of()));
        assertThat(requestRules.of(List.of())).isEmpty();
        // 쿼리 하나에 넣을 수 있는 파라미터(65,535개)보다 많아도 읽는다.
        assertThat(requestRules.of(LongStream.range(-70_000, 0).boxed().toList()))
                .isEmpty();
    }

    private Set<Long> ids(String... sourceEventIds) {
        return jdbc.sql("SELECT id FROM waf_event WHERE source_event_id IN (:ids)")
                .param("ids", List.of(sourceEventIds))
                .query(Long.class)
                .set();
    }

    @Test
    void ingestingTheSameLogTwiceStoresEachEventOnce() throws IOException {
        String log = Fixtures.text("coraza-audit.log");

        assertThat(ingest(WafLogFormat.CORAZA_AUDIT_JSON, log)).isEqualTo(new IngestResult(6, 0, 3, 0));
        assertThat(ingest(WafLogFormat.CORAZA_AUDIT_JSON, log)).isEqualTo(new IngestResult(0, 6, 3, 0));
        assertThat(count()).isEqualTo(6);
    }

    @Test
    void corazaRowKeepsTheFieldsTheJudgeReads() throws IOException {
        ingest(WafLogFormat.CORAZA_AUDIT_JSON, Fixtures.text("coraza-audit.log"));

        Map<String, Object> row = row("attack-sqli-001");
        assertThat(row)
                .containsEntry("source", "CORAZA_AUDIT_JSON")
                .containsEntry("source_event_id", "ZnzWohENfXAQFsxA")
                .containsEntry("action", "BLOCK")
                .containsEntry("terminating_rule_id", "949110")
                .containsEntry("http_method", "GET")
                .containsEntry("path", "/rest/products/search")
                .containsEntry("query", "q=%27%20OR%201%3D1--")
                .containsEntry("client_ip", "192.168.0.1");
        assertThat(row.get("terminating_rule_type")).isNull();
        assertThat(row.get("web_acl_id")).isNull();
        assertThat(((Timestamp) row.get("occurred_at")).toInstant())
                .isEqualTo(OffsetDateTime.of(2026, 12, 22, 6, 53, 23, 647647000, ZoneOffset.UTC)
                        .toInstant());
        JsonNode matched = json(row.get("matched_rules"));
        assertThat(matched).hasSize(1);
        assertThat(matched.get(0).get("ruleId").stringValue()).isEqualTo("942100");
        assertThat(json(row.get("matched_data")))
                .isEqualTo(json("[{\"ruleId\": \"942100\","
                        + " \"text\": \"Matched Data: s&1c found within ARGS:q: ' OR 1=1--\"}]"));
        assertThat(json(row.get("rate_based_rules"))).isEmpty();
        assertThat(json(row.get("labels"))).isEmpty();
        assertThat(jdbc.sql("SELECT count(*) FROM waf_event WHERE test_id IS NULL")
                        .query(Integer.class)
                        .single())
                .isEqualTo(1);
    }

    @Test
    void awsRowKeepsRateGroupAndLabelFields() throws IOException {
        ingest(WafLogFormat.AWS_WAF, Fixtures.text("aws-waf.log"));

        Map<String, Object> rate = row("rate-burst-001");
        assertThat(rate)
                .containsEntry("terminating_rule_type", "RATE_BASED")
                .containsEntry("terminating_rule_id", "lab-rate-limit");
        JsonNode limit = json(rate.get("rate_based_rules")).get(0);
        assertThat(limit.get("limitKey").stringValue()).isEqualTo("IP");
        assertThat(limit.get("maxRateAllowed").longValue()).isEqualTo(100);
        assertThat(limit.get("evaluationWindowSec").longValue()).isEqualTo(60);

        Map<String, Object> counted = row("hard-negative-003");
        assertThat(counted).containsEntry("action", "ALLOW");
        JsonNode matched = json(counted.get("matched_rules"));
        assertThat(matched).hasSize(2);
        assertThat(matched.get(1).get("overriddenAction").stringValue()).isEqualTo("BLOCK");
        assertThat(matched.get(1).get("ruleGroupId").stringValue()).isEqualTo("AWS#AWSManagedRulesSQLiRuleSet");
        assertThat(json(counted.get("labels")).get(1).stringValue()).isEqualTo("lab:hard-negative");

        assertThat(row("attack-xss-001")).containsEntry("terminating_group_rule_id", "CrossSiteScripting_BODY");
    }

    /** 최상위 terminatingRuleId는 그룹을 가리킨다. 그대로 주면 바꾼 규칙이 막은 요청을 다른 규칙이 막은 것으로 본다. */
    @Test
    void ruleThatStoppedAnAwsRequestIsTheOneInsideTheGroup() throws IOException {
        ingest(WafLogFormat.AWS_WAF, Fixtures.text("aws-waf.log"));

        Map<String, List<RequestRules.Request>> requests =
                requestRules.byTestId(List.of("attack-xss-001", "rate-burst-001"));

        assertThat(requests.get("attack-xss-001"))
                .extracting(RequestRules.Request::terminatingRuleId)
                .containsExactly("CrossSiteScripting_BODY");
        assertThat(requests.get("rate-burst-001"))
                .extracting(RequestRules.Request::terminatingRuleId)
                .containsExactly("lab-rate-limit");
    }

    @Test
    void badLinesAreCountedAndTheRestIsStored(CapturedOutput output) throws IOException {
        String[] good = Fixtures.text("aws-waf.log").split("\n");
        String log = String.join(
                "\n",
                good[0],
                "{\"ATTACKER-MARKER\":",
                good[1],
                "",
                "{\"httpRequest\":{\"uri\":\"ATTACKER-MARKER\"}}",
                good[2]);

        assertThat(ingest(WafLogFormat.AWS_WAF, log)).isEqualTo(new IngestResult(3, 0, 1, 2));
        assertThat(count()).isEqualTo(3);
        assertThat(output).contains("rejected AWS_WAF log line 2: not valid JSON");
        assertThat(output).contains("rejected AWS_WAF log line 5: missing timestamp");
        assertThat(output).doesNotContain("ATTACKER-MARKER");
    }

    /** 같은 글자를 반복하면 PostgreSQL이 압축해 인덱스 크기 한도에 걸리지 않으므로 압축되지 않는 값을 쓴다. */
    private static String incompressible(int length) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        Random random = new Random(42);
        StringBuilder value = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            value.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        return value.toString();
    }

    @Test
    void attackerControlledValuesAreStoredWithoutStoppingTheBatch() throws IOException {
        String coraza = Fixtures.lines("coraza-audit.log").stream()
                .filter(l -> l.contains("\"attack-sqli-001\""))
                .findFirst()
                .orElseThrow()
                .replace("\"attack-sqli-001\"", "\"" + incompressible(3000) + "\"")
                .replace("q=%27%20OR%201%3D1--", "q=\\u0000\\ud800")
                .replace("ARGS:q: ' OR 1=1--", "ARGS:q: \\u0000\\ud800")
                .replace("ZnzWohENfXAQFsxA", "longTestIdLine01");

        assertThat(ingest(WafLogFormat.CORAZA_AUDIT_JSON, coraza + "\n" + Fixtures.text("coraza-audit.log")))
                .isEqualTo(new IngestResult(7, 0, 3, 0));
        Map<String, Object> row = jdbc.sql(
                        "SELECT test_id, query, matched_data FROM waf_event WHERE source_event_id = 'longTestIdLine01'")
                .query()
                .singleRow();
        assertThat(row.get("test_id")).isNull();
        assertThat(row.get("query")).isEqualTo("q=\uFFFD?");
        assertThat(json(row.get("matched_data")).get(0).get("text").stringValue())
                .endsWith("ARGS:q: \uFFFD?");
    }

    @Test
    void awsRecordsThatShareARequestIdAreAllStored() throws IOException {
        String log = Fixtures.text("aws-waf.log")
                .replace("\"lab-req-0001\"", "\"null\"")
                .replace("\"lab-req-0002\"", "\"null\"")
                .replace("\"lab-req-0003\"", "\"" + incompressible(3000) + "\"");

        assertThat(ingest(WafLogFormat.AWS_WAF, log)).isEqualTo(new IngestResult(3, 0, 0, 0));
        assertThat(ingest(WafLogFormat.AWS_WAF, log)).isEqualTo(new IngestResult(0, 3, 0, 0));
        assertThat(count()).isEqualTo(3);
    }

    @Test
    void databaseErrorStopsTheBatchButKeepsTheLinesBeforeIt() {
        List<String> lines = Fixtures.lines("coraza-audit.log").stream()
                .filter(l -> l.contains("\"transaction\""))
                .toList();
        // WAF가 만든 값(transaction.id)이 유니크 인덱스 한도를 넘는 경우. 파서는 거절하지 않고 DB 오류가 그대로 올라온다.
        String broken = lines.get(1).replaceFirst("\"id\":\"[A-Za-z]+\"", "\"id\":\"" + incompressible(3000) + "\"");

        assertThatThrownBy(() ->
                        ingest(WafLogFormat.CORAZA_AUDIT_JSON, String.join("\n", lines.get(0), broken, lines.get(2))))
                .isInstanceOf(DataAccessException.class);
        assertThat(count()).isEqualTo(1);
    }

    private static String line(String id) {
        return "{\"transaction\": {\"id\": \"%s\", \"unix_timestamp\": 1, \"is_interrupted\": false}}".formatted(id);
    }

    @Test
    void manyLinesAreStoredInOrderAndCountedOneByOne() throws IOException {
        List<String> ids = IntStream.range(0, 2 * WafLogIngest.BATCH + 1)
                .mapToObj(i -> "event-" + i)
                .toList();
        List<String> lines =
                new ArrayList<>(ids.stream().map(WafLogIngestTest::line).toList());
        lines.add(WafLogIngest.BATCH, line("event-3")); // 앞 묶음에 있는 것
        lines.add(20, line("event-10")); // 같은 묶음에 있는 것
        lines.add(10, "{\"transaction\": {}}"); // 거절
        lines.add(5, "");
        String log = String.join("\n", lines);

        assertThat(ingest(WafLogFormat.CORAZA_AUDIT_JSON, log)).isEqualTo(new IngestResult(ids.size(), 2, 1, 1));
        assertThat(ingest(WafLogFormat.CORAZA_AUDIT_JSON, log)).isEqualTo(new IngestResult(0, ids.size() + 2, 1, 1));
        // 같은 시각이면 id로 앞뒤를 가리므로 로그의 순서가 남아야 한다.
        assertThat(jdbc.sql("SELECT source_event_id FROM waf_event ORDER BY id")
                        .query(String.class)
                        .list())
                .isEqualTo(ids);
    }

    /** 토큰과 계정 번호는 어디에도 남지 않고, 읽지 못하는 토큰이 와도 다음 줄까지 저장한다. */
    @Test
    void onlyTheHashOfTheAccountIsStored(CapturedOutput output) throws IOException {
        String token = CorazaLog.bearer("{\"data\":{\"id\":70301,\"email\":\"kim@shop.example\"}}");
        List<String> tokens = List.of(
                token,
                "Bearer a.%%%.c",
                CorazaLog.bearer("[".repeat(100_000)),
                CorazaLog.bearer("{\"data\":{\"id\":7,\"x\":" + "9".repeat(5_000) + "}}"));
        String log = tokens.stream()
                .map(value -> CorazaLog.withToken("192.0.2.1", Instant.ofEpochSecond(1), "/api/Addresss", value, 200))
                .collect(Collectors.joining("\n"));

        WafLogIngest reading = CorazaLog.readingAccounts(app);
        assertThat(reading.ingest(WafLogFormat.CORAZA_AUDIT_JSON, new BufferedReader(new StringReader(log))))
                .isEqualTo(new IngestResult(4, 0, 0, 0));

        assertThat(jdbc.sql("SELECT account_hmac FROM waf_event ORDER BY id")
                        .query(String.class)
                        .list())
                .hasSize(4)
                .satisfiesExactly(
                        hash -> assertThat(hash).matches("[0-9a-f]{64}"),
                        hash -> assertThat(hash).isNull(),
                        hash -> assertThat(hash).isNull(),
                        hash -> assertThat(hash).matches("[0-9a-f]{64}"));
        assertThat(jdbc.sql("SELECT DISTINCT response_status FROM waf_event")
                        .query(Integer.class)
                        .single())
                .isEqualTo(200);
        String payload = token.split("\\.")[1];
        assertThat(jdbc.sql("SELECT string_agg(to_jsonb(e)::text, '') FROM waf_event e")
                        .query(String.class)
                        .single())
                .doesNotContain(payload, "70301", "kim@shop.example");
        assertThat(output.getAll()).doesNotContain(payload, "70301", "kim@shop.example");
    }

    /** 로그 수집기와 재검증은 같은 로그를 함께 넣는다. 순서가 엇갈려 서로 기다리면 DB가 하나를 취소한다. */
    @Test
    void deadlockWithAnotherReaderLosesNothing() throws Exception {
        String insert = "INSERT INTO waf_event (source, source_event_id, occurred_at, action) "
                + "VALUES ('CORAZA_AUDIT_JSON', '%s', now(), 'ALLOW')";
        try (Connection other = dataSource.getConnection();
                Statement statement = other.createStatement()) {
            other.setAutoCommit(false);
            statement.execute("SET LOCAL deadlock_timeout = '30s'"); // 이쪽이 아니라 수집 쪽이 취소되게 한다.
            statement.execute(insert.formatted("second"));
            CompletableFuture<IngestResult> ingested = CompletableFuture.supplyAsync(() -> {
                try {
                    return ingest(
                            WafLogFormat.CORAZA_AUDIT_JSON,
                            line("first") + "\n" + line("second") + "\n" + line("third"));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            });
            String waiting = "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'";
            while (jdbc.sql(waiting).query(Integer.class).single() == 0) {
                assertThat(ingested).isNotDone();
            }
            statement.execute(insert.formatted("first"));
            other.commit();

            assertThat(ingested.get(30, TimeUnit.SECONDS)).isEqualTo(new IngestResult(1, 2, 0, 0));
        }
        assertThat(count()).isEqualTo(3);
        assertThat(jdbc.sql("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()")
                        .query(Integer.class)
                        .single())
                .isPositive();
    }
}
