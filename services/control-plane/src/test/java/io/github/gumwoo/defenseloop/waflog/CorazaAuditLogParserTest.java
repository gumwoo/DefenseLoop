package io.github.gumwoo.defenseloop.waflog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.waflog.WafEvent.MatchedRule;
import io.github.gumwoo.defenseloop.waflog.WafEvent.RequestSummary;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

class CorazaAuditLogParserTest {

    private static final JsonMapper JSON = JsonMapper.shared();

    private final CorazaAuditLogParser parser = new CorazaAuditLogParser();

    /** 시험 ID → 이벤트. 시험 ID가 없는 이벤트는 "none". */
    private Map<String, WafEvent> fixtureEvents() {
        Map<String, WafEvent> events = new HashMap<>();
        for (String line : Fixtures.lines("coraza-audit.log")) {
            parser.parse(line).ifPresent(e -> events.put(e.testId() == null ? "none" : e.testId(), e));
        }
        return events;
    }

    private static List<String> ruleIds(List<MatchedRule> rules) {
        return rules.stream().map(MatchedRule::ruleId).toList();
    }

    private static String sqliLine() {
        return Fixtures.lines("coraza-audit.log").stream()
                .filter(l -> l.contains("\"attack-sqli-001\""))
                .findFirst()
                .orElseThrow();
    }

    @Test
    void linesThatAreNotAuditRecordsAreSkipped() {
        List<String> lines = Fixtures.lines("coraza-audit.log");
        long events =
                lines.stream().map(parser::parse).filter(Optional::isPresent).count();

        assertThat(lines).hasSize(9);
        assertThat(events).isEqualTo(6);
        assertThat(parser.parse("Launching caddy run --config /etc/caddy/Caddyfile --adapter caddyfile"))
                .isEmpty();
        assertThat(parser.parse("{\"level\":\"info\",\"logger\":\"http.handlers.waf\",\"msg\":\"x\"}"))
                .isEmpty();
        assertThat(parser.parse("")).isEmpty();
    }

    @Test
    void allowedRequestWithoutMatchesBecomesAnAllowEvent() {
        WafEvent event = fixtureEvents().get("benign-flow-001");

        assertThat(event.source()).isEqualTo(WafLogFormat.CORAZA_AUDIT_JSON);
        assertThat(event.sourceEventId()).isEqualTo("pXHePMPgtGDeEdpc");
        assertThat(event.occurredAt()).isEqualTo(Instant.ofEpochSecond(1797922403L, 632759241L));
        assertThat(event.action()).isEqualTo("ALLOW");
        assertThat(event.terminatingRuleId()).isNull();
        assertThat(event.matchedRules()).isEmpty();
        assertThat(event.request())
                .isEqualTo(new RequestSummary("GET", "/rest/products/search", "q=apple", "192.168.0.1"));
        assertThat(event.terminatingRuleType()).isNull();
        assertThat(event.rateBasedRules()).isEmpty();
        assertThat(event.labels()).isEmpty();
        assertThat(event.webAclId()).isNull();
    }

    @Test
    void blockedRequestNamesTheDenyingRuleAndKeepsTheOthersAsMatched() {
        Map<String, WafEvent> events = fixtureEvents();
        WafEvent sqli = events.get("attack-sqli-001");
        WafEvent xss = events.get("attack-xss-001");

        assertThat(sqli.action()).isEqualTo("BLOCK");
        assertThat(sqli.terminatingRuleId()).isEqualTo("949110");
        assertThat(sqli.matchedRules()).containsExactly(new MatchedRule("942100", null, null, null));
        assertThat(sqli.request().query()).isEqualTo("q=%27%20OR%201%3D1--");
        assertThat(xss.action()).isEqualTo("BLOCK");
        assertThat(xss.terminatingRuleId()).isEqualTo("949110");
        assertThat(ruleIds(xss.matchedRules())).containsExactly("941100", "941110", "941160", "941390");
        assertThat(xss.request().method()).isEqualTo("POST");
        assertThat(xss.request().query()).isNull();
    }

    @Test
    void matchedButAllowedRequestHasMatchesAndNoTerminatingRule() {
        WafEvent event = fixtureEvents().get("hard-negative-004");

        assertThat(event.action()).isEqualTo("ALLOW");
        assertThat(event.terminatingRuleId()).isNull();
        assertThat(ruleIds(event.matchedRules())).containsExactly("920350");
    }

    @Test
    void requestWithoutTheTestIdHeaderIsStillAnEvent() {
        Map<String, WafEvent> events = fixtureEvents();

        assertThat(events)
                .containsOnlyKeys(
                        "benign-flow-001",
                        "attack-sqli-001",
                        "attack-xss-001",
                        "hard-negative-002",
                        "hard-negative-004",
                        "none");
        assertThat(events.get("none").request().query()).isEqualTo("q=no-test-id");
    }

    @Test
    void matchedRuleWithoutItsMessageTextIsRejected() {
        ObjectNode root = (ObjectNode) JSON.readTree(sqliLine());
        ObjectNode first = (ObjectNode) root.get("messages").get(0);

        first.put("error_message", "");
        assertThatThrownBy(() -> parser.parse(JSON.writeValueAsString(root)))
                .isInstanceOf(WafLogParseException.class)
                .hasMessageContaining("part H");
        first.put("error_message", "[client \"192.168.0.1\"] Coraza: Warning. no rule id");
        assertRejected(JSON.writeValueAsString(root));
    }

    /** 앞의 문구에는 요청 값이 이스케이프 없이, 뒤의 data에는 이스케이프돼 들어간 경우. */
    @Test
    void ruleIdTextInsideRequestValuesIsNotTakenAsTheRuleId() {
        ObjectNode root = (ObjectNode) JSON.readTree(sqliLine());
        ObjectNode first = (ObjectNode) root.get("messages").get(0);
        first.put(
                "error_message",
                "[client \"192.168.0.1\"] Coraza: Warning. HTTP Parameter Pollution (ARGS_NAMES:x[id \"111111\"]) "
                        + "[file \"/x.conf\"] [line \"1\"] [id \"921180\"] [rev \"\"] "
                        + "[data \"Matched Data: [id \\\"222222\\\"] found within TX:x\"]");

        WafEvent event = parser.parse(JSON.writeValueAsString(root)).orElseThrow();

        assertThat(ruleIds(event.matchedRules())).containsExactly("921180");
        assertThat(event.terminatingRuleId()).isEqualTo("949110");
    }

    @Test
    void denialTextInsideAnotherMessageDoesNotMakeThatRuleTerminating() {
        ObjectNode root = (ObjectNode) JSON.readTree(sqliLine());
        ObjectNode first = (ObjectNode) root.get("messages").get(0);
        first.put(
                "error_message",
                "[client \"192.168.0.1\"] Coraza: Warning. SQL Injection Attack Detected via libinjection "
                        + "[data \"Matched Data: [client \"x\"] Coraza: Access denied found within ARGS:q\"] "
                        + "[file \"/x.conf\"] [line \"1\"] [id \"942100\"]");

        WafEvent event = parser.parse(JSON.writeValueAsString(root)).orElseThrow();

        assertThat(event.terminatingRuleId()).isEqualTo("949110");
        assertThat(ruleIds(event.matchedRules())).containsExactly("942100");
    }

    @Test
    void interruptedRecordWithoutADenialMessageHasNoTerminatingRule() {
        ObjectNode root = (ObjectNode) JSON.readTree(sqliLine());
        ((ArrayNode) root.get("messages")).remove(1);

        WafEvent event = parser.parse(JSON.writeValueAsString(root)).orElseThrow();

        assertThat(event.action()).isEqualTo("BLOCK");
        assertThat(event.terminatingRuleId()).isNull();
        assertThat(ruleIds(event.matchedRules())).containsExactly("942100");
    }

    @Test
    void denialMessageOnARecordThatWasNotInterruptedIsOnlyAMatch() {
        ObjectNode root = (ObjectNode) JSON.readTree(sqliLine());
        ((ObjectNode) root.get("transaction")).put("is_interrupted", false);

        WafEvent event = parser.parse(JSON.writeValueAsString(root)).orElseThrow();

        assertThat(event.action()).isEqualTo("ALLOW");
        assertThat(event.terminatingRuleId()).isNull();
        assertThat(ruleIds(event.matchedRules())).containsExactly("942100", "949110");
    }

    @Test
    void malformedRecordsAreRejected() {
        ObjectNode valid = (ObjectNode) JSON.readTree(sqliLine());

        assertRejected("{\"transaction\":");
        assertRejected("{\"transaction\":{}}");
        assertRejected(with(valid, t -> t.remove("is_interrupted")));
        assertRejected(with(valid, t -> t.put("is_interrupted", "true")));
        assertRejected(with(valid, t -> t.put("unix_timestamp", 0)));
        assertRejected(with(valid, t -> t.put("unix_timestamp", "1797834837760938094")));
        assertRejected(with(valid, t -> t.put("id", "")));
    }

    @Test
    void testIdThatIsNotATestIdBecomesNullAndTheEventIsKept() {
        ObjectNode valid = (ObjectNode) JSON.readTree(sqliLine());

        for (String bad : List.of("a".repeat(129), "a\u0000b", "../etc", "", "x y")) {
            WafEvent event = parser.parse(withTestId(valid, bad)).orElseThrow();
            assertThat(event.testId()).isNull();
            assertThat(event.terminatingRuleId()).isEqualTo("949110");
        }
        String longest = "a".repeat(128);
        assertThat(parser.parse(withTestId(valid, longest)).orElseThrow().testId())
                .isEqualTo(longest);
    }

    @Test
    void headerNameLongerThanTheJacksonDefaultLimitDoesNotRejectTheRecord() {
        String line = with(
                (ObjectNode) JSON.readTree(sqliLine()),
                t -> ((ObjectNode) t.get("request").get("headers"))
                        .putArray("x".repeat(60_000))
                        .add("v"));

        WafEvent event = parser.parse(line).orElseThrow();

        assertThat(event.terminatingRuleId()).isEqualTo("949110");
        assertThat(event.testId()).isEqualTo("attack-sqli-001");
    }

    @Test
    void emptyQueryBecomesNull() {
        ObjectNode valid = (ObjectNode) JSON.readTree(sqliLine());
        String line = with(valid, t -> ((ObjectNode) t.get("request")).put("uri", "/rest/products/search?"));

        WafEvent event = parser.parse(line).orElseThrow();

        assertThat(event.request().path()).isEqualTo("/rest/products/search");
        assertThat(event.request().query()).isNull();
    }

    private static String withTestId(ObjectNode root, String testId) {
        return with(
                root,
                t -> ((ObjectNode) t.get("request").get("headers"))
                        .putArray("x-defenseloop-test-id")
                        .add(testId));
    }

    @Test
    void testIdHeaderNameIsCaseInsensitive() {
        ObjectNode root = (ObjectNode) JSON.readTree(sqliLine());
        ObjectNode headers = (ObjectNode) root.get("transaction").get("request").get("headers");
        headers.remove("x-defenseloop-test-id");
        headers.putArray("X-DefenseLoop-Test-Id").add("mixed-case-001");

        assertThat(parser.parse(JSON.writeValueAsString(root)).orElseThrow().testId())
                .isEqualTo("mixed-case-001");
    }

    private void assertRejected(String line) {
        assertThatThrownBy(() -> parser.parse(line)).isInstanceOf(WafLogParseException.class);
    }

    private static String with(ObjectNode root, java.util.function.Consumer<ObjectNode> change) {
        ObjectNode copy = root.deepCopy();
        change.accept((ObjectNode) copy.get("transaction"));
        return JSON.writeValueAsString(copy);
    }
}
