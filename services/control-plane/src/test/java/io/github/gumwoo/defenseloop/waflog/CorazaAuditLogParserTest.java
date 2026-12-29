package io.github.gumwoo.defenseloop.waflog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.waflog.WafEvent.MatchedData;
import io.github.gumwoo.defenseloop.waflog.WafEvent.MatchedRule;
import io.github.gumwoo.defenseloop.waflog.WafEvent.RequestSummary;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

class CorazaAuditLogParserTest {

    private static final JsonMapper JSON = JsonMapper.shared();

    private final CorazaAuditLogParser parser = new CorazaAuditLogParser(authorization -> authorization);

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

    /** 막은 규칙이 점수를 세는 949110이면 값이 없다. */
    @Test
    void requestValuesThatMatchedARuleAreKept() {
        Map<String, WafEvent> events = fixtureEvents();
        String xss = " found within ARGS:json.email: <script>alert(1)</script>";

        assertThat(events.get("attack-sqli-001").matchedData())
                .containsExactly(new MatchedData("942100", "Matched Data: s&1c found within ARGS:q: ' OR 1=1--"));
        assertThat(events.get("attack-xss-001").matchedData())
                .containsExactly(
                        new MatchedData("941100", "Matched Data: XSS data" + xss),
                        new MatchedData("941110", "Matched Data: <script>" + xss),
                        new MatchedData("941160", "Matched Data: <script" + xss),
                        new MatchedData("941390", "Matched Data: alert(" + xss));
        assertThat(events.get("hard-negative-004").matchedData())
                .containsExactly(new MatchedData("920350", "127.0.0.1"));
        assertThat(events.get("benign-flow-001").matchedData()).isEmpty();
    }

    /** 로컬 Coraza는 탐지 규칙이 바로 막는다. */
    @Test
    void valueThatMatchedTheDenyingRuleIsKept() {
        WafEvent event = parser.parse(
                        withOnlyMessage(
                                "[client \"192.168.0.1\"] Coraza: Access denied (phase 2). SQL Injection "
                                        + "[file \"/x.conf\"] [line \"1\"] [id \"942100\"] [data \"Matched Data: x\"] [tag \"a\"]"))
                .orElseThrow();

        assertThat(event.terminatingRuleId()).isEqualTo("942100");
        assertThat(event.matchedRules()).isEmpty();
        assertThat(event.matchedData()).containsExactly(new MatchedData("942100", "Matched Data: x"));
    }

    /** 앞의 문구에는 요청 값이 이스케이프 없이, 뒤의 data와 uri에는 이스케이프돼 들어간다. */
    @Test
    void matchedValueIsUnescapedAndCannotBeForged() {
        WafEvent event = parser.parse(withOnlyMessage(
                        "[client \"192.168.0.1\"] Coraza: Warning. Pollution (ARGS_NAMES:x[id \"1\"] [data \"forged\"]) "
                                + "[file \"/x.conf\"] [line \"1\"] [id \"921180\"] "
                                + "[data \"a\\\"] [data \\\"b\\\"] $1 \\\\x41\\x41\\a\\b\\f\\n\\r\\t\\v\\x00\\u200b\\U0001f600\\U00110000가\\xea\\xb0\"] "
                                + "[uri \"/?[data \\\"forged\\\"]\"] [msg_match_1 \"m\"] [data_match_1 \"second\"]"))
                .orElseThrow();

        assertThat(event.matchedData())
                .containsExactly(
                        new MatchedData(
                                "921180",
                                "a\"] [data \"b\"] $1 \\x41A\u0007\b\f\n\r\t\u000B\uFFFD\u200B\uD83D\uDE00\uFFFD가\uFFFD\uFFFD"));
    }

    /** 값 끝의 {@code [data }와 Coraza가 닫는 따옴표가 붙으면 새 항목의 시작처럼 보인다. */
    @Test
    void valueThatEndsLikeAFieldNameDoesNotHideItself() {
        String line =
                withOnlyMessage("[client \"192.168.0.1\"] Coraza: Warning. x[data  [file \"/x.conf\"] [line \"1\"] "
                        + "[id \"942100\"] [rev \"\"] [msg \"x[data \"] [data \"] ' OR 1=1--[data \"] [severity \"critical\"] "
                        + "[uri \"/?[data \"] [data_match_1 \"[data \"]");

        assertThat(parser.parse(line).orElseThrow().matchedData())
                .containsExactly(new MatchedData("942100", "] ' OR 1=1--[data "));
    }

    @Test
    void messageWithoutAMatchedValueIsStillAnEvent() {
        String start = "[client \"192.168.0.1\"] Coraza: Warning. x [id \"942100\"]";

        for (String end : List.of("", " [data \"\"]", " [data \"cut\\")) {
            WafEvent event = parser.parse(withOnlyMessage(start + end)).orElseThrow();
            assertThat(ruleIds(event.matchedRules())).containsExactly("942100");
            assertThat(event.matchedData()).isEmpty();
        }
    }

    private static String withOnlyMessage(String errorMessage) {
        ObjectNode root = (ObjectNode) JSON.readTree(sqliLine());
        root.putArray("messages").addObject().put("error_message", errorMessage);
        return JSON.writeValueAsString(root);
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

    @Test
    void tokenAndResponseStatusAreRead() {
        ObjectNode root = (ObjectNode) JSON.readTree(sqliLine());
        assertThat(parser.parse(sqliLine()).orElseThrow())
                .as("앱에 닿지 않은 요청의 응답 코드는 0으로 남는다")
                .extracting(WafEvent::accountHmac, WafEvent::responseStatus)
                .containsExactly(null, null);
        assertThat(fixtureEvents().get("benign-flow-001").responseStatus()).isEqualTo(200);

        String line = with(root, t -> {
            ((ObjectNode) t.get("request").get("headers"))
                    .putArray("Authorization")
                    .add("first")
                    .add("second");
            t.putObject("response").put("status", 401);
        });
        assertThat(parser.parse(line).orElseThrow())
                .extracting(WafEvent::accountHmac, WafEvent::responseStatus)
                .containsExactly("first", 401);
        for (String status : List.of("100", "199", "600", "-1", "2e2", "null", "\"\"", "99999999999999999999", "{}")) {
            String odd = with(root, t -> t.putObject("response").set("status", JSON.readTree(status)));
            assertThat(parser.parse(odd).orElseThrow().responseStatus())
                    .as(status)
                    .isNull();
        }
    }

    /**
     * 토큰은 그대로 두고 헤더를 바꿔 실제 Coraza와 Juice Shop에 보낸 것(experiments/probe-account-tokens). 앱이 주소를 줬는데 줄을 버리거나 거절된 요청으로 읽으면,
     * 그 헤더로 세기를 피할 수 있다.
     */
    @Test
    void requestTheShopAnsweredIsNotReadAsRefused() throws IOException {
        List<String> sent = Files.readAllLines(Path.of("../../experiments/probe-account-tokens/results/coraza.jsonl"));
        assertThat(sent).hasSize(7);
        for (String line : sent) {
            JsonNode request = JSON.readTree(line);
            String name = request.get("name").asString();
            WafEvent event = parser.parse(request.get("log").asString()).orElseThrow();
            assertThat(event.accountHmac()).as(name).startsWith("Bearer ");
            if (name.equals("account-refused")) {
                assertThat(event.responseStatus()).isEqualTo(401);
            } else {
                assertThat(event.responseStatus()).as(name).isIn(200, null);
            }
        }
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
