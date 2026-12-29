package io.github.gumwoo.defenseloop.waflog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.waflog.WafEvent.MatchedData;
import io.github.gumwoo.defenseloop.waflog.WafEvent.MatchedRule;
import io.github.gumwoo.defenseloop.waflog.WafEvent.RateBasedRule;
import io.github.gumwoo.defenseloop.waflog.WafEvent.RequestSummary;
import java.time.Instant;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

class AwsWafLogParserTest {

    private static final JsonMapper JSON = JsonMapper.shared();

    private final AwsWafLogParser parser = new AwsWafLogParser(authorization -> authorization);

    private WafEvent fixture(int index) {
        return parser.parse(Fixtures.lines("aws-waf.log").get(index)).orElseThrow();
    }

    @Test
    void rateBasedBlockKeepsTheRuleTypeAndLimit() {
        WafEvent event = fixture(0);

        assertThat(event.source()).isEqualTo(WafLogFormat.AWS_WAF);
        assertThat(event.sourceEventId()).matches("[0-9a-f]{64}");
        assertThat(event.occurredAt()).isEqualTo(Instant.ofEpochMilli(1797834900000L));
        assertThat(event.testId()).isEqualTo("rate-burst-001");
        assertThat(event.action()).isEqualTo("BLOCK");
        assertThat(event.terminatingRuleId()).isEqualTo("lab-rate-limit");
        assertThat(event.terminatingRuleType()).isEqualTo("RATE_BASED");
        assertThat(event.terminatingGroupRuleId()).isNull();
        assertThat(event.rateBasedRules())
                .containsExactly(new RateBasedRule("lab-rate-limit-id", "lab-rate-limit", "IP", 100L, 60L));
        assertThat(event.request())
                .isEqualTo(new RequestSummary("GET", "/rest/products/search", "q=apple", "198.51.100.7"));
        assertThat(event.webAclId()).startsWith("arn:aws:wafv2:");
    }

    @Test
    void allowedRequestKeepsCountedRulesFromTheWebAclAndFromRuleGroups() {
        WafEvent event = fixture(1);

        assertThat(event.action()).isEqualTo("ALLOW");
        assertThat(event.terminatingRuleId()).isEqualTo("Default_Action");
        assertThat(event.terminatingRuleType()).isEqualTo("REGULAR");
        assertThat(event.matchedRules())
                .containsExactly(
                        new MatchedRule("lab-sqli-count", "COUNT", null, null),
                        new MatchedRule("SQLi_QUERYARGUMENTS", "COUNT", "BLOCK", "AWS#AWSManagedRulesSQLiRuleSet"));
        assertThat(event.labels())
                .containsExactly("awswaf:managed:aws:sql-database:SQLi_QueryArguments", "lab:hard-negative");
        assertThat(event.testId()).as("header name is case-insensitive").isEqualTo("hard-negative-003");
        assertThat(event.rateBasedRules())
                .as("evaluated but not triggered")
                .containsExactly(new RateBasedRule("lab-rate-limit-id", "lab-rate-limit", "IP", 100L, 60L));
    }

    @Test
    void managedGroupBlockNamesTheRuleInsideTheGroup() {
        WafEvent event = fixture(2);

        assertThat(event.terminatingRuleId()).isEqualTo("AWS-AWSManagedRulesCommonRuleSet");
        assertThat(event.terminatingRuleType()).isEqualTo("MANAGED_RULE_GROUP");
        assertThat(event.terminatingGroupRuleId()).isEqualTo("CrossSiteScripting_BODY");
        assertThat(event.matchedRules())
                .containsExactly(
                        new MatchedRule("SizeRestrictions_BODY", "COUNT", "BLOCK", "AWS#AWSManagedRulesCommonRuleSet"));
        assertThat(event.request().query()).as("empty args").isNull();
    }

    /** 모양은 AWS WAF 개발자 안내서의 로그 예시를 따른다. */
    @Test
    void requestValuesThatMatchedARuleAreKept() {
        String counted = with(json(1), r -> {
            addDetail((ObjectNode) r.get("nonTerminatingMatchingRules").get(0), "ruleMatchDetails", "10", "AND", "1");
            ObjectNode inGroup = (ObjectNode) r.get("ruleGroupList")
                    .get(0)
                    .get("nonTerminatingMatchingRules")
                    .get(0);
            addDetail(inGroup, "ruleMatchDetails", "a\u0000b");
            addDetail(inGroup, "ruleMatchDetails", "x".repeat(300));
        });
        String blockedByRule = with(json(0), r -> {
            r.put("terminatingRuleId", "lab-xss");
            addDetail(r, "terminatingRuleMatchDetails", "<", "script");
        });
        String blockedByGroup = with(json(2), r -> addDetail(r, "terminatingRuleMatchDetails", "<", "frameset"));
        Consumer<ObjectNode> inTheGroup = r -> {
            ObjectNode rule = (ObjectNode) r.get("ruleGroupList").get(0).get("terminatingRule");
            addDetail(rule, "ruleMatchDetails", "<", "frameset");
        };
        String blockedByGroupWithDetailsInside = with(json(2), inTheGroup);
        String blockedByGroupWithDetailsInBoth = with((ObjectNode) JSON.readTree(blockedByGroup), inTheGroup);

        assertThat(parser.parse(counted).orElseThrow().matchedData())
                .containsExactly(
                        new MatchedData("lab-sqli-count", "10 AND 1"),
                        new MatchedData("SQLi_QUERYARGUMENTS", "a\uFFFDb " + "x".repeat(276)));
        assertThat(parser.parse(blockedByRule).orElseThrow().matchedData())
                .containsExactly(new MatchedData("lab-xss", "< script"));
        for (String line : List.of(blockedByGroup, blockedByGroupWithDetailsInside, blockedByGroupWithDetailsInBoth)) {
            assertThat(parser.parse(line).orElseThrow().matchedData())
                    .containsExactly(new MatchedData("CrossSiteScripting_BODY", "< frameset"));
        }
        assertThat(fixture(2).matchedData()).as("null details").isEmpty();
    }

    private static void addDetail(ObjectNode rule, String field, String... matchedData) {
        ArrayNode details = rule.get(field) instanceof ArrayNode existing ? existing : rule.putArray(field);
        ArrayNode pieces = details.addObject().put("location", "BODY").putArray("matchedData");
        List.of(matchedData).forEach(pieces::add);
    }

    @Test
    void attackerControlledValuesNeverRejectTheRecord() {
        String line = with(json(0), r -> {
            ObjectNode http = (ObjectNode) r.get("httpRequest");
            http.put("uri", "/a\u0000b");
            ((ObjectNode) http.get("headers").get(1)).put("value", "rate\u0000burst");
        });
        String longValues = with(json(0), r -> {
            ObjectNode http = (ObjectNode) r.get("httpRequest");
            http.put("uri", "/" + "u".repeat(60_000));
            http.put("args", "q=" + "a".repeat(60_000));
            ((ObjectNode) http.get("headers").get(1)).put("value", "x".repeat(3000));
            ((ArrayNode) http.get("headers"))
                    .addObject()
                    .put("name", "h".repeat(60_000))
                    .put("value", "v");
        });
        String unpairedSurrogate = with(json(0), r -> ((ObjectNode) r.get("httpRequest")).put("uri", "/a\uD800b"));

        WafEvent event = parser.parse(line).orElseThrow();
        WafEvent longEvent = parser.parse(longValues).orElseThrow();

        assertThat(event.request().path()).isEqualTo("/a\uFFFDb");
        assertThat(event.testId()).isNull();
        assertThat(longEvent.testId()).isNull();
        assertThat(longEvent.request().path()).hasSize(60_001);
        assertThat(longEvent.action()).isEqualTo("BLOCK");
        assertThat(parser.parse(unpairedSurrogate)).isPresent();
    }

    @Test
    void theKeyIsTheRecordNotTheRequestId() {
        String first = with(json(0), r -> ((ObjectNode) r.get("httpRequest")).put("requestId", "null"));
        String second = with(json(0), r -> {
            ((ObjectNode) r.get("httpRequest")).put("requestId", "null");
            r.put("timestamp", 1797834900001L);
        });
        String noRequestId = with(json(0), r -> ((ObjectNode) r.get("httpRequest")).remove("requestId"));

        String key = parser.parse(first).orElseThrow().sourceEventId();

        assertThat(parser.parse(second).orElseThrow().sourceEventId()).isNotEqualTo(key);
        assertThat(parser.parse(first + "\r").orElseThrow().sourceEventId()).isEqualTo(key);
        assertThat(parser.parse(noRequestId)).isPresent();
    }

    @Test
    void groupOverriddenToCountKeepsItsWouldBeRuleAsAMatch() {
        String line = with(json(1), r -> {
            ObjectNode group = ((ArrayNode) r.get("ruleGroupList")).addObject();
            group.put("ruleGroupId", "AWS#AWSManagedRulesCommonRuleSet");
            ObjectNode rule = group.putObject("terminatingRule")
                    .put("ruleId", "SizeRestrictions_BODY")
                    .put("action", "BLOCK");
            addDetail(rule, "ruleMatchDetails", "x");
            group.putArray("nonTerminatingMatchingRules");
        });

        WafEvent event = parser.parse(line).orElseThrow();

        assertThat(event.action()).isEqualTo("ALLOW");
        assertThat(event.terminatingGroupRuleId()).isNull();
        assertThat(event.matchedRules())
                .contains(new MatchedRule("SizeRestrictions_BODY", "BLOCK", null, "AWS#AWSManagedRulesCommonRuleSet"));
        assertThat(event.matchedData()).contains(new MatchedData("SizeRestrictions_BODY", "x"));
    }

    private static final MatchedRule SQLI_GROUP_RULE =
            new MatchedRule("SQLi_BODY", "BLOCK", null, "AWS#AWSManagedRulesSQLiRuleSet");

    /** fixture 2(관리형 그룹 차단)의 그룹 앞에 terminatingRule이 있는 그룹을 하나 더 넣는다. blockingGroupId가 있으면 원래 그룹의 ruleGroupId를 바꾼다. */
    private static String withAnotherTerminatingGroup(String blockingGroupId) {
        return with(json(2), r -> {
            ArrayNode groups = (ArrayNode) r.get("ruleGroupList");
            if (blockingGroupId != null) {
                ((ObjectNode) groups.get(0)).put("ruleGroupId", blockingGroupId);
            }
            ObjectNode other = groups.insertObject(0);
            other.put("ruleGroupId", SQLI_GROUP_RULE.ruleGroupId());
            other.putObject("terminatingRule")
                    .put("ruleId", SQLI_GROUP_RULE.ruleId())
                    .put("action", "BLOCK");
        });
    }

    @Test
    void whenTwoGroupsHaveATerminatingRuleTheOneNamedByTerminatingRuleIdWins() {
        WafEvent event = parser.parse(withAnotherTerminatingGroup("AWS-AWSManagedRulesCommonRuleSet"))
                .orElseThrow();

        assertThat(event.terminatingGroupRuleId()).isEqualTo("CrossSiteScripting_BODY");
        assertThat(event.matchedRules()).contains(SQLI_GROUP_RULE);
    }

    @Test
    void whenTwoGroupsHaveATerminatingRuleAndNeitherIsNamedNoGroupIsChosen() {
        WafEvent event = parser.parse(withAnotherTerminatingGroup(null)).orElseThrow();

        assertThat(event.action()).isEqualTo("BLOCK");
        assertThat(event.terminatingRuleId()).isEqualTo("AWS-AWSManagedRulesCommonRuleSet");
        assertThat(event.terminatingGroupRuleId()).isNull();
        assertThat(event.matchedRules())
                .contains(
                        SQLI_GROUP_RULE,
                        new MatchedRule("CrossSiteScripting_BODY", "BLOCK", null, "AWS#AWSManagedRulesCommonRuleSet"));
    }

    @Test
    void blankLineIsSkipped() {
        assertThat(parser.parse("")).isEmpty();
        assertThat(parser.parse("   ")).isEmpty();
    }

    @Test
    void rateValuesThatAreNotWholeNumbersBecomeNull() {
        String line = with(
                fixture0(),
                r -> ((ObjectNode) r.get("rateBasedRuleList").get(0))
                        .put("maxRateAllowed", "many")
                        .put("evaluationWindowSec", 1.5));

        assertThat(parser.parse(line).orElseThrow().rateBasedRules())
                .containsExactly(new RateBasedRule("lab-rate-limit-id", "lab-rate-limit", "IP", null, null));
    }

    @Test
    void malformedRecordsAreRejected() {
        ObjectNode valid = fixture0();

        assertRejected("not json");
        assertRejected("[1,2]");
        assertRejected(with(valid, r -> r.remove("httpRequest")));
        assertRejected(with(valid, r -> r.remove("action")));
        assertRejected(with(valid, r -> r.put("timestamp", "1797834900000")));
        assertRejected(with(valid, r -> r.put("timestamp", -1)));
        assertRejected(with(valid, r -> r.put("timestamp", 253_402_300_800_000L)));
        assertRejected(with(
                valid,
                r -> r.putArray("nonTerminatingMatchingRules").addObject().put("action", "COUNT")));
    }

    @Test
    void rejectionMessagesDoNotCarryLogValues() {
        String marker = "ATTACKERMARKER";
        List<String> lines = List.of(
                "{\"" + marker + "\":",
                marker,
                "{\"a\":" + marker + "}",
                with(fixture0(), r -> {
                    r.put("action", 7);
                    ((ObjectNode) r.get("httpRequest")).put("uri", marker);
                }),
                with(fixture0(), r -> r.put("timestamp", "x" + marker)));

        for (String line : lines) {
            assertThatThrownBy(() -> parser.parse(line))
                    .isInstanceOf(WafLogParseException.class)
                    .message()
                    .doesNotContain(marker);
        }
    }

    /** 앱의 응답 코드는 이 로그에 없다. */
    @Test
    void tokenIsReadWithoutAResponseStatus() {
        String line = with(fixture0(), r -> {
            r.put("responseCodeSent", 403);
            ((ArrayNode) r.get("httpRequest").get("headers"))
                    .addObject()
                    .put("name", "Authorization")
                    .put("value", "token");
        });
        assertThat(parser.parse(line).orElseThrow())
                .extracting(WafEvent::accountHmac, WafEvent::responseStatus)
                .containsExactly("token", null);
        assertThat(fixture(0).accountHmac()).isNull();
    }

    private ObjectNode fixture0() {
        return json(0);
    }

    private static ObjectNode json(int index) {
        return (ObjectNode) JSON.readTree(Fixtures.lines("aws-waf.log").get(index));
    }

    private void assertRejected(String line) {
        assertThatThrownBy(() -> parser.parse(line)).isInstanceOf(WafLogParseException.class);
    }

    private static String with(ObjectNode root, Consumer<ObjectNode> change) {
        ObjectNode copy = root.deepCopy();
        change.accept(copy);
        return JSON.writeValueAsString(copy);
    }
}
