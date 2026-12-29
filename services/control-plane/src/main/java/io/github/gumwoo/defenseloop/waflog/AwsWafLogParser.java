package io.github.gumwoo.defenseloop.waflog;

import io.github.gumwoo.defenseloop.waflog.WafEvent.MatchedData;
import io.github.gumwoo.defenseloop.waflog.WafEvent.MatchedRule;
import io.github.gumwoo.defenseloop.waflog.WafEvent.RateBasedRule;
import io.github.gumwoo.defenseloop.waflog.WafEvent.RequestSummary;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.UnaryOperator;
import tools.jackson.databind.JsonNode;

/** AWS WAF 로그 한 줄을 이벤트로 바꾼다. 필드는 AWS WAF 개발자 안내서의 "Log fields for protection pack (web ACL) traffic"을 따른다. */
final class AwsWafLogParser {

    /**
     * 9999-12-31T23:59:59.999Z. timestamp는 WAF가 만든 값이라 이보다 크면 깨진 기록으로 보고 거절한다. PostgreSQL timestamptz의 상한(294276년)을 넘는
     * 값이 INSERT까지 가서 묶음을 멈추지 않게 하려는 것이다.
     */
    private static final long MAX_TIMESTAMP = 253_402_300_799_999L;

    private final UnaryOperator<String> accountHmac;

    AwsWafLogParser(UnaryOperator<String> accountHmac) {
        this.accountHmac = accountHmac;
    }

    /** 빈 줄이면 빈 값, 아니면 이벤트를 돌려준다. */
    Optional<WafEvent> parse(String line) {
        if (line.isBlank()) {
            return Optional.empty();
        }
        String record = line.strip();
        JsonNode root = JsonFields.readObject(record);
        JsonNode http = root.get("httpRequest");
        if (http == null || !http.isObject()) {
            throw new WafLogParseException("missing httpRequest");
        }
        long timestamp = JsonFields.requiredPositiveLong(root, "timestamp");
        if (timestamp > MAX_TIMESTAMP) {
            throw new WafLogParseException("timestamp out of range");
        }
        String action = JsonFields.requiredString(root, "action");
        String terminatingRuleId = JsonFields.optionalString(root, "terminatingRuleId");
        String terminatingRuleType = JsonFields.optionalString(root, "terminatingRuleType");

        // 규칙 그룹 안의 규칙은 ruleGroupList에 따로 남는다. 최상위 terminatingRuleId는 그룹을 가리킬 뿐 그룹 안의 규칙을 알려 주지 않는다.
        List<MatchedRule> matched = new ArrayList<>();
        List<MatchedData> matchedData = new ArrayList<>();
        for (JsonNode rule : JsonFields.array(root, "nonTerminatingMatchingRules")) {
            matched.add(matchedRule(rule, null));
            addMatchedData(matchedData, rule);
        }
        List<JsonNode> groups = JsonFields.array(root, "ruleGroupList");
        int terminatingGroup = terminatingGroup(groups, terminatingRuleId, terminatingRuleType);
        String groupRule = null;
        for (int i = 0; i < groups.size(); i++) {
            JsonNode group = groups.get(i);
            String groupId = JsonFields.optionalString(group, "ruleGroupId");
            JsonNode terminating = terminatingRule(group);
            if (terminating != null) {
                addMatchedData(matchedData, terminating);
            }
            if (terminating != null && i == terminatingGroup) {
                groupRule = JsonFields.requiredString(terminating, "ruleId");
            } else if (terminating != null) {
                // 요청을 끝낸 그룹으로 고르지 않은 그룹의 terminatingRule(그룹 전체를 Count로 덮어쓴 경우, 어느 그룹이 끝냈는지 모르는 경우)은 AWS가 남긴
                // 동작 그대로 걸린 규칙에 넣는다.
                matched.add(matchedRule(terminating, groupId));
            }
            for (JsonNode rule : JsonFields.array(group, "nonTerminatingMatchingRules")) {
                matched.add(matchedRule(rule, groupId));
                addMatchedData(matchedData, rule);
            }
        }
        // 문서 예시에서는 그룹 안의 규칙이 막아도 걸린 값이 최상위에만 있다.
        addMatchedData(
                matchedData, groupRule != null ? groupRule : terminatingRuleId, root, "terminatingRuleMatchDetails");
        List<RateBasedRule> rateBased = new ArrayList<>();
        for (JsonNode rule : JsonFields.array(root, "rateBasedRuleList")) {
            rateBased.add(new RateBasedRule(
                    JsonFields.optionalString(rule, "rateBasedRuleId"),
                    JsonFields.optionalString(rule, "rateBasedRuleName"),
                    JsonFields.optionalString(rule, "limitKey"),
                    JsonFields.lenientLong(rule, "maxRateAllowed"),
                    JsonFields.lenientLong(rule, "evaluationWindowSec")));
        }
        List<String> labels = new ArrayList<>();
        for (JsonNode label : JsonFields.array(root, "labels")) {
            String name = JsonFields.optionalString(label, "name");
            if (name != null) {
                labels.add(name);
            }
        }
        String args = JsonFields.optionalString(http, "args");
        RequestSummary request = new RequestSummary(
                JsonFields.optionalString(http, "httpMethod"),
                JsonFields.optionalString(http, "uri"),
                args == null || args.isEmpty() ? null : args,
                JsonFields.optionalString(http, "clientIp"));
        return Optional.of(new WafEvent(
                WafLogFormat.AWS_WAF,
                recordKey(record),
                Instant.ofEpochMilli(timestamp),
                WafEvent.testIdOrNull(header(http, WafEvent.TEST_ID_HEADER)),
                action,
                terminatingRuleId,
                terminatingRuleType,
                groupRule,
                matched,
                matchedData,
                rateBased,
                labels,
                request,
                accountHmac.apply(header(http, WafEvent.AUTHORIZATION_HEADER)),
                null,
                JsonFields.optionalString(root, "webaclId")));
    }

    /**
     * 중복 판정 키: 기록 줄의 SHA-256. 같은 기록을 다시 넣으면 줄이 그대로 같다. {@code httpRequest.requestId}는 키로 쓰지 않는다. ALB에서는 trace
     * ID인데 클라이언트가 보낸 {@code X-Amzn-Trace-Id}가 얼마나 반영되는지 확인하지 못했고, AWS 문서 예시에는 문자열 {@code "null"}도 나온다. 그런 값을
     * 키로 쓰면 다른 요청이 중복으로 버려지거나, 긴 값이 유니크 인덱스 한도에 걸려 수집이 멈춘다.
     */
    private static String recordKey(String record) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(record.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by the Java platform", e);
        }
    }

    private static JsonNode terminatingRule(JsonNode group) {
        JsonNode rule = group.get("terminatingRule");
        return rule != null && rule.isObject() ? rule : null;
    }

    /**
     * 규칙 그룹이 요청을 끝냈으면 그 그룹의 위치, 모르면 -1. terminatingRule이 있는 그룹이 하나면 그 그룹이다. 둘 이상이면(그룹 전체를 Count로 덮어쓴 그룹도
     * terminatingRule을 남길 수 있다) {@code ruleGroupId}가 {@code terminatingRuleId}와 같은 그룹만 고른다. 필드 설명은 두 값이 같다고 하지만 문서
     * 예시는 웹 ACL의 규칙 이름과 그룹 ARN으로 서로 달라서, 같은 그룹이 없으면 고르지 않는다.
     */
    private static int terminatingGroup(List<JsonNode> groups, String terminatingRuleId, String terminatingRuleType) {
        if (!"GROUP".equals(terminatingRuleType) && !"MANAGED_RULE_GROUP".equals(terminatingRuleType)) {
            return -1;
        }
        int only = -1;
        int count = 0;
        for (int i = 0; i < groups.size(); i++) {
            if (terminatingRule(groups.get(i)) == null) {
                continue;
            }
            if (Objects.equals(JsonFields.optionalString(groups.get(i), "ruleGroupId"), terminatingRuleId)) {
                return i;
            }
            only = i;
            count++;
        }
        return count == 1 ? only : -1;
    }

    private static MatchedRule matchedRule(JsonNode rule, String groupId) {
        return new MatchedRule(
                JsonFields.requiredString(rule, "ruleId"),
                JsonFields.optionalString(rule, "action"),
                JsonFields.optionalString(rule, "overriddenAction"),
                groupId);
    }

    private static void addMatchedData(List<MatchedData> matchedData, JsonNode rule) {
        addMatchedData(matchedData, JsonFields.optionalString(rule, "ruleId"), rule, "ruleMatchDetails");
    }

    /** AWS는 SQL 주입과 XSS 규칙에만 걸린 값을 조각으로 나눠 남긴다(예: {@code ["10", "AND", "1"]}). 조각을 빈칸으로 잇는다. */
    private static void addMatchedData(List<MatchedData> matchedData, String ruleId, JsonNode parent, String field) {
        List<String> pieces = new ArrayList<>();
        for (JsonNode detail : JsonFields.array(parent, field)) {
            for (JsonNode piece : JsonFields.array(detail, "matchedData")) {
                String text = JsonFields.text(piece);
                if (text != null) {
                    pieces.add(text);
                }
            }
        }
        MatchedData data = new MatchedData(ruleId, String.join(" ", pieces));
        if (!pieces.isEmpty() && !matchedData.contains(data)) {
            matchedData.add(data);
        }
    }

    /** AWS는 헤더를 {name, value} 목록으로 남긴다. 이름이 같은 것이 여럿이면 처음 것을 준다. */
    private static String header(JsonNode http, String expected) {
        for (JsonNode header : JsonFields.array(http, "headers")) {
            String name = JsonFields.optionalString(header, "name");
            if (name != null && name.equalsIgnoreCase(expected)) {
                return JsonFields.optionalString(header, "value");
            }
        }
        return null;
    }
}
