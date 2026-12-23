package io.github.gumwoo.defenseloop.execution;

import io.github.gumwoo.defenseloop.execution.RuleActionChange.Action;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Web ACL 사양에서 실행기가 바꾸는 두 곳: 관리형 규칙 그룹의 규칙별 동작(RuleActionOverrides)과 표지 규칙의 값. 나머지는 읽은 그대로 둔다.
 *
 * <p>차단으로 바꿀 수 있는 것은 사양에 이미 적혀 있는 규칙뿐이다. 없는 규칙 이름을 적으면 AWS가 오류 없이 무시한다.
 */
final class AwsWafPolicy {

    static final String PROBE_RULE = "defenseloop-policy-probe";

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final JsonNode COUNT = JSON.readTree("{\"Count\":{}}");
    private static final JsonNode BLOCK = JSON.readTree("{\"Block\":{}}");

    private final ObjectNode spec;
    private final ObjectNode probe;
    private final Map<String, ObjectNode> overrides;

    /**
     * @param probe spec 안의 표지 규칙이 보는 값(ByteMatchStatement)
     * @param overrides 규칙 이름마다 spec 안의 덮어쓰기 항목
     */
    private AwsWafPolicy(ObjectNode spec, ObjectNode probe, Map<String, ObjectNode> overrides) {
        this.spec = spec;
        this.probe = probe;
        this.overrides = overrides;
    }

    /** @return 규칙의 동작을 사양만 보고 알 수 없거나 표지 규칙이 제자리에 없으면 빈 값 */
    static Optional<AwsWafPolicy> parse(String json) {
        ObjectNode spec = JSON.readTree(json).asObject();
        ObjectNode probe = null;
        int probePriority = 0;
        int firstPriority = Integer.MAX_VALUE;
        Map<String, ObjectNode> overrides = new HashMap<>();
        for (JsonNode rule : spec.path("Rules")) {
            int priority = rule.path("Priority").asInt();
            firstPriority = Math.min(firstPriority, priority);
            JsonNode group = rule.path("Statement").path("ManagedRuleGroupStatement");
            if (rule.path("Name").asString("").equals(PROBE_RULE)) {
                if (!isProbe(rule)) {
                    return Optional.empty();
                }
                probe = rule.path("Statement").path("ByteMatchStatement").asObject();
                probePriority = priority;
            } else if (group.isObject() && !readOverrides(rule, group, overrides)) {
                return Optional.empty();
            }
        }
        // 표지 규칙보다 먼저 보는 규칙이 요청을 막으면 정책이 켜졌는지 알 수 없다.
        return probe != null && probePriority == firstPriority
                ? Optional.of(new AwsWafPolicy(spec, probe, overrides))
                : Optional.empty();
    }

    private static boolean isProbe(JsonNode rule) {
        JsonNode match = rule.path("Statement").path("ByteMatchStatement");
        return match.path("SearchString").isString()
                && match.path("PositionalConstraint").asString("").equals("EXACTLY")
                && match.path("FieldToMatch")
                        .path("SingleHeader")
                        .path("Name")
                        .asString("")
                        .equalsIgnoreCase(PolicyProbe.HEADER)
                && rule.path("Action")
                                .path("Block")
                                .path("CustomResponse")
                                .path("ResponseCode")
                                .asInt(0)
                        == PolicyProbe.MATCHED;
    }

    /** @return 이 그룹이 어떻게 동작하는지 사양만으로 알 수 없으면 false */
    private static boolean readOverrides(JsonNode rule, JsonNode group, Map<String, ObjectNode> overrides) {
        // 그룹 전체를 관측으로 덮어썼으면 규칙을 차단으로 바꿔도 막지 않는다.
        // 버전을 고정하지 않았으면(없거나 LATEST) 사양은 그대로인데 AWS가 규칙을 바꾼다.
        String version = group.path("Version").asString("");
        if (!rule.path("OverrideAction").has("None") || version.isEmpty() || version.equals("LATEST")) {
            return false;
        }
        for (JsonNode override : group.path("RuleActionOverrides")) {
            JsonNode action = override.path("ActionToUse");
            boolean known = action.equals(COUNT) || action.equals(BLOCK);
            // 변경분은 규칙을 이름으로만 가리킨다. 두 그룹에 같은 이름이 있으면 어느 쪽인지 알 수 없다.
            if (!known || overrides.put(override.path("Name").asString(), override.asObject()) != null) {
                return false;
            }
        }
        return true;
    }

    Set<String> blockedRules() {
        return overrides.entrySet().stream()
                .filter(rule -> rule.getValue().path("ActionToUse").equals(BLOCK))
                .map(Map.Entry::getKey)
                .collect(Collectors.toUnmodifiableSet());
    }

    boolean lists(String ruleName) {
        return overrides.containsKey(ruleName);
    }

    /** 표지 규칙이 기다리는 값. */
    String marker() {
        return new String(Base64.getDecoder().decode(probe.path("SearchString").asString()), StandardCharsets.UTF_8);
    }

    /**
     * 규칙의 동작을 바꾸고 표지도 새로 정한 사양. 새 표지는 앞 표지까지 넣은 해시라 앞 정책의 표지와 늘 다르다. 규칙만 넣으면, 사람이 콘솔에서 풀어 둔 규칙을 다시 올릴 때 같은
     * 표지가 나온다.
     */
    String with(RuleActionChange change) {
        AwsWafPolicy changed = parse(spec.toString()).orElseThrow();
        change.ruleIds()
                .forEach(rule -> changed.overrides
                        .get(rule)
                        .set("ActionToUse", (change.action() == Action.BLOCK ? BLOCK : COUNT).deepCopy()));
        String marker =
                Sha256.hex(PolicySnapshot.canonical(changed.spec.toString()).getBytes(StandardCharsets.UTF_8));
        changed.probe.put("SearchString", Base64.getEncoder().encodeToString(marker.getBytes(StandardCharsets.UTF_8)));
        return changed.spec.toString();
    }
}
