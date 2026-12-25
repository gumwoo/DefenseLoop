package io.github.gumwoo.defenseloop.response;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.execution.RuleActionChange;
import io.github.gumwoo.defenseloop.execution.RuleActionChange.Action;
import io.github.gumwoo.defenseloop.response.RulePlanner.Plan;
import io.github.gumwoo.defenseloop.waflog.RequestRules.Request;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 사건의 요청 기록에서 바꿀 규칙을 고르는 규칙(docs/design/rule-planning.md). 기록을 읽고 저장하는 일은 ResponseWorkerTest가 본다. */
class RulePlannerTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Set<String> NOTHING = Set.of();
    private static final Set<String> NORMAL = Set.of("911100", "942100");

    // ---- 관측 → 차단

    @Test
    void rulesThatNormalRequestsAlsoHitAreKept() {
        assertThat(block(NOTHING, passed("911100", "942100", "942190", "942270")))
                .isEqualTo(change(Action.BLOCK, Set.of("942190", "942270"), Set.of("911100", "942100")));
    }

    @Test
    void rulesOfAllRequestsAreCollected() {
        assertThat(block(NOTHING, passed("942270"), passed("941100", "942100")))
                .isEqualTo(change(Action.BLOCK, Set.of("941100", "942270"), Set.of("942100")));
    }

    @Test
    void requestThatOnlyHitsRulesOfNormalRequestsIsLeftToAPerson() {
        assertThat(block(NOTHING, passed("942100"))).isEqualTo(new Plan.NoChange("걸린 규칙이 모두 정상 요청에도 걸려 차단하지 않음"));
    }

    /** 큰 본문이나 User-Agent가 없는 것처럼 정상 요청도 가질 수 있는 형태다. 공격에 함께 걸렸다고 차단하면 그런 정상 요청이 막힌다. */
    @Test
    void rulesThatOnlyLookAtTheFormOfARequestAreKept() {
        assertThat(block(NOTHING, passed("SizeRestrictions_BODY", "SQLi_BODY")))
                .isEqualTo(change(Action.BLOCK, Set.of("SQLi_BODY"), Set.of("SizeRestrictions_BODY")));
        assertThat(block(NOTHING, passed("SizeRestrictions_BODY", "942100")))
                .isEqualTo(new Plan.NoChange("걸린 규칙이 정상 요청에도 걸리거나 요청의 형태만 보는 것이라 차단하지 않음"));
    }

    /** 승인하는 사람이 사건의 요청이 모두 막힌다고 읽으면 안 된다. 지금 정책이 이미 막는 요청은 세지 않는다. */
    @Test
    void requestsThatStillPassAfterTheChangeAreCounted() {
        assertThat(block(
                        Set.of("941100"),
                        passed("942100", "942190"),
                        passed("942100"),
                        passed(),
                        passed("941100", "942100"),
                        stopped("941100")))
                .isEqualTo(new Plan.Change(new RuleActionChange(Action.BLOCK, Set.of("942190")), Set.of("942100"), 2));
    }

    /** 요청마다 돌면서 변수를 세는 제어 규칙 같은 것. 차단으로 바꾸면 정상 요청이 막힌다. */
    @Test
    void rulesThatMustNotBeChangedAreIgnored() {
        assertThat(block(NOTHING, passed("980170", "942270")))
                .isEqualTo(change(Action.BLOCK, Set.of("942270"), NOTHING));
        assertThat(block(NOTHING, passed("980170"))).isEqualTo(new Plan.NoChange("사건의 요청에 걸린 탐지 규칙이 없음"));
        assertThat(block(NOTHING, passed())).isEqualTo(new Plan.NoChange("사건의 요청에 걸린 탐지 규칙이 없음"));
    }

    /** 막힌 요청의 기록에는 규칙이 다 남지 않는다. 413처럼 막은 규칙을 모르는 기록도 마찬가지다. */
    @Test
    void recordsOfStoppedRequestsAreNotUsed() {
        assertThat(block(NOTHING, stopped("941100", "941110"), stopped(null, "941120"), passed("942270")))
                .isEqualTo(change(Action.BLOCK, Set.of("942270"), NOTHING));
        assertThat(block(NOTHING, stopped("941100"))).isEqualTo(new Plan.NoChange("WAF를 통과한 요청의 기록이 사건에 없음"));
        assertThat(block(NOTHING)).isEqualTo(new Plan.NoChange("WAF를 통과한 요청의 기록이 사건에 없음"));
    }

    @Test
    void requestsThatTheCurrentPolicyStopsNeedNoMoreRules() {
        Set<String> blocked = Set.of("942190");

        assertThat(block(blocked, passed("942190", "942270")))
                .isEqualTo(new Plan.NoChange("지금 정책에 사건의 요청을 막는 규칙이 이미 있음"));
        assertThat(block(blocked, passed("942190", "942270"), passed("941100")))
                .isEqualTo(change(Action.BLOCK, Set.of("941100"), NOTHING));
    }

    // ---- 차단 → 관측

    @Test
    void blockingRulesThatNormalRequestsHitGoBackToCount() {
        Set<String> blocked = Set.of("911100", "941100", "942100");

        assertThat(count(blocked, stopped("942100", "911100", "930120")))
                .isEqualTo(change(Action.COUNT, Set.of("911100", "942100"), NOTHING));
        assertThat(count(blocked, stopped("942100"), passed("911100", "941100")))
                .isEqualTo(change(Action.COUNT, Set.of("942100"), NOTHING));
    }

    /** 모델이 공격을 오탐이라고 해도 그 공격을 막은 규칙은 그대로다. 일부만 내리면 요청은 계속 막히고 방어만 줄어든다. */
    @Test
    void nothingGoesBackToCountWhenOneRuleHasNoRecordOfNormalRequests() {
        Set<String> blocked = Set.of("942100", "942270");
        Plan refused = new Plan.NoChange("막은 규칙 가운데 정상 요청에 걸린 기록이 없는 것이 있어 관측으로 내리지 않음");

        assertThat(count(blocked, stopped("942270"))).isEqualTo(refused);
        assertThat(count(blocked, stopped("942270", "942100"))).isEqualTo(refused);
        assertThat(count(blocked, stopped("942100", "942270"))).isEqualTo(refused);
        assertThat(count(blocked, stopped("942100"), stopped("942270"))).isEqualTo(refused);
    }

    @Test
    void nothingGoesBackToCountWithoutAStoppedRequestOrABlockingRule() {
        assertThat(count(Set.of("942100"), passed("942100")))
                .isEqualTo(new Plan.NoChange("바꿀 수 있는 규칙이 막은 요청의 기록이 사건에 없음"));
        // AWS는 통과한 요청에도 요청을 끝낸 규칙을 남긴다.
        assertThat(count(Set.of("942100"), new Request("ALLOW", "Default_Action", Set.of("942100"))))
                .isEqualTo(new Plan.NoChange("바꿀 수 있는 규칙이 막은 요청의 기록이 사건에 없음"));
        assertThat(count(Set.of("942100"), stopped(null, "942100")))
                .isEqualTo(new Plan.NoChange("바꿀 수 있는 규칙이 막은 요청의 기록이 사건에 없음"));
        // 이미지의 기본 규칙(깨진 JSON의 400)이 막았다. 함께 걸린 규칙을 내려도 요청은 그대로 막힌다.
        assertThat(count(Set.of("911100"), stopped("200002", "911100")))
                .isEqualTo(new Plan.NoChange("바꿀 수 있는 규칙이 막은 요청의 기록이 사건에 없음"));
        assertThat(count(Set.of("941100"), stopped("942100")))
                .isEqualTo(new Plan.NoChange("사건의 요청에 걸린 규칙 가운데 지금 차단인 것이 없음"));
    }

    /** 정상 요청에도 걸리는 규칙이지만 공격 하나를 혼자 막고 있다. 함께 걸린 규칙이 관측이면 막는 것은 여전히 그 규칙뿐이다. */
    @Test
    void ruleThatAloneStopsAnAttackIsNotLowered() {
        Plan refused = new Plan.NoChange("막은 규칙만 막던 시험 공격 1건이 통과하게 되어 관측으로 내리지 않음");
        List<Set<String>> attacks = List.of(Set.of("942100", "942270"), Set.of("941100"), NOTHING);

        assertThat(count(Set.of("942100", "942270"), attacks, stopped("942100")))
                .isEqualTo(change(Action.COUNT, Set.of("942100"), NOTHING));
        assertThat(count(Set.of("942100"), attacks, stopped("942100"))).isEqualTo(refused);
    }

    /** 하나씩 보면 서로가 막아 주지만 함께 내리면 아무것도 막지 않는다. */
    @Test
    void rulesThatTogetherStopAnAttackAreNotLoweredTogether() {
        Set<String> blocked = Set.of("911100", "942100");
        List<Set<String>> attacks = List.of(blocked);

        assertThat(count(blocked, attacks, stopped("942100")))
                .isEqualTo(change(Action.COUNT, Set.of("942100"), NOTHING));
        assertThat(count(blocked, attacks, stopped("942100", "911100")))
                .isEqualTo(new Plan.NoChange("막은 규칙만 막던 시험 공격 1건이 통과하게 되어 관측으로 내리지 않음"));
    }

    // ---- 측정 기록과 대조

    /**
     * 요청 세트 v0를 보내 잰 기록과 저장소의 기준 파일로 정하면, 실험에서 차단으로 올린 규칙 24개가 그대로 나온다. 그때 막지 못한 13건에는 바꿀 규칙이 없다.
     */
    @Test
    void measuredAttacksLeadToTheRulesOfTheExperiment() throws IOException {
        Set<String> normal = normalRulesOfCoraza();
        Set<String> chosen = new TreeSet<>();
        Map<String, Integer> nothing = new TreeMap<>();
        for (JsonNode request : measuredAttacks("observe")) {
            switch (choose(Action.BLOCK, NOTHING, normal, passed(rules(request)))) {
                case Plan.Change found -> chosen.addAll(found.change().ruleIds());
                case Plan.NoChange none -> nothing.merge(none.reason(), 1, Integer::sum);
            }
        }

        assertThat(chosen).hasSize(24).isEqualTo(rulesBlockedInTheExperiment());
        assertThat(nothing).isEqualTo(Map.of("걸린 규칙이 모두 정상 요청에도 걸려 차단하지 않음", 10, "사건의 요청에 걸린 탐지 규칙이 없음", 3));
    }

    @Test
    void measuredAttacksNeverLowerTheRulesThatStoppedThem() throws IOException {
        Set<String> normal = normalRulesOfCoraza();
        Set<String> blocked = rulesBlockedInTheExperiment();
        List<JsonNode> stopped = measuredAttacks("block").stream()
                .filter(request -> request.get("blocked").asBoolean())
                .toList();

        assertThat(stopped).hasSize(35).allSatisfy(request -> {
            // 측정 기록에는 어느 규칙이 막았는지 없다. 걸린 규칙을 모두 보므로 어느 것이라고 해도 결과는 같다.
            String[] rules = rules(request);
            assertThat(choose(Action.COUNT, blocked, normal, stopped(rules[0], rules)))
                    .isEqualTo(new Plan.NoChange("막은 규칙 가운데 정상 요청에 걸린 기록이 없는 것이 있어 관측으로 내리지 않음"));
        });
    }

    /** 정상 요청에 걸린 규칙을 하나씩 내려 본다. 측정에서 나온 규칙이 모두 차단인 정책이다. */
    @Test
    void measuredAttacksDecideWhichRulesOfNormalRequestsCanBeLowered() throws IOException {
        assertThat(loweredOneByOne("coraza-crs-normal-request-rules.json"))
                .isEqualTo(Map.of("911100", 2, "930120", 0, "932160", 0, "942100", 6));
        assertThat(loweredOneByOne("aws-managed-normal-request-rules.json"))
                .isEqualTo(Map.of("UNIXShellCommandsVariables_BODY", 3, "UNIXShellCommandsVariables_QUERYSTRING", 5));
    }

    /** @return 규칙마다 풀려나는 공격 수. 내릴 수 있으면 0 */
    private static Map<String, Integer> loweredOneByOne(String file) throws IOException {
        Set<String> normal = normalRules(file);
        List<Set<String>> attacks = attackRules(file);
        Set<String> blocked = new TreeSet<>(normal);
        attacks.forEach(blocked::addAll);
        Map<String, Integer> released = new TreeMap<>();
        for (String rule : normal) {
            Plan plan = RulePlanner.choose(Action.COUNT, List.of(stopped(rule)), blocked, normal, attacks, any -> true);
            released.put(
                    rule,
                    switch (plan) {
                        case Plan.Change found -> {
                            assertThat(found.change().ruleIds()).containsExactly(rule);
                            yield 0;
                        }
                        case Plan.NoChange none ->
                            Integer.parseInt(none.reason().replaceAll("\\D", ""));
                    });
        }
        return released;
    }

    /** 같은 요청 세트를 미니 스택의 AWS WAF에 보내 잰 기록. 로그가 남지 않은 요청 3건은 규칙 목록이 없어 뺀다. */
    @Test
    void measuredAwsRequestsLeadToRulesThatNormalRequestsDoNotHit() throws IOException {
        Set<String> normal = normalRules("aws-managed-normal-request-rules.json");
        Map<String, Integer> attacks = new TreeMap<>();
        Map<String, Integer> others = new TreeMap<>();
        for (JsonNode request : measured("probe-aws-waf-request-set", "observe")) {
            if (request.has("rules")) {
                Plan plan = RulePlanner.choose(
                        Action.BLOCK, List.of(passed(rules(request))), NOTHING, normal, List.of(), rule -> true);
                String outcome = plan instanceof Plan.NoChange none ? none.reason() : "바꿀 규칙이 있음";
                (request.get("label").asString().equals("attack") ? attacks : others).merge(outcome, 1, Integer::sum);
            }
        }

        assertThat(attacks)
                .isEqualTo(Map.of(
                        "바꿀 규칙이 있음", 31,
                        "걸린 규칙이 모두 정상 요청에도 걸려 차단하지 않음", 8,
                        "걸린 규칙이 정상 요청에도 걸리거나 요청의 형태만 보는 것이라 차단하지 않음", 1,
                        "사건의 요청에 걸린 탐지 규칙이 없음", 5));
        assertThat(others).isEqualTo(Map.of("걸린 규칙이 모두 정상 요청에도 걸려 차단하지 않음", 3, "사건의 요청에 걸린 탐지 규칙이 없음", 191));
    }

    private static Set<String> normalRulesOfCoraza() throws IOException {
        return normalRules("coraza-crs-normal-request-rules.json");
    }

    private static Set<String> normalRules(String file) throws IOException {
        return Set.copyOf(JSON.readTree(Files.readString(Path.of("../../policies/" + file)))
                .get("rules")
                .propertyNames());
    }

    private static List<Set<String>> attackRules(String file) throws IOException {
        return JSON.readTree(Files.readString(Path.of("../../policies/" + file)))
                .get("attacks")
                .valueStream()
                .map(attack -> attack.valueStream().map(JsonNode::asString).collect(Collectors.toSet()))
                .toList();
    }

    private static Set<String> rulesBlockedInTheExperiment() throws IOException {
        Set<String> rules = new TreeSet<>();
        JSON.readTree(Files.readString(Path.of("../../experiments/probe-coraza-policy-reload/results/summary.json")))
                .get("policy")
                .get("promotedRules")
                .forEach(rule -> rules.add(rule.asString()));
        return rules;
    }

    private static List<JsonNode> measuredAttacks(String run) throws IOException {
        return measured("probe-coraza-policy-reload", run).stream()
                .filter(request -> request.get("label").asString().equals("attack"))
                .toList();
    }

    private static List<JsonNode> measured(String experiment, String run) throws IOException {
        List<JsonNode> requests = new ArrayList<>();
        for (String line : Files.readAllLines(Path.of("../../experiments/" + experiment + "/results/requests.jsonl"))) {
            JsonNode request = JSON.readTree(line);
            if (request.get("run").asString().equals(run)) {
                requests.add(request);
            }
        }
        return requests;
    }

    private static String[] rules(JsonNode request) {
        return request.get("rules").valueStream().map(JsonNode::asString).toArray(String[]::new);
    }

    // ---- 도우미

    private static Request passed(String... matched) {
        return new Request("ALLOW", null, Set.of(matched));
    }

    private static Request stopped(String terminating, String... matched) {
        return new Request("BLOCK", terminating, Set.of(matched));
    }

    private static Plan block(Set<String> blocked, Request... requests) {
        return choose(Action.BLOCK, blocked, NORMAL, requests);
    }

    private static Plan count(Set<String> blocked, Request... requests) {
        return choose(Action.COUNT, blocked, NORMAL, requests);
    }

    private static Plan count(Set<String> blocked, List<Set<String>> attacks, Request... requests) {
        return RulePlanner.choose(Action.COUNT, List.of(requests), blocked, NORMAL, attacks, rule -> true);
    }

    private static Plan choose(Action action, Set<String> blocked, Set<String> normal, Request... requests) {
        return RulePlanner.choose(
                action,
                Stream.of(requests).toList(),
                blocked,
                normal,
                List.of(),
                rule -> !rule.startsWith("980") && !rule.startsWith("200"));
    }

    private static Plan change(Action action, Set<String> ruleIds, Set<String> kept) {
        return new Plan.Change(new RuleActionChange(action, ruleIds), kept, 0);
    }
}
