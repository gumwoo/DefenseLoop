package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.evidence.WafRuleKind;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.RuleActionChange;
import io.github.gumwoo.defenseloop.execution.RuleActionChange.Action;
import io.github.gumwoo.defenseloop.execution.WafAdapter;
import io.github.gumwoo.defenseloop.waflog.RequestRules;
import io.github.gumwoo.defenseloop.waflog.RequestRules.Request;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.springframework.stereotype.Component;

/**
 * 대응 템플릿이 바꿀 규칙을 사건의 WAF 로그로 정한다. 규칙은 docs/design/rule-planning.md를 따른다.
 *
 * <p>모델이 쓴 값 가운데 쓰는 것은 템플릿 ID뿐이다. 분석 결과에 적힌 규칙 번호는 보지 않는다.
 */
@Component
class RulePlanner {

    sealed interface Plan {

        /**
         * @param keptRuleIds 정상 요청에도 걸리거나 요청의 형태만 보는 것이라 차단하지 않는 규칙. 관측으로 내릴 때는 없다
         * @param uncoveredRequests 규칙을 바꿔도 계속 통과하는 사건의 요청 수. 관측으로 내릴 때는 0이다
         */
        record Change(RuleActionChange change, Set<String> keptRuleIds, int uncoveredRequests) implements Plan {}

        /** 이 템플릿으로 바꿀 것이 없다. 사람에게 넘긴다. */
        record NoChange(String reason) implements Plan {}
    }

    static final Map<String, Action> ACTION_OF_TEMPLATE =
            Map.of("waf-rule-block-v1", Action.BLOCK, "waf-rule-count-v1", Action.COUNT);

    private final IncidentEvidence evidence;
    private final RequestRules requestRules;
    private final NormalRequestRules normalRequestRules;
    private final int maxRuleChanges;

    RulePlanner(
            IncidentEvidence evidence,
            RequestRules requestRules,
            NormalRequestRules normalRequestRules,
            ResponseConfiguration.Properties properties) {
        this.evidence = evidence;
        this.requestRules = requestRules;
        this.normalRequestRules = normalRequestRules;
        this.maxRuleChanges = properties.maxRuleChanges();
    }

    /** @param policy 지금 정책. 바꿀 규칙은 이 정책을 기준으로 정한다 */
    Plan plan(UUID incidentId, String templateId, WafAdapter waf, PolicySnapshot policy) {
        Action action = ACTION_OF_TEMPLATE.get(templateId);
        if (action == null) {
            return new Plan.NoChange("이 템플릿으로 바꿀 규칙을 정하는 방법이 없음");
        }
        Optional<Set<String>> blocked = waf.blockedRules(policy);
        if (blocked.isEmpty()) {
            return new Plan.NoChange("실행기가 쓰지 않은 내용이 정책에 있어 바꿀 규칙을 정하지 않음");
        }
        Plan plan = choose(
                action,
                requestRules.of(evidence.wafEventIdsOf(incidentId)),
                blocked.get(),
                normalRequestRules.of(waf.assetId()),
                normalRequestRules.ofAttacks(waf.assetId()),
                ruleId -> waf.canChange(policy, ruleId));
        int count = plan instanceof Plan.Change found ? found.change().ruleIds().size() : 0;
        return count <= maxRuleChanges
                ? plan
                : new Plan.NoChange("한 번에 바꿀 수 있는 규칙은 " + maxRuleChanges + "개까지인데 " + count + "개를 바꿔야 함");
    }

    /** 정한 뒤 정상 요청에 걸린 규칙 목록이 바뀌었어도(배포할 때 바뀐다) 바꿔도 되는 규칙인지. */
    boolean stillAllowed(PolicyRecords.PlannedChange planned) {
        Set<String> normal = normalRequestRules.of(planned.assetId());
        Set<String> ruleIds = planned.change().ruleIds();
        return switch (planned.change().action()) {
            case BLOCK -> Collections.disjoint(ruleIds, normal);
            case COUNT -> normal.containsAll(ruleIds);
        };
    }

    /**
     * @param requests 사건의 요청
     * @param blocked 지금 차단인 규칙
     * @param normal 정상 요청에 걸린 적이 있는 규칙
     * @param attacks 시험 공격마다 걸린 규칙
     */
    static Plan choose(
            Action action,
            List<Request> requests,
            Set<String> blocked,
            Set<String> normal,
            List<Set<String>> attacks,
            Predicate<String> canChange) {
        return switch (action) {
            case BLOCK -> block(requests, blocked, normal, canChange);
            case COUNT -> count(requests, blocked, normal, attacks, canChange);
        };
    }

    /**
     * 통과한 요청의 기록만 쓴다. 막힌 요청의 기록에는 처음 막은 규칙까지만 남지만, 통과한 요청의 기록에는 정책과 상관없이 걸린 규칙이 모두 남는다.
     */
    private static Plan block(
            List<Request> requests, Set<String> blocked, Set<String> normal, Predicate<String> canChange) {
        List<Request> passed = withAction(requests, "ALLOW");
        if (passed.isEmpty()) {
            return new Plan.NoChange("WAF를 통과한 요청의 기록이 사건에 없음");
        }
        // 로그가 남은 뒤 다른 대응이 적용돼 이제는 막히는 요청이 있을 수 있다.
        List<Request> stillPassing = passed.stream()
                .filter(request -> Collections.disjoint(request.matchedRuleIds(), blocked))
                .toList();
        if (stillPassing.isEmpty()) {
            return new Plan.NoChange("지금 정책에 사건의 요청을 막는 규칙이 이미 있음");
        }
        Set<String> matched = stillPassing.stream()
                .flatMap(request -> request.matchedRuleIds().stream())
                .filter(canChange)
                .collect(Collectors.toCollection(HashSet::new));
        if (matched.isEmpty()) {
            return new Plan.NoChange("사건의 요청에 걸린 탐지 규칙이 없음");
        }
        // 큰 본문처럼 정상 요청도 가질 수 있는 형태를 보는 규칙은, 재 본 정상 요청에 걸린 적이 없어도 차단하지 않는다.
        Set<String> kept = matched.stream()
                .filter(ruleId -> normal.contains(ruleId) || WafRuleKind.of(ruleId) == WafRuleKind.POLICY)
                .collect(Collectors.toSet());
        matched.removeAll(kept);
        if (matched.isEmpty()) {
            return new Plan.NoChange(
                    normal.containsAll(kept)
                            ? "걸린 규칙이 모두 정상 요청에도 걸려 차단하지 않음"
                            : "걸린 규칙이 정상 요청에도 걸리거나 요청의 형태만 보는 것이라 차단하지 않음");
        }
        long uncovered = stillPassing.stream()
                .filter(request -> Collections.disjoint(request.matchedRuleIds(), matched))
                .count();
        return new Plan.Change(new RuleActionChange(Action.BLOCK, matched), kept, Math.toIntExact(uncovered));
    }

    /**
     * 지금 차단인 규칙이 모두 정상 요청에 걸린 적이 있을 때만 관측으로 내린다. 오탐이라는 것은 모델의 판단일 뿐이라, 이 조건이 없으면 공격을 막은 규칙을 내리게 될 수
     * 있다. 일부만 내리면 요청은 나머지 규칙에 그대로 막히고 방어만 줄어든다. 그 규칙들만 막던 시험 공격이 있어도 내리지 않는다.
     */
    private static Plan count(
            List<Request> requests,
            Set<String> blocked,
            Set<String> normal,
            List<Set<String>> attacks,
            Predicate<String> canChange) {
        // 본문 한도(막은 규칙이 없다)나 이미지의 기본 규칙이 막은 요청은 규칙을 내려도 통과하지 않는다.
        List<Request> stopped = withAction(requests, "BLOCK").stream()
                .filter(request -> request.terminatingRuleId() != null && canChange.test(request.terminatingRuleId()))
                .toList();
        if (stopped.isEmpty()) {
            return new Plan.NoChange("바꿀 수 있는 규칙이 막은 요청의 기록이 사건에 없음");
        }
        Set<String> matched = stopped.stream()
                .flatMap(request ->
                        Stream.concat(Stream.of(request.terminatingRuleId()), request.matchedRuleIds().stream()))
                .filter(blocked::contains)
                .collect(Collectors.toSet());
        if (matched.isEmpty()) {
            return new Plan.NoChange("사건의 요청에 걸린 규칙 가운데 지금 차단인 것이 없음");
        }
        if (!normal.containsAll(matched)) {
            return new Plan.NoChange("막은 규칙 가운데 정상 요청에 걸린 기록이 없는 것이 있어 관측으로 내리지 않음");
        }
        // 정상 요청에 걸리는 규칙이라도, 그 규칙만 막던 공격이 있으면 내리는 순간 통과한다. 정상 요청을 풀지 공격을 막을지는 사람이 정한다.
        Set<String> stillBlocked = new HashSet<>(blocked);
        stillBlocked.removeAll(matched);
        long released = attacks.stream()
                .filter(attack -> !Collections.disjoint(attack, matched))
                .filter(attack -> Collections.disjoint(attack, stillBlocked))
                .count();
        if (released > 0) {
            return new Plan.NoChange("막은 규칙만 막던 시험 공격 " + released + "건이 통과하게 되어 관측으로 내리지 않음");
        }
        return new Plan.Change(new RuleActionChange(Action.COUNT, matched), Set.of(), 0);
    }

    private static List<Request> withAction(List<Request> requests, String action) {
        return requests.stream()
                .filter(request -> request.action().equals(action))
                .toList();
    }
}
