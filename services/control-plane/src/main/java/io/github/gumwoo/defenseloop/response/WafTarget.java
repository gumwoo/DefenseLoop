package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.execution.ChangeResult;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.Preview;
import io.github.gumwoo.defenseloop.execution.Propagation;
import io.github.gumwoo.defenseloop.execution.WafAdapter;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.response.PolicyRecords.PlannedChange;
import io.github.gumwoo.defenseloop.response.PolicyRecords.Revision;
import io.github.gumwoo.defenseloop.response.PolicyRecords.SinceWrite;
import io.github.gumwoo.defenseloop.response.ResponseWorker.Progress;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/** WAF 규칙의 동작을 바꾸는 대응. 바꾸기 전후에 요청 세트를 보내고 WAF 로그로 견준다. 규칙은 docs/design/response-worker.md를 따른다. */
@Component
class WafTarget implements ResponseTarget {

    private static final Logger log = LoggerFactory.getLogger(WafTarget.class);
    private static final String KEPT = ". 바꾼 정책은 그대로 둠";

    private final ResponsePlans plans;
    private final PolicyRecords policies;
    private final RulePlanner planner;
    private final Replays replays;
    private final Map<String, WafAdapter> wafByAsset;
    private final ResponseConfiguration.Properties properties;

    WafTarget(
            ResponsePlans plans,
            PolicyRecords policies,
            RulePlanner planner,
            Replays replays,
            List<WafAdapter> wafs,
            ResponseConfiguration.Properties properties) {
        this.plans = plans;
        this.policies = policies;
        this.planner = planner;
        this.replays = replays;
        this.wafByAsset = wafs.stream().collect(Collectors.toMap(WafAdapter::assetId, Function.identity()));
        this.properties = properties;
    }

    @Override
    public String jobPrefix() {
        return "";
    }

    @Override
    public String policyName() {
        return "WAF 정책";
    }

    @Override
    public boolean isConfigured() {
        return !wafByAsset.isEmpty();
    }

    @Override
    public boolean handles(String assetId) {
        return wafByAsset.containsKey(assetId);
    }

    @Override
    public Planned plan(UUID incidentId, UUID planId, String assetId) {
        WafAdapter waf = wafByAsset.get(assetId);
        PolicySnapshot policy;
        try {
            policy = waf.read();
        } catch (RuntimeException e) {
            log.warn("WAF 정책을 읽지 못했다. 사건 {}", incidentId, e);
            return new Planned.Nothing("WAF 정책을 읽지 못해 바꿀 규칙을 정하지 못함");
        }
        return switch (planner.plan(incidentId, plans.templateIdOf(planId), waf, policy)) {
            case RulePlanner.Plan.NoChange nothing -> new Planned.Nothing(nothing.reason());
            case RulePlanner.Plan.Change found -> {
                String uncovered =
                        found.uncoveredRequests() == 0 ? "" : ". 사건의 요청 " + found.uncoveredRequests() + "건은 바꿔도 계속 통과함";
                yield new Planned.Ready(
                        () -> policies.addChange(planId, assetId, found, policy.sha256()),
                        "바꿀 규칙 " + found.change().ruleIds().size() + "개를 정함" + uncovered);
            }
        };
    }

    @Override
    public Optional<Change> changeOf(UUID planId) {
        return policies.changeOf(planId).map(planned -> new RuleChange(wafByAsset.get(planned.assetId()), planned));
    }

    private final class RuleChange implements Change {

        private final WafAdapter waf;
        private final PlannedChange planned;

        /** @param waf 정한 뒤 대상 WAF가 설정에서 빠졌으면 null. 그러면 읽거나 쓸 때 예외가 나고, 켜졌는지는 확인하지 못한 것이 된다 */
        RuleChange(WafAdapter waf, PlannedChange planned) {
            this.waf = waf;
            this.planned = planned;
        }

        @Override
        public String assetId() {
            return planned.assetId();
        }

        @Override
        public String baseSha256() {
            return planned.baseSha256();
        }

        @Override
        public Optional<String> outdated() {
            return planner.stillAllowed(planned) ? Optional.empty() : Optional.of("정상 요청에 걸린 규칙 목록이");
        }

        @Override
        public PolicySnapshot read() {
            return waf.read();
        }

        @Override
        public Preview preview(PolicySnapshot base) {
            return waf.preview(base, planned.change());
        }

        @Override
        public ChangeResult apply(PolicySnapshot base) {
            return waf.apply(base, planned.change());
        }

        @Override
        public ChangeResult rollback(PolicySnapshot applied, PolicySnapshot before) {
            return waf.rollback(applied, before);
        }

        /** 정책이 켜지지 않아 재검증까지 가지 못했으면, 켜지지 않은 원인을 사람이 봐야 한다. */
        @Override
        public Optional<String> unfinishedAfterRollback(Progress progress) {
            return progress.retestId() == null ? Optional.of("원인 확인 필요") : Optional.empty();
        }

        /** 앞서 되돌린 정책이 아직 켜지지 않았을 수 있다. WAF가 지금 정책으로 검사하는 것을 확인한 뒤에 잰다. */
        @Override
        public Step measureBaseline(Revision before, Progress progress, Runnable requireHeld) {
            return switch (verify(before)) {
                case ACTIVE ->
                    new Step.Next(progress.withBaseline(replays.send(progress.beforeId(), waf, requireHeld)));
                case CHANGED -> new Step.PlanAgain("WAF 정책이");
                case PENDING ->
                    before.age().compareTo(properties.maxPropagationWait()) < 0
                            ? new Step.Again()
                            : new Step.HandOver("WAF가 지금 정책으로 검사하는 것을 확인하지 못해 적용하지 않음");
            };
        }

        /** 요청 세트는 다시 보내지 않고 늦게 오는 로그만 기다린다. 기준이 없으면 나빠졌는지 알 수 없다. 그래서 다 재지 못하면 정책을 바꾸지 않는다. */
        @Override
        public Optional<Step> awaitBaseline(Progress progress) {
            Replays.Result baseline = replays.result(progress.baselineId(), waf.assetId());
            if (baseline.complete()) {
                return Optional.empty();
            }
            return Optional.of(
                    baseline.age().compareTo(properties.maxLogWait()) < 0
                            ? new Step.Again()
                            : new Step.HandOver(
                                    "요청 " + baseline.missing() + "건의 WAF 로그를 찾지 못해 재검증 기준을 재지 못함. 적용하지 않음"));
        }

        /** 정책이 켜져 있을 때만 요청 세트를 보낸다. */
        @Override
        public Step confirm(Revision applied, Progress progress, Runnable requireHeld) {
            return switch (verify(applied)) {
                case ACTIVE -> {
                    // 요청 세트를 보내는 시간이 들어가지 않게 먼저 잰다.
                    SinceWrite sinceWrite = policies.sinceApplied(progress.planId(), progress.appliedId());
                    yield new Step.Active(
                            progress.withRetest(replays.send(progress.appliedId(), waf, requireHeld)), sinceWrite);
                }
                case CHANGED -> new Step.HandOver("켜지기를 기다리는 동안 다른 쪽이 WAF 정책을 바꿈");
                case PENDING ->
                    applied.age().compareTo(properties.maxPropagationWait()) < 0
                            ? new Step.Again()
                            : new Step.RollBack("바꾼 정책이 켜진 것을 최대 대기 시간 안에 확인하지 못함");
            };
        }

        @Override
        public Step reverify(Revision applied, Progress progress) {
            Replays.Result retest = replays.result(progress.retestId(), applied.assetId());
            Reverification.Verdict verdict =
                    Reverification.judge(planned.change(), replays.outcomes(progress.baselineId()), retest.outcomes());
            // 보내는 동안 다른 쪽이 정책을 바꿨으면 이 결과는 우리가 쓴 정책의 것이 아니다.
            Propagation propagation = verify(applied);
            if (propagation == Propagation.CHANGED) {
                return new Step.HandOver("재검증하는 동안 다른 쪽이 WAF 정책을 바꿈");
            }
            if (!replays.sameRequests(progress.baselineId(), progress.retestId())) {
                return new Step.HandOver("기준을 잰 뒤 요청 세트가 바뀌어 전후를 견줄 수 없음" + KEPT);
            }
            return switch (verdict.decision()) {
                case ROLL_BACK -> new Step.RollBack(verdict.reason());
                case INCOMPLETE -> waitForLogs(retest, verdict.reason());
                case NEEDS_PERSON, PASSED -> {
                    if (propagation == Propagation.PENDING) {
                        yield waitForLogs(retest, "재검증한 뒤 WAF가 바꾼 정책으로 검사하는 것을 확인하지 못함");
                    }
                    yield verdict.decision() == Reverification.Decision.PASSED
                            ? new Step.Resolved(verdict.reason())
                            : new Step.HandOver(verdict.reason() + KEPT);
                }
            };
        }

        /** @param reason 기다려도 되는 시간이 지났을 때 사람에게 넘기는 이유 */
        private Step waitForLogs(Replays.Result retest, String reason) {
            return retest.age().compareTo(properties.maxLogWait()) < 0
                    ? new Step.Again()
                    : new Step.HandOver(reason + KEPT);
        }

        private Propagation verify(Revision revision) {
            try {
                return waf.verify(revision.policy());
            } catch (RuntimeException e) {
                // WAF가 정책을 다시 읽는 순간에는 요청이 끊길 수 있다. 최대 대기 시간이 끝을 정한다.
                log.warn("WAF에 정책이 켜졌는지 확인하지 못했다. 다시 확인한다.", e);
                return Propagation.PENDING;
            }
        }
    }
}
