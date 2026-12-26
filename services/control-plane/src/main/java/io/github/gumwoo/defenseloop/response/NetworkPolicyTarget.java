package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Result;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRuns;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRuns.Allowed;
import io.github.gumwoo.defenseloop.execution.ChangeResult;
import io.github.gumwoo.defenseloop.execution.IngressChange;
import io.github.gumwoo.defenseloop.execution.NetworkPolicyAdapter;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.Preview;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.response.PolicyRecords.PlannedIngress;
import io.github.gumwoo.defenseloop.response.PolicyRecords.Revision;
import io.github.gumwoo.defenseloop.response.ResponseWorker.Progress;
import io.github.gumwoo.defenseloop.response.Reverification.Decision;
import io.github.gumwoo.defenseloop.response.Reverification.Verdict;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.Assert;

/**
 * 위반이 나온 목적지의 들어오는 네트워크 정책을, 매트릭스가 허용한 출발지만 남게 고치는 대응. 바꾸기 전후에 매트릭스 전체를 시험해 견준다. 규칙은
 * docs/design/network-policy-response.md를 따른다.
 */
@Component
class NetworkPolicyTarget implements ResponseTarget {

    static final String JOB_PREFIX = "NETWORK_";
    static final String TEMPLATE = "network-policy-restore-v1";

    private static final Logger log = LoggerFactory.getLogger(NetworkPolicyTarget.class);
    private static final String KEPT = ". 바꾼 정책은 그대로 둠";

    private final ResponsePlans plans;
    private final PolicyRecords policies;
    private final NetworkPolicyAdapter adapter;
    private final ConnectivityRuns connectivity;
    private final JdbcClient jdbc;
    private final TransactionTemplate transaction;
    private final ResponseConfiguration.Properties properties;

    NetworkPolicyTarget(
            ResponsePlans plans,
            PolicyRecords policies,
            Optional<NetworkPolicyAdapter> adapter,
            Optional<ConnectivityRuns> connectivity,
            JdbcClient jdbc,
            TransactionTemplate transaction,
            ResponseConfiguration.Properties properties) {
        // 다른 네임스페이스를 시험하면 고친 정책과 상관없는 결과로 판정하게 된다.
        Assert.state(
                adapter.isEmpty()
                        || connectivity
                                .map(ConnectivityRuns::assetId)
                                .equals(adapter.map(NetworkPolicyAdapter::assetId)),
                "defenseloop.connectivity.asset-id must be the same as defenseloop.network-policy.asset-id");
        this.plans = plans;
        this.policies = policies;
        this.adapter = adapter.orElse(null);
        this.connectivity = connectivity.orElse(null);
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.properties = properties;
    }

    @Override
    public String jobPrefix() {
        return JOB_PREFIX;
    }

    @Override
    public String policyName() {
        return "네트워크 정책";
    }

    @Override
    public boolean isConfigured() {
        return adapter != null;
    }

    @Override
    public boolean handles(String assetId) {
        return adapter != null && adapter.assetId().equals(assetId);
    }

    @Override
    public Planned plan(UUID incidentId, UUID planId, String assetId) {
        if (!plans.templateIdOf(planId).equals(TEMPLATE)) {
            return new Planned.Nothing("네트워크 정책을 고치는 대응이 아님");
        }
        Optional<String> destination = destinationOf(incidentId, assetId);
        Optional<Allowed> allowed = destination
                .flatMap(connectivity::allowedTo)
                .filter(it -> !it.sources().isEmpty());
        if (allowed.isEmpty()) {
            return new Planned.Nothing("사건의 목적지로 오는 통신 가운데 허용 목록에 있는 것이 없어 바꿀 내용을 정하지 못함");
        }
        IngressChange change = new IngressChange(
                destination.get(), allowed.get().port(), allowed.get().sources());
        PolicySnapshot base;
        Optional<String> obstacle;
        try {
            base = adapter.read(change.policy());
            // 승인받은 뒤에야 API 서버가 거절하는 일이 없게, 저장하지 않고 한 번 적용해 본다.
            obstacle = switch (adapter.preview(base, change)) {
                case Preview.Target target -> adapter.tryOut(base, change);
                case Preview.NotApplicable no -> Optional.of(no.reason());
            };
        } catch (RuntimeException e) {
            log.warn("네트워크 정책을 읽거나 적용해 보지 못했다. 사건 {}", incidentId, e);
            return new Planned.Nothing("네트워크 정책을 읽거나 적용해 보지 못해 바꿀 내용을 정하지 못함");
        }
        if (obstacle.isPresent()) {
            return new Planned.Nothing("바꿀 내용을 정하지 못함(" + change.policy() + "): " + obstacle.get());
        }
        List<String> before = adapter.sources(base);
        PlannedIngress planned = new PlannedIngress(assetId, change, base.sha256(), connectivity.matrixSha256());
        return new Planned.Ready(
                () -> policies.addIngressChange(planId, planned, before),
                "%s에 출발지 %s만 남기기로 함"
                        .formatted(
                                change.policy(),
                                change.sources().stream().sorted().collect(Collectors.joining(", "))));
    }

    /** 사건은 목적지마다 하나다. 모델이나 근거의 값이 아니라 탐지가 적어 둔 것을 쓴다. */
    private Optional<String> destinationOf(UUID incidentId, String assetId) {
        return jdbc.sql("SELECT destination FROM network_incident WHERE incident_id = :id AND asset_id = :assetId")
                .param("id", incidentId)
                .param("assetId", assetId)
                .query(String.class)
                .optional();
    }

    /** 설정이 다른 네임스페이스로 바뀌었으면 없는 것으로 본다. 그 정책을 읽거나 시험할 수 없다. */
    @Override
    public Optional<Change> changeOf(UUID planId) {
        return policies.ingressChangeOf(planId)
                .filter(planned -> handles(planned.assetId()))
                .map(PolicyChange::new);
    }

    private final class PolicyChange implements Change {

        private final PlannedIngress planned;
        private final IngressChange change;

        PolicyChange(PlannedIngress planned) {
            this.planned = planned;
            this.change = planned.change();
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
            return connectivity.matrixSha256().equals(planned.matrixSha256())
                    ? Optional.empty()
                    : Optional.of("허용 목록이");
        }

        @Override
        public PolicySnapshot read() {
            return adapter.read(change.policy());
        }

        @Override
        public Preview preview(PolicySnapshot base) {
            return adapter.preview(base, change);
        }

        @Override
        public ChangeResult apply(PolicySnapshot base) {
            return adapter.apply(base, change);
        }

        @Override
        public ChangeResult rollback(PolicySnapshot applied, PolicySnapshot before) {
            return adapter.rollback(applied, before);
        }

        /** 되돌리는 것은 필수 통신이 끊겼을 때뿐이다. 되돌린 정책은 고치기 전처럼 느슨하다. 되돌린 뒤에는 시험하지 않으므로 열렸다고 단정하지 않는다. */
        @Override
        public Optional<String> unfinishedAfterRollback(Progress progress) {
            return Optional.of("필수 통신이 끊긴 원인 확인 필요. 허용되지 않은 통신이 열려 있을 수 있음");
        }

        /** 이 목적지의 필수 통신이 전에 열려 있었는지 모르면, 바꾼 뒤 끊겨도 알 수 없다. */
        @Override
        public Step measureBaseline(Revision before, Progress progress, Runnable requireHeld) {
            ConnectivityRun baseline = test(progress.beforeId());
            String unknown = NetworkReverification.names(
                    NetworkReverification.checksTo(change.destination(), baseline),
                    it -> it.result() == Result.UNKNOWN);
            return unknown.isEmpty()
                    ? new Step.Next(progress.withBaseline(baseline.id()))
                    : againUntil(
                            properties.maxPropagationWait(),
                            before,
                            "결과를 알 수 없는 통신이 있어 재검증 기준을 재지 못함(" + unknown + "). 적용하지 않음");
        }

        /** 기준은 잴 때 다 모인다. */
        @Override
        public Optional<Step> awaitBaseline(Progress progress) {
            return Optional.empty();
        }

        /**
         * 네트워크 정책이 켜졌는지 알려 주는 API가 없어 연결해 보고 안다. 열려 있던 통신이 막혀야 켜진 것을 본 것이다.
         *
         * <p>끝내 켜진 것을 보지 못해도 바로 되돌리지 않는다. 되돌리면 위반이 그대로 열려 있게 된다. 재검증과 같은 기준으로 판정한다.
         */
        @Override
        public Step confirm(Revision applied, Progress progress, Runnable requireHeld) {
            if (applied.age().compareTo(properties.maxPropagationWait()) >= 0) {
                return reverify(applied, progress);
            }
            Optional<PolicySnapshot> current = readOrUnknown();
            if (isChanged(current, applied)) {
                return new Step.HandOver("켜지기를 기다리는 동안 다른 쪽이 네트워크 정책을 바꿈");
            }
            ConnectivityRun baseline = connectivity.find(progress.baselineId());
            ConnectivityRun run = run();
            boolean stopped = NetworkReverification.checksTo(change.destination(), run).stream()
                    .filter(it -> !it.allowed())
                    .allMatch(it -> it.result() == Result.BLOCKED);
            if (current.isPresent() && stopped) {
                return NetworkReverification.closed(change.destination(), baseline, run)
                        ? new Step.Active(progress, policies.sinceApplied(progress.planId(), progress.appliedId()))
                        : new Step.Next(progress);
            }
            // 필수 통신이 끊겼으면 막을 것이 다 막히기를 기다리지 않는다. 기다리는 동안 끊어 두게 된다.
            boolean cut = NetworkReverification.judge(change.destination(), baseline, run)
                            .decision()
                    == Decision.ROLL_BACK;
            return cut ? new Step.Next(progress) : new Step.Again();
        }

        @Override
        public Step reverify(Revision applied, Progress progress) {
            ConnectivityRun baseline = connectivity.find(progress.baselineId());
            ConnectivityRun retest = test(progress.appliedId());
            // 시험하는 동안 다른 쪽이 정책을 바꿨으면 이 결과는 우리가 쓴 정책의 것이 아니다.
            Optional<PolicySnapshot> current = readOrUnknown();
            if (isChanged(current, applied)) {
                return new Step.HandOver("재검증하는 동안 다른 쪽이 네트워크 정책을 바꿈");
            }
            if (!baseline.matrixSha256().equals(retest.matrixSha256())) {
                return new Step.HandOver("기준을 잰 뒤 허용 목록이 바뀌어 전후를 견줄 수 없음" + KEPT);
            }
            Verdict verdict = NetworkReverification.judge(change.destination(), baseline, retest);
            return switch (verdict.decision()) {
                case ROLL_BACK -> new Step.RollBack(verdict.reason());
                case INCOMPLETE -> againUntil(properties.maxRetestWait(), applied, verdict.reason() + KEPT);
                case NEEDS_PERSON, PASSED -> {
                    if (current.isEmpty()) {
                        yield againUntil(properties.maxRetestWait(), applied, "재검증한 뒤 네트워크 정책이 그대로인지 확인하지 못함" + KEPT);
                    }
                    yield verdict.decision() == Decision.PASSED
                            ? new Step.Resolved(verdict.reason())
                            : new Step.HandOver(verdict.reason() + KEPT);
                }
            };
        }

        /** 읽지 못했으면 빈 값. API 서버가 잠깐 답하지 않은 것일 수 있다. */
        private Optional<PolicySnapshot> readOrUnknown() {
            try {
                return Optional.of(read());
            } catch (RuntimeException e) {
                log.warn("네트워크 정책이 그대로인지 확인하지 못했다. 다시 확인한다.", e);
                return Optional.empty();
            }
        }

        private static boolean isChanged(Optional<PolicySnapshot> current, Revision applied) {
            return current.isPresent()
                    && !current.get().sha256().equals(applied.policy().sha256());
        }

        /** @param reason 정책을 기록한 뒤 이 시간이 지났을 때 사람에게 넘기는 이유 */
        private Step againUntil(Duration limit, Revision since, String reason) {
            return since.age().compareTo(limit) < 0 ? new Step.Again() : new Step.HandOver(reason);
        }
    }

    /** @param policyRevisionId 시험하는 동안 켜져 있던 정책 */
    private ConnectivityRun test(UUID policyRevisionId) {
        ConnectivityRun run = run();
        transaction.executeWithoutResult(status -> connectivity.save(run, policyRevisionId));
        return run;
    }

    private ConnectivityRun run() {
        try {
            return connectivity.run();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt(); // 앱이 꺼지는 중이다. 다음 시도가 다시 시험한다.
            throw new IllegalStateException(e);
        }
    }
}
