package io.github.gumwoo.defenseloop.response;

import static io.github.gumwoo.defenseloop.incident.IncidentState.APPLYING;
import static io.github.gumwoo.defenseloop.incident.IncidentState.APPROVED;
import static io.github.gumwoo.defenseloop.incident.IncidentState.MANUAL_REQUIRED;
import static io.github.gumwoo.defenseloop.incident.IncidentState.PROPOSED;
import static io.github.gumwoo.defenseloop.incident.IncidentState.RESOLVED;
import static io.github.gumwoo.defenseloop.incident.IncidentState.ROLLED_BACK;
import static io.github.gumwoo.defenseloop.incident.IncidentState.ROLLING_BACK;
import static io.github.gumwoo.defenseloop.incident.IncidentState.VALIDATED;
import static io.github.gumwoo.defenseloop.incident.IncidentState.VERIFYING;

import io.github.gumwoo.defenseloop.audit.AuditEntry;
import io.github.gumwoo.defenseloop.audit.AuditLog;
import io.github.gumwoo.defenseloop.execution.ChangeResult;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.Propagation;
import io.github.gumwoo.defenseloop.execution.WafAdapter;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.incident.PlanApproved;
import io.github.gumwoo.defenseloop.incident.PlanProposed;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.jobs.ClaimedJob;
import io.github.gumwoo.defenseloop.jobs.JobQueue;
import io.github.gumwoo.defenseloop.response.PolicyRecords.Kind;
import io.github.gumwoo.defenseloop.response.PolicyRecords.PlannedChange;
import io.github.gumwoo.defenseloop.response.PolicyRecords.Revision;
import io.github.gumwoo.defenseloop.response.Reverification.Decision;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * 대응안이 바꿀 규칙을 정하고, 승인되면 WAF에 적용하고, 켜진 뒤 재검증하고, 나빠졌으면 되돌린다. 규칙은 docs/design/response-worker.md를 따른다.
 *
 * <p>WAF 호출은 DB 트랜잭션 밖에서 한다. 호출 결과는 작업 완료, 사건 전이, 다음 작업 등록을 묶은 트랜잭션 하나로 반영한다. 예상하지 못한 예외가 나면 작업은 RUNNING, 사건은
 * 그때 상태로 남는다. 다시 가져가는 일은 아직 없다(4단계).
 */
@Component
class ResponseWorker {

    static final String PLAN = "PLAN";
    static final String APPLY = "APPLY";
    static final String BASELINE = "BASELINE";
    static final String CHANGE = "CHANGE_POLICY";
    static final String CONFIRM = "CONFIRM_PROPAGATION";
    static final String REVERIFY = "REVERIFY";
    static final String ROLLBACK = "ROLLBACK";

    /** 정책이 WAF에 켜진 것을 확인했다는 기록. 사건 상태는 바꾸지 않는다. */
    static final String POLICY_ACTIVE = "POLICY_ACTIVE";

    private static final Logger log = LoggerFactory.getLogger(ResponseWorker.class);
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String ACTOR = "system:response";
    private static final Duration LEASE = Duration.ofMinutes(2);
    private static final int MAX_APPLY_ATTEMPTS = 2;
    private static final String NO_ADAPTER = "대상 자산을 바꿀 실행기가 없음";
    private static final String KEPT = ". 바꾼 정책은 그대로 둠";

    /** PLAN과 APPLY 작업의 payload. */
    record PlanRef(UUID planId) {}

    /**
     * APPLY 뒤에 오는 작업의 payload. 앞 작업까지 끝난 만큼만 차 있고 나머지는 null이다.
     *
     * @param beforeId 바꾸기 전 정책(policy_revision)
     * @param baselineId 바꾸기 전에 요청 세트를 보낸 것(replay)
     * @param appliedId 바꾼 정책(policy_revision)
     * @param retestId 바꾼 정책이 켜진 뒤 요청 세트를 보낸 것(replay)
     */
    record Progress(UUID planId, UUID beforeId, UUID baselineId, UUID appliedId, UUID retestId) {

        Progress withBaseline(UUID id) {
            return new Progress(planId, beforeId, id, appliedId, retestId);
        }

        Progress withApplied(UUID id) {
            return new Progress(planId, beforeId, baselineId, id, retestId);
        }

        Progress withRetest(UUID id) {
            return new Progress(planId, beforeId, baselineId, appliedId, id);
        }
    }

    private record Application(WafAdapter waf, PlannedChange planned) {}

    private final String owner = "response:" + UUID.randomUUID();
    private final JobQueue jobs;
    private final ResponsePlans plans;
    private final IncidentTransitions transitions;
    private final AuditLog audit;
    private final PolicyRecords policies;
    private final RulePlanner planner;
    private final Replays replays;
    private final Map<String, WafAdapter> wafByAsset;
    private final ResponseConfiguration.Properties properties;
    private final TransactionTemplate transaction;

    ResponseWorker(
            JobQueue jobs,
            ResponsePlans plans,
            IncidentTransitions transitions,
            AuditLog audit,
            PolicyRecords policies,
            RulePlanner planner,
            Replays replays,
            List<WafAdapter> wafs,
            ResponseConfiguration.Properties properties,
            TransactionTemplate transaction) {
        this.jobs = jobs;
        this.plans = plans;
        this.transitions = transitions;
        this.audit = audit;
        this.policies = policies;
        this.planner = planner;
        this.replays = replays;
        this.wafByAsset = wafs.stream().collect(Collectors.toMap(WafAdapter::assetId, Function.identity()));
        this.properties = properties;
        this.transaction = transaction;
    }

    /** 대응안을 저장하는 트랜잭션에서 규칙을 정하는 작업을 넣는다. */
    @EventListener
    void enqueuePlan(PlanProposed proposed) {
        enqueue(PLAN, proposed.incidentId(), proposed.planId());
    }

    /** 승인과 같은 트랜잭션에서 적용 작업을 넣는다. 그래서 승인만 되고 작업이 없는 사건은 생기지 않는다. */
    @EventListener
    void enqueueApply(PlanApproved approved) {
        enqueue(APPLY, approved.incidentId(), approved.planId());
    }

    private void enqueue(String kind, UUID incidentId, UUID planId) {
        jobs.enqueue(
                kind,
                incidentId,
                kind.toLowerCase(Locale.ROOT) + ":" + planId,
                JSON.writeValueAsString(new PlanRef(planId)));
    }

    /** WAF가 하나도 설정되지 않았으면 작업을 가져가지 않는다. 사건은 PROPOSED나 APPROVED에 머문다. */
    @Scheduled(
            initialDelayString = "${defenseloop.response.poll-interval:1s}",
            fixedDelayString = "${defenseloop.response.poll-interval:1s}")
    void poll() {
        while (!wafByAsset.isEmpty() && runNext()) {
            // 밀린 작업을 이어서 처리한다.
        }
    }

    /** @return 처리한 작업이 있으면 true */
    boolean runNext() {
        Optional<ClaimedJob> claimed =
                jobs.claim(Set.of(PLAN, APPLY, BASELINE, CHANGE, CONFIRM, REVERIFY, ROLLBACK), owner, LEASE);
        claimed.ifPresent(job -> {
            switch (job.kind()) {
                case PLAN -> plan(job);
                case APPLY -> apply(job);
                case BASELINE -> measureBaseline(job);
                case CHANGE -> changePolicy(job);
                case CONFIRM -> confirm(job);
                case REVERIFY -> reverify(job);
                case ROLLBACK -> rollback(job);
                default -> throw new IllegalStateException("unexpected job kind: " + job.kind());
            }
        });
        return claimed.isPresent();
    }

    // ---- 바꿀 규칙 정하기

    private void plan(ClaimedJob job) {
        UUID planId = planOf(job);
        Optional<WafAdapter> target = transaction.execute(status -> startPlanning(job, planId));
        if (target.isEmpty()) {
            return;
        }
        WafAdapter waf = target.get();
        Optional<PolicySnapshot> policy = readPolicy(job, waf);
        transaction.executeWithoutResult(status -> finishPlanning(job, planId, waf, policy));
    }

    private static Optional<PolicySnapshot> readPolicy(ClaimedJob job, WafAdapter waf) {
        try {
            return Optional.of(waf.read());
        } catch (RuntimeException e) {
            log.warn("WAF 정책을 읽지 못했다. 사건 {}", job.incidentId(), e);
            return Optional.empty();
        }
    }

    private Optional<WafAdapter> startPlanning(ClaimedJob job, UUID planId) {
        Optional<ResponsePlans.LockedIncident> incident = lockWaiting(job, PROPOSED, planId);
        if (incident.isEmpty()) {
            return Optional.empty();
        }
        WafAdapter waf = wafByAsset.get(incident.get().targetAssetId());
        if (waf == null) {
            succeed(job);
            move(job, PROPOSED, MANUAL_REQUIRED, NO_ADAPTER);
        }
        return Optional.ofNullable(waf);
    }

    private void finishPlanning(ClaimedJob job, UUID planId, WafAdapter waf, Optional<PolicySnapshot> read) {
        if (lockWaiting(job, PROPOSED, planId).isEmpty()) {
            return;
        }
        succeed(job);
        if (read.isEmpty()) {
            move(job, PROPOSED, MANUAL_REQUIRED, "WAF 정책을 읽지 못해 바꿀 규칙을 정하지 못함");
            return;
        }
        PolicySnapshot policy = read.get();
        switch (planner.plan(job.incidentId(), plans.templateIdOf(planId), waf, policy)) {
            case RulePlanner.Plan.NoChange nothing -> move(job, PROPOSED, MANUAL_REQUIRED, nothing.reason());
            case RulePlanner.Plan.Change found -> {
                policies.addChange(planId, waf.assetId(), found, policy.sha256());
                String uncovered =
                        found.uncoveredRequests() == 0 ? "" : ". 사건의 요청 " + found.uncoveredRequests() + "건은 바꿔도 계속 통과함";
                move(
                        job,
                        PROPOSED,
                        VALIDATED,
                        "바꿀 규칙 " + found.change().ruleIds().size() + "개를 정함" + uncovered);
            }
        }
    }

    /**
     * 사건을 잠그고, 이 작업의 대응안을 아직 기다리는 상태인지 본다. 기다리는 사이 사람이 중단했거나 다른 대응안으로 바뀌었으면 작업을 끝내고 빈 값을 돌려준다.
     */
    private Optional<ResponsePlans.LockedIncident> lockWaiting(ClaimedJob job, IncidentState state, UUID planId) {
        ResponsePlans.LockedIncident incident = plans.lock(job.incidentId()).orElseThrow();
        if (incident.state() == state && planId.equals(incident.planId())) {
            return Optional.of(incident);
        }
        jobs.fail(job.lease(), "incident is no longer waiting for plan " + planId);
        return Optional.empty();
    }

    // ---- 적용. 자산을 잠그고, 바꾸기 전 정책으로 기준을 재고, 정책을 바꾼다.

    private void apply(ClaimedJob job) {
        Optional<Application> started = transaction.execute(status -> startApplying(job));
        if (started.isEmpty()) {
            return;
        }
        WafAdapter waf = started.get().waf();
        Optional<PolicySnapshot> base = unchangedBase(job, waf, started.get().planned());
        base.ifPresent(policy -> transaction.executeWithoutResult(status -> {
            succeed(job);
            // 정책을 쓰기 전에 커밋한다. 적용 결과를 모르게 돼도 되돌릴 사양이 남는다.
            UUID beforeId = policies.add(Kind.BEFORE_CHANGE, waf.assetId(), job.incidentId(), policy);
            next(BASELINE, job, new Progress(planOf(job), beforeId, null, null, null), Duration.ZERO);
        }));
    }

    /** 정할 때와 기준이 같으면 지금 정책을 돌려준다. 다르거나 알 수 없으면 사건을 옮기고 작업을 끝낸다. */
    private Optional<PolicySnapshot> unchangedBase(ClaimedJob job, WafAdapter waf, PlannedChange planned) {
        if (!planner.stillAllowed(planned)) {
            transaction.executeWithoutResult(status -> planAgain(job, "정상 요청에 걸린 규칙 목록이"));
            return Optional.empty();
        }
        Optional<PolicySnapshot> read = readPolicy(job, waf);
        if (read.isEmpty()) {
            handOver(job, APPLYING, "WAF 정책을 읽지 못해 적용하지 않음");
        } else if (!read.get().sha256().equals(planned.baseSha256())) {
            transaction.executeWithoutResult(status -> planAgain(job, "WAF 정책이"));
            return Optional.empty();
        }
        return read;
    }

    /** 앞서 되돌린 정책이 아직 켜지지 않았을 수 있다. WAF가 지금 정책으로 검사하는 것을 확인한 뒤에 잰다. */
    private void measureBaseline(ClaimedJob job) {
        Progress progress = progressOf(job);
        if (!isWaiting(job, APPLYING)) {
            return;
        }
        Revision before = policies.revision(progress.beforeId());
        Propagation propagation = verify(before);
        Optional<UUID> baselineId = sendWhenActive(propagation, progress.beforeId(), before);
        transaction.executeWithoutResult(status -> {
            if (lockWaiting(job, APPLYING, progress.planId()).isEmpty()) {
                return;
            }
            switch (propagation) {
                case ACTIVE -> {
                    succeed(job);
                    next(CHANGE, job, progress.withBaseline(baselineId.orElseThrow()), Duration.ZERO);
                }
                case CHANGED -> planAgain(job, "WAF 정책이");
                case PENDING -> {
                    succeed(job);
                    if (before.age().compareTo(properties.maxPropagationWait()) < 0) {
                        next(BASELINE, job, progress, properties.confirmInterval());
                    } else {
                        move(job, APPLYING, MANUAL_REQUIRED, "WAF가 지금 정책으로 검사하는 것을 확인하지 못해 적용하지 않음");
                    }
                }
            }
        });
    }

    private void changePolicy(ClaimedJob job) {
        Progress progress = progressOf(job);
        if (!isWaiting(job, APPLYING)) {
            return;
        }
        PlannedChange planned = policies.changeOf(progress.planId()).orElseThrow();
        WafAdapter waf = wafByAsset.get(planned.assetId());
        Replays.Result baseline = replays.result(progress.baselineId(), waf.assetId());
        if (!baseline.complete()) {
            transaction.executeWithoutResult(status -> waitForBaseline(job, progress, baseline));
            return;
        }
        for (int attempt = 1; attempt <= MAX_APPLY_ATTEMPTS; attempt++) {
            Optional<PolicySnapshot> base = unchangedBase(job, waf, planned);
            if (base.isEmpty()) {
                return;
            }
            ChangeResult result;
            try {
                result = waf.apply(base.get(), planned.change());
            } catch (RuntimeException e) {
                log.warn("WAF 정책을 바꾼 결과를 모른다. 사건 {}", job.incidentId(), e);
                handOver(job, APPLYING, "WAF 정책이 바뀌었는지 알 수 없음. 지금 정책 확인 필요");
                return;
            }
            switch (result) {
                case ChangeResult.Applied applied -> {
                    transaction.executeWithoutResult(status -> startConfirming(job, progress, waf, applied.current()));
                    return;
                }
                case ChangeResult.NotApplicable notApplicable -> {
                    handOver(job, APPLYING, "지금 정책에 적용할 수 없음: " + notApplicable.reason());
                    return;
                }
                case ChangeResult.Conflict conflict -> {
                    // 아무것도 쓰지 않았다. 다시 읽어 정책이 그대로면 한 번 더 쓴다.
                }
            }
        }
        handOver(job, APPLYING, "다른 쪽이 WAF 정책을 함께 바꾸고 있어 적용하지 않음");
    }

    /** 기준이 없으면 나빠졌는지 알 수 없다. 그래서 다 재지 못하면 정책을 바꾸지 않는다. */
    private void waitForBaseline(ClaimedJob job, Progress progress, Replays.Result baseline) {
        if (lockWaiting(job, APPLYING, progress.planId()).isEmpty()) {
            return;
        }
        succeed(job);
        if (baseline.age().compareTo(properties.maxLogWait()) < 0) {
            next(CHANGE, job, progress, properties.confirmInterval());
        } else {
            move(
                    job,
                    APPLYING,
                    MANUAL_REQUIRED,
                    "요청 " + baseline.missing() + "건의 WAF 로그를 찾지 못해 재검증 기준을 재지 못함. 적용하지 않음");
        }
    }

    private Optional<Application> startApplying(ClaimedJob job) {
        UUID planId = planOf(job);
        Optional<ResponsePlans.LockedIncident> incident = lockWaiting(job, APPROVED, planId);
        if (incident.isEmpty()) {
            return Optional.empty();
        }
        WafAdapter waf = wafByAsset.get(incident.get().targetAssetId());
        Optional<PlannedChange> planned = policies.changeOf(planId);
        String obstacle = waf == null
                ? NO_ADAPTER
                : planned.isEmpty()
                        ? "대응안에 WAF 정책에서 바꿀 내용이 없음"
                        : !planned.get().assetId().equals(waf.assetId()) ? "대응을 정한 뒤 대상 자산이 바뀌어 적용하지 않음" : null;
        if (obstacle != null) {
            succeed(job);
            move(job, APPROVED, MANUAL_REQUIRED, obstacle);
            return Optional.empty();
        }
        IncidentTransitions.Result result =
                transitions.transition(job.incidentId(), APPROVED, APPLYING, ACTOR, "적용 시작");
        if (result == IncidentTransitions.Result.TARGET_BUSY) {
            succeed(job);
            jobs.enqueue(APPLY, job.incidentId(), null, job.payload(), properties.busyRetryInterval());
            return Optional.empty();
        }
        requireApplied(result);
        return Optional.of(new Application(waf, planned.get()));
    }

    /** 정할 때와 기준이 달라졌으면 쓰지 않는다. 지금 기준으로 다시 정해 새 대응안으로 승인받는다. */
    private void planAgain(ClaimedJob job, String changed) {
        succeed(job);
        UUID renewed = plans.renew(job.incidentId(), planOf(job));
        move(job, APPLYING, PROPOSED, "대응을 정한 뒤 " + changed + " 바뀌어 바꿀 규칙을 다시 정함");
        enqueue(PLAN, job.incidentId(), renewed);
    }

    private void startConfirming(ClaimedJob job, Progress progress, WafAdapter waf, PolicySnapshot current) {
        succeed(job);
        UUID appliedId = policies.add(Kind.APPLIED, waf.assetId(), job.incidentId(), current);
        move(job, APPLYING, VERIFYING, "WAF 정책 변경. 켜지기를 기다림");
        next(CONFIRM, job, progress.withApplied(appliedId), properties.confirmInterval());
    }

    // ---- 반영 확인과 재검증

    private void confirm(ClaimedJob job) {
        Progress progress = progressOf(job);
        if (!isWaiting(job, VERIFYING)) {
            return;
        }
        Revision applied = policies.revision(progress.appliedId());
        Propagation propagation = verify(applied);
        Optional<UUID> retestId = sendWhenActive(propagation, progress.appliedId(), applied);
        transaction.executeWithoutResult(status -> {
            if (!lockIn(job, VERIFYING)) {
                return;
            }
            succeed(job);
            switch (propagation) {
                case ACTIVE -> {
                    audit.record(new AuditEntry(
                            ACTOR,
                            POLICY_ACTIVE,
                            "incident",
                            job.incidentId().toString(),
                            null,
                            null,
                            "정책을 바꾼 지 약 " + applied.age().toSeconds() + "초 뒤에 확인"));
                    next(REVERIFY, job, progress.withRetest(retestId.orElseThrow()), Duration.ZERO);
                }
                case CHANGED -> move(job, VERIFYING, MANUAL_REQUIRED, "켜지기를 기다리는 동안 다른 쪽이 WAF 정책을 바꿈");
                case PENDING -> {
                    if (applied.age().compareTo(properties.maxPropagationWait()) < 0) {
                        next(CONFIRM, job, progress, properties.confirmInterval());
                    } else {
                        startRollback(job, progress, "바꾼 정책이 켜진 것을 최대 대기 시간 안에 확인하지 못함");
                    }
                }
            }
        });
    }

    private void reverify(ClaimedJob job) {
        Progress progress = progressOf(job);
        if (!isWaiting(job, VERIFYING)) {
            return;
        }
        Revision applied = policies.revision(progress.appliedId());
        PlannedChange planned = policies.changeOf(progress.planId()).orElseThrow();
        Replays.Result retest = replays.result(progress.retestId(), applied.assetId());
        Reverification.Verdict verdict =
                Reverification.judge(planned.change(), replays.outcomes(progress.baselineId()), retest.outcomes());
        // 보내는 동안 다른 쪽이 정책을 바꿨으면 이 결과는 우리가 쓴 정책의 것이 아니다.
        Propagation propagation = verify(applied);
        boolean comparable = replays.sameRequests(progress.baselineId(), progress.retestId());
        boolean waiting = retest.age().compareTo(properties.maxLogWait()) < 0;
        transaction.executeWithoutResult(status -> {
            if (!lockIn(job, VERIFYING)) {
                return;
            }
            succeed(job);
            if (propagation == Propagation.CHANGED) {
                move(job, VERIFYING, MANUAL_REQUIRED, "재검증하는 동안 다른 쪽이 WAF 정책을 바꿈");
            } else if (!comparable) {
                move(job, VERIFYING, MANUAL_REQUIRED, "기준을 잰 뒤 요청 세트가 바뀌어 전후를 견줄 수 없음" + KEPT);
            } else if (verdict.decision() == Decision.ROLL_BACK) {
                startRollback(job, progress, verdict.reason());
            } else if (verdict.decision() == Decision.INCOMPLETE || propagation == Propagation.PENDING) {
                if (waiting) {
                    next(REVERIFY, job, progress, properties.confirmInterval());
                } else {
                    String reason = verdict.decision() == Decision.INCOMPLETE
                            ? verdict.reason()
                            : "재검증한 뒤 WAF가 바꾼 정책으로 검사하는 것을 확인하지 못함";
                    move(job, VERIFYING, MANUAL_REQUIRED, reason + KEPT);
                }
            } else if (verdict.decision() == Decision.NEEDS_PERSON) {
                move(job, VERIFYING, MANUAL_REQUIRED, verdict.reason() + KEPT);
            } else {
                move(job, VERIFYING, RESOLVED, verdict.reason());
            }
        });
    }

    /** 정책이 켜져 있을 때만 요청 세트를 보낸다. */
    private Optional<UUID> sendWhenActive(Propagation propagation, UUID revisionId, Revision revision) {
        return propagation == Propagation.ACTIVE
                ? Optional.of(replays.send(revisionId, wafByAsset.get(revision.assetId())))
                : Optional.empty();
    }

    private Propagation verify(Revision applied) {
        try {
            return wafByAsset.get(applied.assetId()).verify(applied.policy());
        } catch (RuntimeException e) {
            // WAF가 정책을 다시 읽는 순간에는 요청이 끊길 수 있다. 최대 대기 시간이 끝을 정한다.
            log.warn("WAF에 정책이 켜졌는지 확인하지 못했다. 다시 확인한다.", e);
            return Propagation.PENDING;
        }
    }

    // ---- 되돌리기

    private void startRollback(ClaimedJob job, Progress progress, String reason) {
        move(job, VERIFYING, ROLLING_BACK, reason);
        next(ROLLBACK, job, progress, Duration.ZERO);
    }

    private void rollback(ClaimedJob job) {
        Progress progress = progressOf(job);
        if (!isWaiting(job, ROLLING_BACK)) {
            return;
        }
        Revision applied = policies.revision(progress.appliedId());
        Revision before = policies.revision(progress.beforeId());
        ChangeResult result;
        try {
            result = wafByAsset.get(applied.assetId()).rollback(applied.policy(), before.policy());
        } catch (RuntimeException e) {
            log.warn("WAF 정책을 되돌린 결과를 모른다. 사건 {}", job.incidentId(), e);
            handOver(job, ROLLING_BACK, "WAF 정책을 되돌렸는지 알 수 없음. 지금 정책 확인 필요");
            return;
        }
        switch (result) {
            case ChangeResult.Applied restored ->
                transaction.executeWithoutResult(status -> {
                    succeed(job);
                    policies.add(Kind.ROLLED_BACK, applied.assetId(), job.incidentId(), restored.current());
                    if (progress.retestId() == null) { // 정책이 켜지지 않아 재검증까지 가지 못했다.
                        move(job, ROLLING_BACK, MANUAL_REQUIRED, "변경 전 정책으로 되돌림. 원인 확인 필요");
                    } else {
                        move(job, ROLLING_BACK, ROLLED_BACK, "변경 전 정책으로 되돌림");
                    }
                });
            case ChangeResult.Conflict conflict -> handOver(job, ROLLING_BACK, "적용한 뒤 다른 쪽이 WAF 정책을 바꿔 되돌리지 않음");
            case ChangeResult.NotApplicable notApplicable ->
                handOver(job, ROLLING_BACK, "변경 전 정책으로 되돌리지 못함: " + notApplicable.reason());
        }
    }

    // ---- 공통

    /** PLAN과 APPLY의 payload에는 이 값만 있고, 그 뒤 작업의 payload에도 들어 있다. */
    private static UUID planOf(ClaimedJob job) {
        return UUID.fromString(JSON.readTree(job.payload()).path("planId").asString());
    }

    private static Progress progressOf(ClaimedJob job) {
        return JSON.readValue(job.payload(), Progress.class);
    }

    private void next(String kind, ClaimedJob job, Progress progress, Duration delay) {
        jobs.enqueue(kind, job.incidentId(), null, JSON.writeValueAsString(progress), delay);
    }

    /** WAF를 부르기 전에 사건이 아직 이 상태인지 본다. 아니면 작업을 끝낸다. */
    private boolean isWaiting(ClaimedJob job, IncidentState state) {
        return transaction.execute(status -> lockIn(job, state));
    }

    private boolean lockIn(ClaimedJob job, IncidentState state) {
        if (plans.lock(job.incidentId()).orElseThrow().state() == state) {
            return true;
        }
        jobs.fail(job.lease(), "incident is no longer " + state);
        return false;
    }

    /** 작업을 끝내고 사건을 사람에게 넘긴다. */
    private void handOver(ClaimedJob job, IncidentState from, String reason) {
        transaction.executeWithoutResult(status -> {
            succeed(job);
            move(job, from, MANUAL_REQUIRED, reason);
        });
    }

    private void succeed(ClaimedJob job) {
        if (!jobs.succeed(job.lease())) {
            throw new IllegalStateException("lease is lost: " + job.lease());
        }
    }

    private void move(ClaimedJob job, IncidentState from, IncidentState to, String reason) {
        requireApplied(transitions.transition(job.incidentId(), from, to, ACTOR, reason));
    }

    private static void requireApplied(IncidentTransitions.Result result) {
        if (result != IncidentTransitions.Result.APPLIED) {
            throw new IllegalStateException("incident was not moved: " + result);
        }
    }
}
