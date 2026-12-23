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
import io.github.gumwoo.defenseloop.execution.Preview;
import io.github.gumwoo.defenseloop.execution.Propagation;
import io.github.gumwoo.defenseloop.execution.WafAdapter;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.incident.PlanApproved;
import io.github.gumwoo.defenseloop.incident.PlanProposed;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.jobs.ClaimedJob;
import io.github.gumwoo.defenseloop.jobs.JobHeartbeat;
import io.github.gumwoo.defenseloop.jobs.JobQueue;
import io.github.gumwoo.defenseloop.response.PolicyRecords.Kind;
import io.github.gumwoo.defenseloop.response.PolicyRecords.PlannedChange;
import io.github.gumwoo.defenseloop.response.PolicyRecords.Revision;
import io.github.gumwoo.defenseloop.response.PolicyRecords.Write;
import io.github.gumwoo.defenseloop.response.Reverification.Decision;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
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
 * <p>WAF 호출은 DB 트랜잭션 밖에서 한다. 호출 결과는 작업 완료, 사건 전이, 다음 작업 등록을 묶은 트랜잭션 하나로 반영한다. 예상하지 못한 예외가 나거나 프로세스가 죽으면 작업은
 * RUNNING, 사건은 그때 상태로 남고, lease가 지난 뒤 다음 시도가 이어받는다. 그 규칙은 docs/design/job-recovery.md를 따른다.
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
    private static final Set<String> KINDS = Set.of(PLAN, APPLY, BASELINE, CHANGE, CONFIRM, REVERIFY, ROLLBACK);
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
        // 앱이 꺼지면 스케줄러가 이 스레드를 끊는다. 그때 작업을 더 가져가면 시도 번호만 쓴다.
        while (!wafByAsset.isEmpty() && !Thread.currentThread().isInterrupted() && runNext()) {
            // 밀린 작업을 이어서 처리한다.
        }
    }

    /** @return 처리한 작업이 있으면 true */
    boolean runNext() {
        Optional<ClaimedJob> claimed = jobs.claim(KINDS, owner, properties.lease());
        if (claimed.isEmpty()) {
            return giveUpNext();
        }
        ClaimedJob job = claimed.get();
        try (JobHeartbeat heartbeat = jobs.startHeartbeat(job.lease(), properties.lease())) {
            switch (job.kind()) {
                case PLAN -> plan(job);
                case APPLY -> apply(job);
                case BASELINE -> measureBaseline(job, heartbeat);
                case CHANGE -> changePolicy(job);
                case CONFIRM -> confirm(job, heartbeat);
                case REVERIFY -> reverify(job);
                case ROLLBACK -> rollback(job);
                default -> throw new IllegalStateException("unexpected job kind: " + job.kind());
            }
        }
        return true;
    }

    // ---- 최대 시도를 다 쓴 작업

    private boolean giveUpNext() {
        Optional<ClaimedJob> exhausted = jobs.findExhausted(KINDS);
        exhausted.ifPresent(job -> transaction.executeWithoutResult(status -> giveUp(job)));
        return exhausted.isPresent();
    }

    /** 작업을 FAILED로 끝내고, 사건이 아직 이 작업을 기다리면 사람에게 넘긴다. */
    private void giveUp(ClaimedJob job) {
        ResponsePlans.LockedIncident incident = plans.lock(job.incidentId()).orElseThrow();
        if (jobs.failExhausted(job.lease()) && isWaitingFor(job, incident)) {
            String reason = "작업(%s)을 %d번 시도했지만 끝내지 못함. %s"
                    .formatted(job.kind(), job.lease().attempt(), policyLeftBy(job));
            move(job, incident.state(), MANUAL_REQUIRED, reason);
        }
    }

    /** 끝내지 못한 작업이 정책을 어떻게 남겼는지 아는 만큼 적는다. */
    private String policyLeftBy(ClaimedJob job) {
        return switch (job.kind()) {
            case CONFIRM, REVERIFY -> "바꾼 정책은 그대로 둠";
            case CHANGE ->
                policies.intendedSha256(Write.APPLY, planOf(job)).isPresent()
                        ? "WAF 정책이 바뀌었는지 알 수 없음. 지금 정책 확인 필요"
                        : "적용하지 않음";
            case ROLLBACK ->
                policies.intendedSha256(Write.ROLLBACK, planOf(job)).isPresent()
                        ? "WAF 정책을 되돌렸는지 알 수 없음. 지금 정책 확인 필요"
                        : "바꾼 정책은 그대로 둠";
            default -> "적용하지 않음";
        };
    }

    // ---- 바꿀 규칙 정하기

    private void plan(ClaimedJob job) {
        UUID planId = planOf(job);
        Optional<WafAdapter> target = transaction.execute(status -> startPlanning(job));
        if (target.isEmpty()) {
            return;
        }
        WafAdapter waf = target.get();
        Optional<PolicySnapshot> policy = readPolicy(job, waf);
        finish(job, () -> finishPlanning(job, planId, waf, policy));
    }

    private static Optional<PolicySnapshot> readPolicy(ClaimedJob job, WafAdapter waf) {
        try {
            return Optional.of(waf.read());
        } catch (RuntimeException e) {
            log.warn("WAF 정책을 읽지 못했다. 사건 {}", job.incidentId(), e);
            return Optional.empty();
        }
    }

    private Optional<WafAdapter> startPlanning(ClaimedJob job) {
        Optional<ResponsePlans.LockedIncident> incident = lockWaiting(job);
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

    // ---- 적용. 자산을 잠그고, 바꾸기 전 정책으로 기준을 재고, 정책을 바꾼다.

    private void apply(ClaimedJob job) {
        Optional<Application> started = transaction.execute(status -> startApplying(job));
        if (started.isEmpty()) {
            return;
        }
        WafAdapter waf = started.get().waf();
        Optional<PolicySnapshot> base = unchangedBase(job, started.get().planned(), readPolicy(job, waf));
        base.ifPresent(policy -> finish(job, () -> {
            // 정책을 쓰기 전에 커밋한다. 적용 결과를 모르게 돼도 되돌릴 사양이 남는다.
            UUID beforeId = policies.add(Kind.BEFORE_CHANGE, waf.assetId(), job.incidentId(), policy);
            next(BASELINE, job, new Progress(planOf(job), beforeId, null, null, null), Duration.ZERO);
        }));
    }

    /** 정할 때와 기준이 같으면 지금 정책을 돌려준다. 다르거나 알 수 없으면 사건을 옮기고 작업을 끝낸다. */
    private Optional<PolicySnapshot> unchangedBase(
            ClaimedJob job, PlannedChange planned, Optional<PolicySnapshot> read) {
        if (!planner.stillAllowed(planned)) {
            finish(job, () -> planAgain(job, "정상 요청에 걸린 규칙 목록이"));
            return Optional.empty();
        }
        if (read.isEmpty()) {
            handOver(job, APPLYING, "WAF 정책을 읽지 못해 적용하지 않음");
        } else if (!read.get().sha256().equals(planned.baseSha256())) {
            finish(job, () -> planAgain(job, "WAF 정책이"));
            return Optional.empty();
        }
        return read;
    }

    /** 앞서 되돌린 정책이 아직 켜지지 않았을 수 있다. WAF가 지금 정책으로 검사하는 것을 확인한 뒤에 잰다. */
    private void measureBaseline(ClaimedJob job, JobHeartbeat heartbeat) {
        Progress progress = progressOf(job);
        if (!isWaiting(job)) {
            return;
        }
        Revision before = policies.revision(progress.beforeId());
        Propagation propagation = verify(before);
        Optional<UUID> baselineId = sendWhenActive(propagation, progress.beforeId(), before, heartbeat);
        finish(job, () -> {
            switch (propagation) {
                case ACTIVE -> next(CHANGE, job, progress.withBaseline(baselineId.orElseThrow()), Duration.ZERO);
                case CHANGED -> planAgain(job, "WAF 정책이");
                case PENDING -> {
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
        if (!isWaiting(job)) {
            return;
        }
        PlannedChange planned = policies.changeOf(progress.planId()).orElseThrow();
        WafAdapter waf = wafByAsset.get(planned.assetId());
        // 의도가 남아 있으면 앞 시도가 정책을 썼을 수 있다. 다른 것보다 먼저 지금 정책과 대조한다. 기준은 의도를 남기기 전에 이미 다 모였다.
        boolean resumed =
                policies.intendedSha256(Write.APPLY, progress.planId()).isPresent();
        if (!resumed) {
            Replays.Result baseline = replays.result(progress.baselineId(), waf.assetId());
            if (!baseline.complete()) {
                finish(job, () -> waitForBaseline(job, progress, baseline));
                return;
            }
        }
        for (int attempt = 1; attempt <= MAX_APPLY_ATTEMPTS; attempt++) {
            Optional<PolicySnapshot> base = writableBase(job, progress, waf, planned, resumed);
            if (base.isEmpty()) {
                return;
            }
            switch (waf.preview(base.get(), planned.change())) {
                case Preview.Target target -> {
                    if (!intend(job, Write.APPLY, waf, base.get().sha256(), target.sha256())) {
                        return;
                    }
                }
                case Preview.NotApplicable notApplicable -> {
                    handOver(job, APPLYING, "지금 정책에 적용할 수 없음: " + notApplicable.reason());
                    return;
                }
            }
            ChangeResult result;
            try {
                result = waf.apply(base.get(), planned.change());
            } catch (RuntimeException e) {
                log.warn("WAF 정책을 바꾼 결과를 모른다. lease가 지나면 다음 시도가 지금 정책과 대조한다. 사건 {}", job.incidentId(), e);
                return;
            }
            switch (result) {
                case ChangeResult.Applied applied -> {
                    startConfirming(job, progress, waf, applied.current(), "WAF 정책 변경. 켜지기를 기다림");
                    return;
                }
                case ChangeResult.NotApplicable notApplicable -> {
                    if (resumed) {
                        leaveToNextAttempt(job, notApplicable.reason());
                    } else {
                        handOver(job, APPLYING, "지금 정책에 적용할 수 없음: " + notApplicable.reason());
                    }
                    return;
                }
                case ChangeResult.Conflict conflict -> {
                    // 이 호출은 아무것도 쓰지 않았다. 다시 읽어 정책이 그대로면 한 번 더 쓴다.
                }
            }
        }
        if (resumed) {
            leaveToNextAttempt(job, "쓰는 사이 정책이 바뀌는 일이 이어짐");
        } else {
            handOver(job, APPLYING, "다른 쪽이 WAF 정책을 함께 바꾸고 있어 적용하지 않음");
        }
    }

    /**
     * 이어받은 시도가 정책을 쓰지 못했다. 앞 시도의 쓰기가 이제 막 반영됐을 수도 있어 쓰지 않았다고 적을 수 없다. 작업을 끝내지 않고 두면 lease가 지난 뒤 다음 시도가 다시 대조한다.
     */
    private static void leaveToNextAttempt(ClaimedJob job, String reason) {
        log.warn("WAF 정책을 쓰지 못했고({}) 앞서 쓴 결과도 모른다. 다음 시도가 지금 정책과 대조한다. 사건 {}", reason, job.incidentId());
    }

    /**
     * 지금 정책을 읽어, 쓸 차례면 돌려준다. 앞서 쓴 것이 이미 반영됐거나 쓰면 안 되면 사건을 옮기고 작업을 끝낸 뒤 빈 값을 돌려준다.
     *
     * @param resumed 앞 시도가 쓴 결과를 모르는 채로 이어받았다
     */
    private Optional<PolicySnapshot> writableBase(
            ClaimedJob job, Progress progress, WafAdapter waf, PlannedChange planned, boolean resumed) {
        Optional<PolicySnapshot> read = readPolicy(job, waf);
        if (read.isEmpty() && resumed) {
            return Optional.empty(); // 아직 모른다. 작업을 끝내지 않고 다음 시도에 맡긴다.
        }
        if (read.isPresent()) {
            String current = read.get().sha256();
            Optional<String> intended = policies.intendedSha256(Write.APPLY, progress.planId());
            if (intended.isPresent() && current.equals(intended.get())) {
                startConfirming(job, progress, waf, read.get(), "앞서 쓴 WAF 정책이 반영된 것을 확인. 켜지기를 기다림");
                return Optional.empty();
            }
            if (resumed && !current.equals(planned.baseSha256())) {
                handOver(job, APPLYING, "앞서 쓴 WAF 정책이 반영됐는지 알 수 없는데, 지금 정책이 적용 전과도 적용할 것과도 다름. 지금 정책 확인 필요");
                return Optional.empty();
            }
        }
        return unchangedBase(job, planned, read);
    }

    /**
     * 정책을 쓰기 직전에, 사건과 lease가 그대로인지 확인하고 무엇을 쓰려는지 커밋한다. lease도 처음 길이로 늘린다.
     *
     * @return false면 쓰지 않는다. 작업은 끝냈다
     */
    private boolean intend(ClaimedJob job, Write write, WafAdapter waf, String fromSha256, String toSha256) {
        return transaction.execute(status -> {
            if (lockWaiting(job).isEmpty()) {
                return false;
            }
            requireLease(job);
            policies.intend(write, planOf(job), job.incidentId(), waf.assetId(), fromSha256, toSha256);
            return true;
        });
    }

    /** 기준이 없으면 나빠졌는지 알 수 없다. 그래서 다 재지 못하면 정책을 바꾸지 않는다. */
    private void waitForBaseline(ClaimedJob job, Progress progress, Replays.Result baseline) {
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
        Optional<ResponsePlans.LockedIncident> incident = lockWaiting(job);
        if (incident.isEmpty()) {
            return Optional.empty();
        }
        requireLease(job);
        WafAdapter waf = wafByAsset.get(incident.get().targetAssetId());
        Optional<PlannedChange> planned = policies.changeOf(planId);
        String obstacle = waf == null
                ? NO_ADAPTER
                : planned.isEmpty()
                        ? "대응안에 WAF 정책에서 바꿀 내용이 없음"
                        : !planned.get().assetId().equals(waf.assetId()) ? "대응을 정한 뒤 대상 자산이 바뀌어 적용하지 않음" : null;
        if (obstacle != null) {
            succeed(job);
            move(job, incident.get().state(), MANUAL_REQUIRED, obstacle);
            return Optional.empty();
        }
        if (incident.get().state() == APPLYING) { // 앞 시도가 자산을 잠그고 끝났다. 잠근 채로 이어 간다.
            return Optional.of(new Application(waf, planned.get()));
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
        UUID renewed = plans.renew(job.incidentId(), planOf(job));
        move(job, APPLYING, PROPOSED, "대응을 정한 뒤 " + changed + " 바뀌어 바꿀 규칙을 다시 정함");
        enqueue(PLAN, job.incidentId(), renewed);
    }

    private void startConfirming(
            ClaimedJob job, Progress progress, WafAdapter waf, PolicySnapshot current, String reason) {
        finishWrite(job, Write.APPLY, waf, current, appliedId -> {
            move(job, APPLYING, VERIFYING, reason);
            next(CONFIRM, job, progress.withApplied(appliedId), properties.confirmInterval());
        });
    }

    /**
     * 쓴 정책을 기록하고, 작업을 끝내고, 결과를 반영한다. 정책은 이미 바뀌었으므로 그사이 사건이 옮겨졌어도 무엇을 썼는지는 남긴다.
     *
     * <p>사건이 아직 기다리는데 lease를 잃었으면 남기지 않는다. 이어받은 시도가 지금 정책과 대조해 남긴다.
     *
     * @param result 정책 기록의 ID를 받는다. 사건이 이 작업을 더는 기다리지 않으면 부르지 않는다
     */
    private void finishWrite(
            ClaimedJob job, Write write, WafAdapter waf, PolicySnapshot current, Consumer<UUID> result) {
        transaction.executeWithoutResult(status -> {
            ResponsePlans.LockedIncident incident = plans.lock(job.incidentId()).orElseThrow();
            if (isWaitingFor(job, incident)) {
                succeed(job);
                result.accept(policies.add(write.done, waf.assetId(), job.incidentId(), current));
                return;
            }
            // lease가 그대로면 작업도 끝낸다. 이미 잃었으면 사건을 옮긴 쪽이 끝냈다.
            jobs.fail(job.lease(), "incident is no longer waiting for this job: " + incident.state());
            if (!policies.recorded(write, planOf(job), current.sha256())) {
                policies.add(write.done, waf.assetId(), job.incidentId(), current);
            }
            log.warn("WAF 정책을 쓰고 보니 사건이 이미 {} 상태다. 지금 정책 확인 필요. 사건 {}", incident.state(), job.incidentId());
        });
    }

    // ---- 반영 확인과 재검증

    private void confirm(ClaimedJob job, JobHeartbeat heartbeat) {
        Progress progress = progressOf(job);
        if (!isWaiting(job)) {
            return;
        }
        Revision applied = policies.revision(progress.appliedId());
        Propagation propagation = verify(applied);
        Optional<UUID> retestId = sendWhenActive(propagation, progress.appliedId(), applied, heartbeat);
        finish(job, () -> {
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
        if (!isWaiting(job)) {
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
        finish(job, () -> {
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

    /** 정책이 켜져 있을 때만 요청 세트를 보낸다. 보내는 동안 lease를 잃으면 멈춘다. */
    private Optional<UUID> sendWhenActive(
            Propagation propagation, UUID revisionId, Revision revision, JobHeartbeat heartbeat) {
        return propagation == Propagation.ACTIVE
                ? Optional.of(replays.send(revisionId, wafByAsset.get(revision.assetId()), heartbeat::requireHeld))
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

    /** 어댑터가 쓰기 전에 지금 정책을 읽어, 이미 되돌아갔으면 쓰지 않고 다른 변경이 끼어들었으면 거절한다. 그래서 앞 시도가 쓴 결과를 몰라도 그대로 다시 부른다. */
    private void rollback(ClaimedJob job) {
        Progress progress = progressOf(job);
        Revision applied = policies.revision(progress.appliedId());
        Revision before = policies.revision(progress.beforeId());
        WafAdapter waf = wafByAsset.get(applied.assetId());
        boolean resumed =
                policies.intendedSha256(Write.ROLLBACK, progress.planId()).isPresent();
        if (!intend(
                job,
                Write.ROLLBACK,
                waf,
                applied.policy().sha256(),
                before.policy().sha256())) {
            return;
        }
        ChangeResult result;
        try {
            result = waf.rollback(applied.policy(), before.policy());
        } catch (RuntimeException e) {
            log.warn("WAF 정책을 되돌린 결과를 모른다. lease가 지나면 다음 시도가 지금 정책과 대조한다. 사건 {}", job.incidentId(), e);
            return;
        }
        switch (result) {
            case ChangeResult.Applied restored ->
                finishWrite(job, Write.ROLLBACK, waf, restored.current(), restoredId -> {
                    if (progress.retestId() == null) { // 정책이 켜지지 않아 재검증까지 가지 못했다.
                        move(job, ROLLING_BACK, MANUAL_REQUIRED, "변경 전 정책으로 되돌림. 원인 확인 필요");
                    } else {
                        move(job, ROLLING_BACK, ROLLED_BACK, "변경 전 정책으로 되돌림");
                    }
                });
            case ChangeResult.Conflict conflict ->
                handOver(
                        job,
                        ROLLING_BACK,
                        resumed
                                ? "앞서 WAF 정책을 되돌린 결과를 모르는데, 지금 정책이 우리가 적용한 것과 다름. 지금 정책 확인 필요"
                                : "적용한 뒤 다른 쪽이 WAF 정책을 바꿔 되돌리지 않음");
            case ChangeResult.NotApplicable notApplicable -> {
                if (resumed) {
                    leaveToNextAttempt(job, notApplicable.reason());
                } else {
                    handOver(job, ROLLING_BACK, "변경 전 정책으로 되돌리지 못함: " + notApplicable.reason());
                }
            }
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

    /** 이 작업을 처리하는 동안 사건이 있을 수 있는 상태. */
    private static Set<IncidentState> waitingStates(String kind) {
        return switch (kind) {
            case PLAN -> Set.of(PROPOSED);
            case APPLY -> Set.of(APPROVED, APPLYING);
            case BASELINE, CHANGE -> Set.of(APPLYING);
            case CONFIRM, REVERIFY -> Set.of(VERIFYING);
            case ROLLBACK -> Set.of(ROLLING_BACK);
            default -> throw new IllegalStateException("unexpected job kind: " + kind);
        };
    }

    private static boolean isWaitingFor(ClaimedJob job, ResponsePlans.LockedIncident incident) {
        return waitingStates(job.kind()).contains(incident.state())
                && planOf(job).equals(incident.planId());
    }

    /**
     * 사건을 잠그고, 이 작업의 대응안을 아직 기다리는 상태인지 본다. 그사이 사람이 중단했거나 다른 대응안으로 바뀌었으면 작업을 FAILED로 끝내고 빈 값을 돌려준다.
     *
     * <p>늘 사건을 먼저, 작업을 나중에 잠근다. 순서가 섞이면 같은 작업을 쥔 두 시도가 서로를 기다린다.
     */
    private Optional<ResponsePlans.LockedIncident> lockWaiting(ClaimedJob job) {
        ResponsePlans.LockedIncident incident = plans.lock(job.incidentId()).orElseThrow();
        if (isWaitingFor(job, incident)) {
            return Optional.of(incident);
        }
        if (!jobs.fail(job.lease(), "incident is no longer waiting for this job: " + incident.state())) {
            throw leaseLost(job);
        }
        return Optional.empty();
    }

    /** WAF를 부르기 전에 본다. */
    private boolean isWaiting(ClaimedJob job) {
        return transaction.execute(status -> lockWaiting(job).isPresent());
    }

    /** 작업을 끝내고 결과를 반영한다. 사건이 이 작업을 더는 기다리지 않으면 작업만 끝낸다. */
    private void finish(ClaimedJob job, Runnable result) {
        if (Thread.currentThread().isInterrupted()) {
            // 앱이 꺼지고 있다. WAF 호출이 끊긴 것을 WAF의 실패로 적지 않고 다음 시도에 맡긴다.
            throw new IllegalStateException("worker is stopping: " + job.lease());
        }
        transaction.executeWithoutResult(status -> {
            if (lockWaiting(job).isPresent()) {
                succeed(job);
                result.run();
            }
        });
    }

    /** 작업을 끝내고 사건을 사람에게 넘긴다. */
    private void handOver(ClaimedJob job, IncidentState from, String reason) {
        finish(job, () -> move(job, from, MANUAL_REQUIRED, reason));
    }

    private void succeed(ClaimedJob job) {
        if (!jobs.succeed(job.lease())) {
            throw leaseLost(job);
        }
    }

    /** 작업을 끝내지 않으면서 하는 일을 lease가 그대로일 때만 커밋하게 한다. */
    private void requireLease(ClaimedJob job) {
        if (!jobs.extend(job.lease(), properties.lease())) {
            throw leaseLost(job);
        }
    }

    private static IllegalStateException leaseLost(ClaimedJob job) {
        return new IllegalStateException("lease is lost: " + job.lease());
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
