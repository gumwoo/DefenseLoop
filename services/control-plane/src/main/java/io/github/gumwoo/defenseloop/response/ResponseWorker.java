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
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.jobs.ClaimedJob;
import io.github.gumwoo.defenseloop.jobs.JobHeartbeat;
import io.github.gumwoo.defenseloop.jobs.JobQueue;
import io.github.gumwoo.defenseloop.response.PolicyRecords.Kind;
import io.github.gumwoo.defenseloop.response.PolicyRecords.Revision;
import io.github.gumwoo.defenseloop.response.PolicyRecords.SinceWrite;
import io.github.gumwoo.defenseloop.response.PolicyRecords.Write;
import io.github.gumwoo.defenseloop.response.ResponseTarget.Change;
import io.github.gumwoo.defenseloop.response.ResponseTarget.Planned;
import io.github.gumwoo.defenseloop.response.ResponseTarget.Step;
import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * 대응안이 바꿀 규칙을 정하고, 승인되면 적용하고, 켜진 뒤 재검증하고, 나빠졌으면 되돌린다. 규칙은 docs/design/response-worker.md를 따른다.
 *
 * <p>무엇을 바꾸고 무엇으로 판정할지는 {@link ResponseTarget}이 정한다. 여기서는 정책을 쓰는 순서, 이어받기, 사건 전이를 맡는다.
 *
 * <p>정책을 읽고 쓰는 호출은 DB 트랜잭션 밖에서 한다. 호출 결과는 작업 완료, 사건 전이, 다음 작업 등록을 묶은 트랜잭션 하나로 반영한다. 예상하지 못한 예외가 나거나 프로세스가 죽으면 작업은
 * RUNNING, 사건은 그때 상태로 남고, lease가 지난 뒤 다음 시도가 이어받는다. 그 규칙은 docs/design/job-recovery.md를 따른다.
 *
 * <p>대상마다 하나씩 있고({@link ResponseConfiguration}), 자기 대상의 작업만 가져간다. 첫 작업을 넣는 것은 {@link ResponseJobs}다.
 */
class ResponseWorker {

    // 작업 이름. 큐에는 앞에 대상의 접두사(ResponseTarget.jobPrefix)를 붙여 넣는다.

    static final String PLAN = "PLAN";
    static final String APPLY = "APPLY";
    static final String BASELINE = "BASELINE";
    static final String CHANGE = "CHANGE_POLICY";
    static final String CONFIRM = "CONFIRM_PROPAGATION";
    static final String REVERIFY = "REVERIFY";
    static final String ROLLBACK = "ROLLBACK";

    /** 바꾼 정책이 켜진 것을 확인했다는 기록. 사건 상태는 바꾸지 않는다. */
    static final String POLICY_ACTIVE = "POLICY_ACTIVE";

    private static final Logger log = LoggerFactory.getLogger(ResponseWorker.class);
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String ACTOR = "system:response";
    private static final int MAX_APPLY_ATTEMPTS = 2;
    private static final String NO_ADAPTER = "대상 자산을 바꿀 실행기가 없음";

    /**
     * APPLY 뒤에 오는 작업의 payload. 앞 작업까지 끝난 만큼만 차 있고 나머지는 null이다.
     *
     * @param beforeId 바꾸기 전 정책(policy_revision)
     * @param baselineId 바꾸기 전에 잰 것. WAF면 요청 세트를 보낸 것(replay)
     * @param appliedId 바꾼 정책(policy_revision)
     * @param retestId 바꾼 정책이 켜진 뒤 잰 것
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

    private final String owner = "response:" + UUID.randomUUID();
    private final JobQueue jobs;
    private final ResponsePlans plans;
    private final IncidentTransitions transitions;
    private final AuditLog audit;
    private final PolicyRecords policies;
    private final ResponseTarget target;
    private final ResponseConfiguration.Properties properties;
    private final TransactionTemplate transaction;
    private final Set<String> kinds;

    ResponseWorker(
            JobQueue jobs,
            ResponsePlans plans,
            IncidentTransitions transitions,
            AuditLog audit,
            PolicyRecords policies,
            ResponseTarget target,
            ResponseConfiguration.Properties properties,
            TransactionTemplate transaction) {
        this.jobs = jobs;
        this.plans = plans;
        this.transitions = transitions;
        this.audit = audit;
        this.policies = policies;
        this.target = target;
        this.properties = properties;
        this.transaction = transaction;
        this.kinds = Stream.of(PLAN, APPLY, BASELINE, CHANGE, CONFIRM, REVERIFY, ROLLBACK)
                .map(kind -> target.jobPrefix() + kind)
                .collect(Collectors.toUnmodifiableSet());
    }

    /** 바꿀 대상이 하나도 설정되지 않았으면 작업을 가져가지 않는다. 사건은 PROPOSED나 APPROVED에 머문다. */
    @Scheduled(
            initialDelayString = "${defenseloop.response.poll-interval:1s}",
            fixedDelayString = "${defenseloop.response.poll-interval:1s}")
    void poll() {
        // 앱이 꺼지면 스케줄러가 이 스레드를 끊는다. 그때 작업을 더 가져가면 시도 번호만 쓴다.
        while (target.isConfigured() && !Thread.currentThread().isInterrupted() && runNext()) {
            // 밀린 작업을 이어서 처리한다.
        }
    }

    /** @return 처리한 작업이 있으면 true */
    boolean runNext() {
        Optional<ClaimedJob> claimed = jobs.claim(kinds, owner, properties.lease());
        if (claimed.isEmpty()) {
            return giveUpNext();
        }
        ClaimedJob job = claimed.get();
        try (JobHeartbeat heartbeat = jobs.startHeartbeat(job.lease(), properties.lease())) {
            switch (kindOf(job)) {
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
        Optional<ClaimedJob> exhausted = jobs.findExhausted(kinds);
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
        return switch (kindOf(job)) {
            case CONFIRM, REVERIFY -> "바꾼 정책은 그대로 둠";
            case CHANGE ->
                policies.intendedSha256(Write.APPLY, planOf(job)).isPresent()
                        ? target.policyName() + "이 바뀌었는지 알 수 없음. 지금 정책 확인 필요"
                        : "적용하지 않음";
            case ROLLBACK ->
                policies.intendedSha256(Write.ROLLBACK, planOf(job)).isPresent()
                        ? target.policyName() + "을 되돌렸는지 알 수 없음. 지금 정책 확인 필요"
                        : "바꾼 정책은 그대로 둠";
            default -> "적용하지 않음";
        };
    }

    // ---- 바꿀 규칙 정하기

    private void plan(ClaimedJob job) {
        UUID planId = planOf(job);
        Optional<String> assetId = transaction.execute(status -> startPlanning(job));
        if (assetId.isEmpty()) {
            return;
        }
        Planned planned = target.plan(job.incidentId(), planId, assetId.get());
        finish(job, () -> {
            switch (planned) {
                case Planned.Nothing nothing -> move(job, PROPOSED, MANUAL_REQUIRED, nothing.reason());
                case Planned.Ready ready -> {
                    ready.save().run();
                    move(job, PROPOSED, VALIDATED, ready.reason());
                }
            }
        });
    }

    /** @return 바꿀 자산. 바꿀 수 없으면 사건을 옮기고 작업을 끝낸 뒤 빈 값을 돌려준다 */
    private Optional<String> startPlanning(ClaimedJob job) {
        Optional<ResponsePlans.LockedIncident> incident = lockWaiting(job);
        if (incident.isEmpty()) {
            return Optional.empty();
        }
        String assetId = incident.get().targetAssetId();
        if (!target.handles(assetId)) {
            succeed(job);
            move(job, PROPOSED, MANUAL_REQUIRED, NO_ADAPTER);
            return Optional.empty();
        }
        return Optional.of(assetId);
    }

    // ---- 적용. 자산을 잠그고, 바꾸기 전 정책으로 기준을 재고, 정책을 바꾼다.

    private void apply(ClaimedJob job) {
        Optional<Change> started = transaction.execute(status -> startApplying(job));
        if (started.isEmpty()) {
            return;
        }
        Change change = started.get();
        Optional<PolicySnapshot> base = unchangedBase(job, change, readPolicy(job, change));
        base.ifPresent(policy -> finish(job, () -> {
            // 정책을 쓰기 전에 커밋한다. 적용 결과를 모르게 돼도 되돌릴 사양이 남는다.
            UUID beforeId = policies.add(Kind.BEFORE_CHANGE, change.assetId(), job.incidentId(), policy);
            next(BASELINE, job, new Progress(planOf(job), beforeId, null, null, null), Duration.ZERO);
        }));
    }

    private Optional<PolicySnapshot> readPolicy(ClaimedJob job, Change change) {
        try {
            return Optional.of(change.read());
        } catch (RuntimeException e) {
            log.warn("{}을 읽지 못했다. 사건 {}", target.policyName(), job.incidentId(), e);
            return Optional.empty();
        }
    }

    /** 정할 때와 기준이 같으면 지금 정책을 돌려준다. 다르거나 알 수 없으면 사건을 옮기고 작업을 끝낸다. */
    private Optional<PolicySnapshot> unchangedBase(ClaimedJob job, Change change, Optional<PolicySnapshot> read) {
        Optional<String> outdated = change.outdated();
        if (outdated.isPresent()) {
            finish(job, () -> planAgain(job, outdated.get()));
            return Optional.empty();
        }
        if (read.isEmpty()) {
            handOver(job, APPLYING, target.policyName() + "을 읽지 못해 적용하지 않음");
        } else if (!read.get().sha256().equals(change.baseSha256())) {
            finish(job, () -> planAgain(job, target.policyName() + "이"));
            return Optional.empty();
        }
        return read;
    }

    private void measureBaseline(ClaimedJob job, JobHeartbeat heartbeat) {
        Progress progress = progressOf(job);
        if (!isWaiting(job)) {
            return;
        }
        Revision before = policies.revision(progress.beforeId());
        Step step = changeOf(progress).measureBaseline(before, progress, heartbeat::requireHeld);
        finish(job, () -> conclude(job, progress, APPLYING, step));
    }

    private void changePolicy(ClaimedJob job) {
        Progress progress = progressOf(job);
        if (!isWaiting(job)) {
            return;
        }
        Change change = changeOf(progress);
        // 의도가 남아 있으면 앞 시도가 정책을 썼을 수 있다. 다른 것보다 먼저 지금 정책과 대조한다. 기준은 의도를 남기기 전에 이미 다 모였다.
        boolean resumed =
                policies.intendedSha256(Write.APPLY, progress.planId()).isPresent();
        if (!resumed) {
            Optional<Step> waiting = change.awaitBaseline(progress);
            if (waiting.isPresent()) {
                finish(job, () -> conclude(job, progress, APPLYING, waiting.get()));
                return;
            }
        }
        for (int attempt = 1; attempt <= MAX_APPLY_ATTEMPTS; attempt++) {
            Optional<PolicySnapshot> base = writableBase(job, progress, change, resumed);
            if (base.isEmpty()) {
                return;
            }
            switch (change.preview(base.get())) {
                case Preview.Target target -> {
                    if (!intend(job, Write.APPLY, change, base.get().sha256(), target.sha256())) {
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
                result = change.apply(base.get());
            } catch (RuntimeException e) {
                log.warn(
                        "{}을 바꾼 결과를 모른다. lease가 지나면 다음 시도가 지금 정책과 대조한다. 사건 {}",
                        target.policyName(),
                        job.incidentId(),
                        e);
                return;
            }
            switch (result) {
                case ChangeResult.Applied applied -> {
                    startConfirming(job, progress, change, applied.current(), target.policyName() + " 변경. 켜지기를 기다림");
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
            handOver(job, APPLYING, "다른 쪽이 " + target.policyName() + "을 함께 바꾸고 있어 적용하지 않음");
        }
    }

    /**
     * 이어받은 시도가 정책을 쓰지 못했다. 앞 시도의 쓰기가 이제 막 반영됐을 수도 있어 쓰지 않았다고 적을 수 없다. 작업을 끝내지 않고 두면 lease가 지난 뒤 다음 시도가 다시 대조한다.
     */
    private void leaveToNextAttempt(ClaimedJob job, String reason) {
        log.warn(
                "{}을 쓰지 못했고({}) 앞서 쓴 결과도 모른다. 다음 시도가 지금 정책과 대조한다. 사건 {}",
                target.policyName(),
                reason,
                job.incidentId());
    }

    /**
     * 지금 정책을 읽어, 쓸 차례면 돌려준다. 앞서 쓴 것이 이미 반영됐거나 쓰면 안 되면 사건을 옮기고 작업을 끝낸 뒤 빈 값을 돌려준다.
     *
     * @param resumed 앞 시도가 쓴 결과를 모르는 채로 이어받았다
     */
    private Optional<PolicySnapshot> writableBase(ClaimedJob job, Progress progress, Change change, boolean resumed) {
        Optional<PolicySnapshot> read = readPolicy(job, change);
        if (read.isEmpty() && resumed) {
            return Optional.empty(); // 아직 모른다. 작업을 끝내지 않고 다음 시도에 맡긴다.
        }
        if (read.isPresent()) {
            String current = read.get().sha256();
            Optional<String> intended = policies.intendedSha256(Write.APPLY, progress.planId());
            if (intended.isPresent() && current.equals(intended.get())) {
                startConfirming(
                        job, progress, change, read.get(), "앞서 쓴 " + target.policyName() + "이 반영된 것을 확인. 켜지기를 기다림");
                return Optional.empty();
            }
            if (resumed && !current.equals(change.baseSha256())) {
                handOver(
                        job,
                        APPLYING,
                        "앞서 쓴 " + target.policyName() + "이 반영됐는지 알 수 없는데, 지금 정책이 적용 전과도 적용할 것과도 다름. 지금 정책 확인 필요");
                return Optional.empty();
            }
        }
        return unchangedBase(job, change, read);
    }

    /**
     * 정책을 쓰기 직전에, 사건과 lease가 그대로인지 확인하고 무엇을 쓰려는지 커밋한다. lease도 처음 길이로 늘린다.
     *
     * @return false면 쓰지 않는다. 작업은 끝냈다
     */
    private boolean intend(ClaimedJob job, Write write, Change change, String fromSha256, String toSha256) {
        return transaction.execute(status -> {
            if (lockWaiting(job).isEmpty()) {
                return false;
            }
            requireLease(job);
            if (!target.handles(change.assetId())) {
                // 대상이 설정에서 빠져 쓸 수 없다. 의도를 남기면 쓴 적 없는 정책을 썼는지 모른다고 적게 된다.
                throw new IllegalStateException(NO_ADAPTER + ": " + change.assetId());
            }
            policies.intend(write, planOf(job), job.incidentId(), change.assetId(), fromSha256, toSha256);
            return true;
        });
    }

    private Optional<Change> startApplying(ClaimedJob job) {
        Optional<ResponsePlans.LockedIncident> incident = lockWaiting(job);
        if (incident.isEmpty()) {
            return Optional.empty();
        }
        requireLease(job);
        String assetId = incident.get().targetAssetId();
        Optional<Change> change = target.changeOf(planOf(job));
        String obstacle = !target.handles(assetId)
                ? NO_ADAPTER
                : change.isEmpty()
                        ? "대응안에 " + target.policyName() + "에서 바꿀 내용이 없음"
                        : !change.get().assetId().equals(assetId) ? "대응을 정한 뒤 대상 자산이 바뀌어 적용하지 않음" : null;
        if (obstacle != null) {
            succeed(job);
            move(job, incident.get().state(), MANUAL_REQUIRED, obstacle);
            return Optional.empty();
        }
        if (incident.get().state() == APPLYING) { // 앞 시도가 자산을 잠그고 끝났다. 잠근 채로 이어 간다.
            return change;
        }
        IncidentTransitions.Result result =
                transitions.transition(job.incidentId(), APPROVED, APPLYING, ACTOR, "적용 시작");
        if (result == IncidentTransitions.Result.TARGET_BUSY) {
            succeed(job);
            jobs.enqueue(job.kind(), job.incidentId(), null, job.payload(), properties.busyRetryInterval());
            return Optional.empty();
        }
        requireApplied(result);
        return change;
    }

    /** 정할 때와 기준이 달라졌으면 쓰지 않는다. 지금 기준으로 다시 정해 새 대응안으로 승인받는다. */
    private void planAgain(ClaimedJob job, String changed) {
        UUID renewed = plans.renew(job.incidentId(), planOf(job));
        move(job, APPLYING, PROPOSED, "대응을 정한 뒤 " + changed + " 바뀌어 바꿀 규칙을 다시 정함");
        ResponseJobs.enqueue(jobs, target.jobPrefix() + PLAN, job.incidentId(), renewed);
    }

    private void startConfirming(
            ClaimedJob job, Progress progress, Change change, PolicySnapshot current, String reason) {
        finishWrite(job, Write.APPLY, change, current, appliedId -> {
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
            ClaimedJob job, Write write, Change change, PolicySnapshot current, Consumer<UUID> result) {
        transaction.executeWithoutResult(status -> {
            ResponsePlans.LockedIncident incident = plans.lock(job.incidentId()).orElseThrow();
            if (isWaitingFor(job, incident)) {
                succeed(job);
                result.accept(policies.add(write.done, change.assetId(), job.incidentId(), current));
                return;
            }
            // lease가 그대로면 작업도 끝낸다. 이미 잃었으면 사건을 옮긴 쪽이 끝냈다.
            jobs.fail(job.lease(), "incident is no longer waiting for this job: " + incident.state());
            if (!policies.recorded(write, planOf(job), current.sha256())) {
                policies.add(write.done, change.assetId(), job.incidentId(), current);
            }
            log.warn(
                    "{}을 쓰고 보니 사건이 이미 {} 상태다. 지금 정책 확인 필요. 사건 {}",
                    target.policyName(),
                    incident.state(),
                    job.incidentId());
        });
    }

    // ---- 반영 확인과 재검증

    private void confirm(ClaimedJob job, JobHeartbeat heartbeat) {
        Progress progress = progressOf(job);
        if (!isWaiting(job)) {
            return;
        }
        Revision applied = policies.revision(progress.appliedId());
        Step step = changeOf(progress).confirm(applied, progress, heartbeat::requireHeld);
        finish(job, () -> conclude(job, progress, VERIFYING, step));
    }

    private void reverify(ClaimedJob job) {
        Progress progress = progressOf(job);
        if (!isWaiting(job)) {
            return;
        }
        Revision applied = policies.revision(progress.appliedId());
        Step step = changeOf(progress).reverify(applied, progress);
        finish(job, () -> conclude(job, progress, VERIFYING, step));
    }

    // ---- 되돌리기

    /** 대상이 쓰기 전에 지금 정책을 읽어, 이미 되돌아갔으면 쓰지 않고 다른 변경이 끼어들었으면 거절한다. 그래서 앞 시도가 쓴 결과를 몰라도 그대로 다시 부른다. */
    private void rollback(ClaimedJob job) {
        Progress progress = progressOf(job);
        Revision applied = policies.revision(progress.appliedId());
        Revision before = policies.revision(progress.beforeId());
        Change change = changeOf(progress);
        boolean resumed =
                policies.intendedSha256(Write.ROLLBACK, progress.planId()).isPresent();
        if (!intend(
                job,
                Write.ROLLBACK,
                change,
                applied.policy().sha256(),
                before.policy().sha256())) {
            return;
        }
        ChangeResult result;
        try {
            result = change.rollback(applied.policy(), before.policy());
        } catch (RuntimeException e) {
            log.warn("{}을 되돌린 결과를 모른다. lease가 지나면 다음 시도가 지금 정책과 대조한다. 사건 {}", target.policyName(), job.incidentId(), e);
            return;
        }
        switch (result) {
            case ChangeResult.Applied restored ->
                finishWrite(job, Write.ROLLBACK, change, restored.current(), restoredId -> {
                    Optional<String> unfinished = change.unfinishedAfterRollback(progress);
                    if (unfinished.isPresent()) {
                        move(job, ROLLING_BACK, MANUAL_REQUIRED, "변경 전 정책으로 되돌림. " + unfinished.get());
                    } else {
                        move(job, ROLLING_BACK, ROLLED_BACK, "변경 전 정책으로 되돌림");
                    }
                });
            case ChangeResult.Conflict conflict ->
                handOver(
                        job,
                        ROLLING_BACK,
                        resumed
                                ? "앞서 " + target.policyName() + "을 되돌린 결과를 모르는데, 지금 정책이 우리가 적용한 것과 다름. 지금 정책 확인 필요"
                                : "적용한 뒤 다른 쪽이 " + target.policyName() + "을 바꿔 되돌리지 않음");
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

    /** 접두사를 뺀 작업 이름. */
    private String kindOf(ClaimedJob job) {
        return job.kind().substring(target.jobPrefix().length());
    }

    /** PLAN과 APPLY의 payload에는 이 값만 있고, 그 뒤 작업의 payload에도 들어 있다. */
    private static UUID planOf(ClaimedJob job) {
        return UUID.fromString(JSON.readTree(job.payload()).path("planId").asString());
    }

    private static Progress progressOf(ClaimedJob job) {
        return JSON.readValue(job.payload(), Progress.class);
    }

    private void next(String kind, ClaimedJob job, Progress progress, Duration delay) {
        jobs.enqueue(target.jobPrefix() + kind, job.incidentId(), null, JSON.writeValueAsString(progress), delay);
    }

    /** APPLY가 자산을 잠글 때 있던 것이라 그 뒤 작업에는 늘 있다. */
    private Change changeOf(Progress progress) {
        return target.changeOf(progress.planId()).orElseThrow();
    }

    /**
     * 대상이 재거나 기다린 결과를 반영한다. {@link #finish} 안에서 부른다.
     *
     * @param state 이 작업을 하는 동안의 사건 상태
     */
    private void conclude(ClaimedJob job, Progress progress, IncidentState state, Step step) {
        switch (step) {
            case Step.Next next -> next(nextOf(kindOf(job)), job, next.progress(), Duration.ZERO);
            case Step.Active active -> {
                audit.record(new AuditEntry(
                        ACTOR,
                        POLICY_ACTIVE,
                        "incident",
                        job.incidentId().toString(),
                        null,
                        null,
                        "정책을 쓴 지 약 " + seconds(active.sinceWrite()) + "초 뒤에 확인"));
                next(nextOf(kindOf(job)), job, active.progress(), Duration.ZERO);
            }
            case Step.Again again -> next(kindOf(job), job, progress, properties.confirmInterval());
            case Step.PlanAgain outdated -> planAgain(job, outdated.changed());
            case Step.RollBack worse -> {
                move(job, state, ROLLING_BACK, worse.reason());
                next(ROLLBACK, job, progress, Duration.ZERO);
            }
            case Step.HandOver person -> move(job, state, MANUAL_REQUIRED, person.reason());
            case Step.Resolved resolved -> move(job, state, RESOLVED, resolved.reason());
        }
    }

    /** 언제 썼는지 몰라 둘이 다르면 범위로 적는다. */
    private static String seconds(SinceWrite since) {
        long least = since.least().toSeconds();
        long most = since.most().toSeconds();
        return least == most ? String.valueOf(least) : least + "~" + most;
    }

    private static String nextOf(String kind) {
        return switch (kind) {
            case BASELINE -> CHANGE;
            case CONFIRM -> REVERIFY;
            default -> throw new IllegalStateException("no next job after " + kind);
        };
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

    private boolean isWaitingFor(ClaimedJob job, ResponsePlans.LockedIncident incident) {
        return waitingStates(kindOf(job)).contains(incident.state())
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

    /** 대상을 부르기 전에 본다. */
    private boolean isWaiting(ClaimedJob job) {
        return transaction.execute(status -> lockWaiting(job).isPresent());
    }

    /** 작업을 끝내고 결과를 반영한다. 사건이 이 작업을 더는 기다리지 않으면 작업만 끝낸다. */
    private void finish(ClaimedJob job, Runnable result) {
        if (Thread.currentThread().isInterrupted()) {
            // 앱이 꺼지고 있다. 대상을 부르던 호출이 끊긴 것을 대상의 실패로 적지 않고 다음 시도에 맡긴다.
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
