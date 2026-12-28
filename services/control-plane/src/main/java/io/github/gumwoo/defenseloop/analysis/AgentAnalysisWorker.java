package io.github.gumwoo.defenseloop.analysis;

import static io.github.gumwoo.defenseloop.incident.IncidentState.MANUAL_REQUIRED;
import static io.github.gumwoo.defenseloop.incident.IncidentState.TRIAGED;

import io.github.gumwoo.defenseloop.analysis.AgentClient.Answered;
import io.github.gumwoo.defenseloop.analysis.AgentClient.NoAnswer;
import io.github.gumwoo.defenseloop.analysis.AgentClient.Reply;
import io.github.gumwoo.defenseloop.contract.AnalysisRequest;
import io.github.gumwoo.defenseloop.contract.EvidenceItem;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.incident.ResponsePlans.LockedIncident;
import io.github.gumwoo.defenseloop.jobs.ClaimedJob;
import io.github.gumwoo.defenseloop.jobs.JobHeartbeat;
import io.github.gumwoo.defenseloop.jobs.JobQueue;
import io.github.gumwoo.defenseloop.validation.PlanValidator;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.support.TaskUtils;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * 분석을 기다리는 사건(TRIAGED)을 분석 에이전트에게 묻는다. 규칙은 docs/design/analysis-agent.md를 따른다.
 *
 * <p>에이전트의 답은 모델이 쓴 신뢰하지 않는 값이고 {@link AnalysisIntake}가 검증한다. 끝내 답을 받지 못하면 정해 둔 규칙으로 분석한다.
 *
 * <p>전용 스레드 하나로 돈다. 역할 없이 띄우면 &#64;Scheduled는 WAF에 대응을 적용하고 되돌리는 워커와 스레드 하나를 나눠 쓰므로, 모델을 기다리는 동안 그 워커가 멈춘다.
 */
class AgentAnalysisWorker implements AutoCloseable {

    static final String ANALYZE = "ANALYZE";

    private static final Logger log = LoggerFactory.getLogger(AgentAnalysisWorker.class);
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Set<String> KINDS = Set.of(ANALYZE);

    /** @param triagedAt 이 분석을 기다리기 시작한 때. 다시 분석하게 된 사건에 늦게 끝난 옛 작업이 옛 답을 넣지 않게 한다 */
    record Payload(Instant triagedAt) {}

    private final String owner = "analysis:" + UUID.randomUUID();
    private final AgentClient agent;
    private final AgentConfiguration.Properties properties;
    private final JobQueue jobs;
    private final ResponsePlans plans;
    private final IncidentEvidence evidence;
    private final IncidentTransitions transitions;
    private final AnalysisIntake intake;
    private final PlanValidator validator;
    private final ModelCalls calls;
    private final JdbcClient jdbc;
    private final TransactionTemplate transaction;
    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(
            Thread.ofPlatform().name("agent-analysis").daemon().factory());

    AgentAnalysisWorker(
            AgentClient agent,
            AgentConfiguration.Properties properties,
            JobQueue jobs,
            ResponsePlans plans,
            IncidentEvidence evidence,
            IncidentTransitions transitions,
            AnalysisIntake intake,
            PlanValidator validator,
            ModelCalls calls,
            JdbcClient jdbc,
            TransactionTemplate transaction) {
        this.agent = agent;
        this.properties = properties;
        this.jobs = jobs;
        this.plans = plans;
        this.evidence = evidence;
        this.transitions = transitions;
        this.intake = intake;
        this.validator = validator;
        this.calls = calls;
        this.jdbc = jdbc;
        this.transaction = transaction;
    }

    @EventListener(ApplicationReadyEvent.class)
    void start() {
        // 예외가 밖으로 나가면 타이머가 조용히 멈춘다.
        timer.scheduleWithFixedDelay(
                TaskUtils.decorateTaskWithErrorHandler(this::poll, null, true),
                properties.interval().toMillis(),
                properties.interval().toMillis(),
                TimeUnit.MILLISECONDS);
    }

    @Override
    public void close() {
        timer.shutdownNow();
    }

    void poll() {
        enqueueWaiting();
        // 시도를 다 쓴 작업이 먼저다. 모델 서버가 멈춰 있으면 시도 하나가 몇 분이라, 밀린 작업의 시도가 다 끝날 때까지 아무 사건도 규칙 분석으로 가지 못한다.
        while (!Thread.currentThread().isInterrupted() && (giveUpNext() || analyzeNext())) {
            // 밀린 작업을 이어서 처리한다.
        }
    }

    /** 같은 사건이 다시 TRIAGED가 되면 새 작업이 되도록 옮긴 시각을 키에 넣는다. */
    private void enqueueWaiting() {
        record Waiting(UUID id, Instant since) {}
        jdbc.sql("SELECT id, state_changed_at FROM incident WHERE state = 'TRIAGED' ORDER BY state_changed_at, id")
                .query((rs, row) -> new Waiting(
                        rs.getObject("id", UUID.class),
                        rs.getObject("state_changed_at", OffsetDateTime.class).toInstant()))
                .list()
                .forEach(waiting -> jobs.enqueue(
                        ANALYZE,
                        waiting.id(),
                        "analyze:" + waiting.id() + ":" + waiting.since(),
                        JSON.writeValueAsString(new Payload(waiting.since()))));
    }

    // ---- 에이전트에게 묻기

    /** @return 처리한 작업이 있으면 true */
    private boolean analyzeNext() {
        Optional<ClaimedJob> claimed = jobs.claim(KINDS, owner, properties.lease());
        if (claimed.isEmpty()) {
            return false;
        }
        ClaimedJob job = claimed.get();
        try (JobHeartbeat heartbeat = jobs.startHeartbeat(job.lease(), properties.lease())) {
            Optional<AnalysisRequest> request = transaction.execute(status -> request(job));
            if (request.isPresent()) {
                Reply reply = agent.ask(request.get());
                if (!Thread.currentThread().isInterrupted()) { // 앱이 꺼지는 중이면 답을 받지 못한 것으로 적지 않는다.
                    receive(job, reply);
                }
            }
        }
        return true;
    }

    /** @return 물을 것이 없으면 빈 값. 작업은 끝냈다 */
    private Optional<AnalysisRequest> request(ClaimedJob job) {
        LockedIncident incident = lock(job);
        if (!isWaitingFor(job, incident)) {
            finish(jobs.fail(job.lease(), "incident is not waiting for this job"));
            return Optional.empty();
        }
        List<IncidentEvidence.Item> collected = evidence.collectedFor(job.incidentId());
        if (collected.isEmpty()) {
            finish(jobs.succeed(job.lease()));
            handOverWithoutEvidence(job.incidentId());
            return Optional.empty();
        }
        if (collected.stream().noneMatch(item -> item.source().equals("WAF_LOG"))) {
            // 에이전트의 지시문은 웹 공격만 다룬다. 문서 검색을 끈 에이전트는 이런 사건도 거절하지 않고 모델에게 묻는다.
            finish(jobs.succeed(job.lease()));
            analyzeByRules(job, incident, "WAF 규칙에 걸려 생긴 사건이 아니라서 에이전트에게 묻지 않음");
            return Optional.empty();
        }
        AnalysisRequest request = new AnalysisRequest();
        request.setIncidentId(job.incidentId().toString());
        request.setAssets(incident.sourceAssetId() == null ? List.of() : List.of(incident.sourceAssetId()));
        request.setTemplates(validator.choices(kindOf(incident.targetAssetId())));
        request.setEvidence(
                collected.stream().map(AgentAnalysisWorker::evidenceItem).toList());
        return Optional.of(request);
    }

    /** @return 대상이 정해지지 않았으면 null */
    private String kindOf(String assetId) {
        return jdbc.sql("SELECT kind FROM asset WHERE id = :id")
                .param("id", assetId)
                .query(String.class)
                .optional()
                .orElse(null);
    }

    private static EvidenceItem evidenceItem(IncidentEvidence.Item item) {
        EvidenceItem given = new EvidenceItem();
        given.setId(item.id());
        given.setSource(item.source());
        given.setContent(item.content());
        return given;
    }

    /** 작업, 사건, 기록을 한 트랜잭션에서 바꾼다. 작업만 끝나고 사건이 TRIAGED에 남으면 키가 같아서 다시 등록되지 않는다. */
    private void receive(ClaimedJob job, Reply reply) {
        transaction.executeWithoutResult(status -> {
            LockedIncident incident = lock(job);
            UUID accepted = null;
            if (!isWaitingFor(job, incident)) {
                finish(jobs.fail(job.lease(), "incident is not waiting for this job"));
            } else if (reply instanceof Answered answered) {
                finish(jobs.succeed(job.lease()));
                evidence.attachKnowledge(job.incidentId(), answered.response().getKnowledgeIds());
                intake.receive(job.incidentId(), answered.response().getOutput());
                accepted = lock(job).planId();
            } else if (reply instanceof NoAnswer none && none.refused()) {
                finish(jobs.fail(job.lease(), none.reason()));
                analyzeByRules(job, incident, "에이전트가 이 사건을 분석할 수 없음(" + none.reason() + ")");
            }
            // 답을 받지 못한 시도는 끝내지 않는다. lease가 지나면 다시 가져간다.
            calls.record(job, reply, accepted);
        });
    }

    // ---- 끝내 답을 받지 못한 작업

    /** 마지막 시도가 답을 받지 못했거나, 그 도중에 워커가 죽은 작업. */
    private boolean giveUpNext() {
        Optional<ClaimedJob> exhausted = jobs.findExhausted(KINDS);
        if (exhausted.isEmpty()) {
            return false;
        }
        ClaimedJob job = exhausted.get();
        try {
            transaction.executeWithoutResult(status -> giveUp(job));
            return true;
        } catch (RuntimeException e) {
            // 먼저 처리하는 자리라, 여기서 멈추면 다른 사건까지 분석하지 못한다. 다음에 다시 한다.
            log.warn("사건 {}을 규칙 분석으로 넘기지 못했다. 다음에 다시 한다", job.incidentId(), e);
            return false;
        }
    }

    private void giveUp(ClaimedJob job) {
        LockedIncident incident = lock(job);
        if (jobs.failExhausted(job.lease()) && isWaitingFor(job, incident)) {
            String attempts = job.lease().attempt() + "번 시도했지만 에이전트의 분석을 마치지 못함";
            analyzeByRules(job, incident, attempts);
        }
    }

    private void analyzeByRules(ClaimedJob job, LockedIncident incident, String why) {
        List<IncidentEvidence.Item> collected = evidence.collectedFor(job.incidentId());
        if (collected.isEmpty()) {
            handOverWithoutEvidence(job.incidentId());
            return;
        }
        intake.receive(job.incidentId(), RuleAnalysis.of(job.incidentId(), incident.sourceAssetId(), collected), why);
    }

    private void handOverWithoutEvidence(UUID incidentId) {
        transitions.transition(
                incidentId, TRIAGED, MANUAL_REQUIRED, AnalysisIntake.MODEL_ANALYSIS, AnalysisIntake.NO_EVIDENCE);
    }

    private LockedIncident lock(ClaimedJob job) {
        return plans.lock(job.incidentId()).orElseThrow();
    }

    private static boolean isWaitingFor(ClaimedJob job, LockedIncident incident) {
        Instant triagedAt = JSON.readValue(job.payload(), Payload.class).triagedAt();
        return incident.state() == TRIAGED && incident.stateChangedAt().equals(triagedAt);
    }

    /** lease를 잃었으면 이 시도가 한 일을 모두 되돌린다. */
    private static void finish(boolean finished) {
        if (!finished) {
            throw new IllegalStateException("lease is lost");
        }
    }
}
