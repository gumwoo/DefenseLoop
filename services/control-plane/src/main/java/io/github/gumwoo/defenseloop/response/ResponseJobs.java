package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.incident.PlanApproved;
import io.github.gumwoo.defenseloop.incident.PlanProposed;
import io.github.gumwoo.defenseloop.jobs.JobQueue;
import java.util.Locale;
import java.util.UUID;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

/**
 * 대응 작업을 큐에 넣는다. 처리하는 것은 {@link ResponseWorker}다.
 *
 * <p>대응안 저장과 승인은 control-plane이 하고 작업 등록은 그 트랜잭션에 들어가야 한다. 그래서 WAF 실행기에서만 도는 워커와 나눴다.
 */
@Component
class ResponseJobs {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** PLAN과 APPLY 작업의 payload. */
    private record PlanRef(UUID planId) {}

    private final JobQueue jobs;

    ResponseJobs(JobQueue jobs) {
        this.jobs = jobs;
    }

    /** 대응안을 저장하는 트랜잭션에서 규칙을 정하는 작업을 넣는다. */
    @EventListener
    void enqueuePlan(PlanProposed proposed) {
        enqueue(jobs, ResponseWorker.PLAN, proposed.incidentId(), proposed.planId());
    }

    /** 승인과 같은 트랜잭션에서 적용 작업을 넣는다. 그래서 승인만 되고 작업이 없는 사건은 생기지 않는다. */
    @EventListener
    void enqueueApply(PlanApproved approved) {
        enqueue(jobs, ResponseWorker.APPLY, approved.incidentId(), approved.planId());
    }

    static void enqueue(JobQueue jobs, String kind, UUID incidentId, UUID planId) {
        jobs.enqueue(
                kind,
                incidentId,
                kind.toLowerCase(Locale.ROOT) + ":" + planId,
                JSON.writeValueAsString(new PlanRef(planId)));
    }
}
