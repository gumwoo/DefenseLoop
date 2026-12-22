package io.github.gumwoo.defenseloop.response;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.audit.AuditLog;
import io.github.gumwoo.defenseloop.execution.ChangeResult;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.Propagation;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.incident.PlanApproved;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.jobs.JobQueue;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;

/** 승인된 사건을 넣고 작업을 하나씩 돌린다. 스스로 도는 주기는 길게 잡아 끼어들지 않게 한다. */
@Import({TestcontainersConfiguration.class, ResponseWorkerTest.Waf.class})
@SpringBootTest(properties = "defenseloop.response.poll-interval=1h")
class ResponseWorkerTest {

    private static final PolicySnapshot EMPTY = new PolicySnapshot("{}", "any");
    private static final RuntimeException TIMEOUT = new IllegalStateException("timeout");

    @TestConfiguration(proxyBeanMethods = false)
    static class Waf {
        @Bean
        FakeWaf fakeWaf() {
            return new FakeWaf();
        }
    }

    record Incident(UUID id, UUID plan) {}

    record Job(String kind, String state) {}

    record Revision(String kind, String spec) {}

    @Autowired
    ResponseWorker worker;

    @Autowired
    FakeWaf waf;

    @Autowired
    JobQueue queue;

    @Autowired
    ResponsePlans plans;

    @Autowired
    IncidentTransitions transitions;

    @Autowired
    AuditLog audit;

    @Autowired
    PolicyRecords policies;

    @Autowired
    ResponseConfiguration.Properties properties;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    ApplicationEventPublisher events;

    @BeforeEach
    void clean() {
        waf.reset();
        jdbc.sql("DELETE FROM job").update();
        // 앞 테스트의 사건이 대상 자산을 잡고 있지 않게 한다.
        jdbc.sql("UPDATE incident SET state = 'MANUAL_REQUIRED'").update();
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, 'WAF_WEB_ACL', 'waf', 'LOCAL')"
                        + " ON CONFLICT DO NOTHING")
                .param(FakeWaf.ASSET)
                .update();
    }

    // ---- 적용

    @Test
    void approvedChangeIsWrittenAndConfirmed() {
        Incident incident = approved();

        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(waf.current().spec()).isEqualTo("{\"BLOCK\":\"[941100, 941110]\"}");
        assertThat(revisions(incident))
                .containsExactly(
                        new Revision("BEFORE_CHANGE", "{}"),
                        new Revision("APPLIED", "{\"BLOCK\":\"[941100, 941110]\"}"));
        assertThat(jobs()).containsExactly(new Job("APPLY", "SUCCEEDED"), new Job("CONFIRM_PROPAGATION", "READY"));

        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING"); // 재검증은 아직 없다.
        assertThat(jobs()).containsExactly(new Job("APPLY", "SUCCEEDED"), new Job("CONFIRM_PROPAGATION", "SUCCEEDED"));
        assertThat(history(incident))
                .map(line -> line.replaceAll("약 \\d+초", "약 N초"))
                .containsExactly(
                        "INCIDENT_TRANSITION APPLYING 적용 시작",
                        "INCIDENT_TRANSITION VERIFYING WAF 정책 변경. 켜지기를 기다림",
                        "POLICY_ACTIVE null 정책을 바꾼 지 약 N초 뒤에 확인");
    }

    @Test
    void policyChangedAfterPlanningIsNotOverwritten() {
        Incident incident = approved();
        waf.changeOutside("{\"someone\":\"else\"}");

        runDue();

        assertThat(waf.writes).isEmpty();
        assertHandedOver(incident, "대응을 정한 뒤 WAF 정책이 바뀌어 적용하지 않음");
        assertThat(revisions(incident)).isEmpty();
    }

    @Test
    void conflictIsRetriedOnceWhenThePolicyIsStillTheSame() {
        Incident incident = approved();
        waf.nextChange(ChangeResult.Conflict::new);

        runDue();

        assertThat(waf.writes).containsExactly("apply", "apply");
        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
    }

    @Test
    void conflictWithAnotherChangeIsNotRetried() {
        Incident incident = approved();
        waf.nextChange(() -> {
            waf.changeOutside("{\"someone\":\"else\"}");
            return new ChangeResult.Conflict();
        });

        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertHandedOver(incident, "대응을 정한 뒤 WAF 정책이 바뀌어 적용하지 않음");
    }

    @Test
    void secondConflictIsHandedOver() {
        Incident incident = approved();
        waf.nextChange(ChangeResult.Conflict::new);
        waf.nextChange(ChangeResult.Conflict::new);

        runDue();

        assertThat(waf.writes).containsExactly("apply", "apply");
        assertHandedOver(incident, "다른 쪽이 WAF 정책을 함께 바꾸고 있어 적용하지 않음");
    }

    @Test
    void changeThatCannotBeAppliedIsHandedOver() {
        Incident incident = approved();
        waf.nextChange(() -> new ChangeResult.NotApplicable("이유"));

        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertHandedOver(incident, "지금 정책에 적용할 수 없음: 이유");
    }

    @Test
    void unreadablePolicyIsNotChanged() {
        Incident incident = approved();
        waf.failRead(TIMEOUT);

        runDue();

        assertThat(waf.writes).isEmpty();
        assertHandedOver(incident, "WAF 정책을 읽지 못해 적용하지 않음");
    }

    @Test
    void unknownResultIsNotRetriedAndKeepsThePolicyToRestore() {
        Incident incident = approved();
        waf.nextChange(fail());

        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertHandedOver(incident, "WAF 정책이 바뀌었는지 알 수 없음. 지금 정책 확인 필요");
        assertThat(revisions(incident)).containsExactly(new Revision("BEFORE_CHANGE", "{}"));
    }

    @Test
    void planWithoutChangeIsHandedOver() {
        Incident incident = approve(insertIncident(FakeWaf.ASSET));

        runDue();

        assertHandedOver(incident, "대응안에 WAF 정책에서 바꿀 내용이 없음");
    }

    @Test
    void targetWithoutAdapterIsHandedOver() {
        String other = "asset-" + UUID.randomUUID();
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, 'WAF_WEB_ACL', 'other', 'AWS')")
                .param(other)
                .update();
        Incident incident = approve(withChange(insertIncident(other)));

        runDue();

        assertThat(waf.writes).isEmpty();
        assertHandedOver(incident, "대상 자산을 바꿀 실행기가 없음");
    }

    /** 처음 상태의 정책은 어느 WAF나 같아서 해시로는 거르지 못한다. */
    @Test
    void changePlannedForAnotherAssetIsNotWritten() {
        String other = "asset-" + UUID.randomUUID();
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, 'WAF_WEB_ACL', 'other', 'AWS')")
                .param(other)
                .update();
        Incident incident = approve(withChange(insertIncident(other)));
        jdbc.sql("UPDATE incident SET target_asset_id = ? WHERE id = ?")
                .params(FakeWaf.ASSET, incident.id())
                .update();

        runDue();

        assertThat(waf.writes).isEmpty();
        assertHandedOver(incident, "대응을 정한 뒤 대상 자산이 바뀌어 적용하지 않음");
    }

    @Test
    void busyTargetIsTriedAgainLater() {
        Incident first = approved();
        runDue();
        assertThat(stateOf(first)).isEqualTo("VERIFYING");
        Incident second = approve(withChange(insertIncident(FakeWaf.ASSET), waf.current()));

        runDue();

        assertThat(stateOf(second)).isEqualTo("APPROVED");
        assertThat(waf.writes).hasSize(1);
        assertThat(jobsOf(second)).containsExactly(new Job("APPLY", "SUCCEEDED"), new Job("APPLY", "READY"));
        assertThat(delayOfReadyJob("APPLY")).isEqualTo(properties.busyRetryInterval());

        setState(first, "RESOLVED");
        makeDue();
        runDue();

        assertThat(stateOf(second)).isEqualTo("VERIFYING");
        assertThat(waf.writes).hasSize(2);
    }

    @Test
    void sameApprovalIsEnqueuedOnce() {
        approve(approved());

        assertThat(jobs()).containsExactly(new Job("APPLY", "READY"));
    }

    /** 잘못된 값이면 정책을 쓴 뒤에야 작업 등록이 실패한다. 그래서 시작할 때 막는다. */
    @Test
    void intervalsMustBePositive() {
        Duration ok = Duration.ofSeconds(1);
        for (Duration wrong : List.of(Duration.ZERO, Duration.ofSeconds(-5))) {
            assertThatThrownBy(() -> new ResponseConfiguration.Properties(wrong, ok, ok))
                    .hasMessageContaining("confirm-interval");
            assertThatThrownBy(() -> new ResponseConfiguration.Properties(ok, wrong, ok))
                    .hasMessageContaining("max-propagation-wait");
            assertThatThrownBy(() -> new ResponseConfiguration.Properties(ok, ok, wrong))
                    .hasMessageContaining("busy-retry-interval");
        }
    }

    /** 기다리는 사이 사람이 중단하고, 다시 분석한 대응안을 승인했다. 옛 대응안의 작업은 쓰지 않아야 한다. */
    @Test
    void jobOfAReplacedPlanDoesNothing() {
        Incident old = approved();
        UUID newPlan = insertPlan(old.id(), FakeWaf.ASSET);
        jdbc.sql("UPDATE incident SET analysis_result_id = ? WHERE id = ?")
                .params(newPlan, old.id())
                .update();

        runDue();

        assertThat(waf.writes).isEmpty();
        assertThat(stateOf(old)).isEqualTo("APPROVED");
        assertThat(jobs()).containsExactly(new Job("APPLY", "FAILED"));
    }

    @Test
    void jobOfAnIncidentStoppedByAPersonDoesNothing() {
        Incident incident = approved();
        setState(incident, "MANUAL_REQUIRED");

        runDue();

        assertThat(waf.writes).isEmpty();
        assertThat(jobs()).containsExactly(new Job("APPLY", "FAILED"));
    }

    /** 정책을 쓰는 사이 다른 시도가 작업을 가져갔다. 이 시도의 결과로 사건을 옮기면 안 된다. */
    @Test
    void resultOfALostLeaseIsNotRecorded() {
        Incident incident = approved();
        waf.nextChange(() -> {
            jdbc.sql("UPDATE job SET attempt = attempt + 1").update();
            return new ChangeResult.Applied(waf.current());
        });

        assertThatThrownBy(() -> worker.runNext())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("lease is lost");

        assertThat(stateOf(incident)).isEqualTo("APPLYING");
        assertThat(revisions(incident)).containsExactly(new Revision("BEFORE_CHANGE", "{}"));
        assertThat(jobs()).containsExactly(new Job("APPLY", "RUNNING"));
    }

    /** 바꿀 WAF가 설정되지 않은 환경에서는 승인된 사건과 작업을 그대로 둔다. */
    @Test
    void workerWithoutAnyWafLeavesTheJobs() {
        Incident incident = approved();

        new ResponseWorker(queue, plans, transitions, audit, policies, List.of(), properties, transaction).poll();

        assertThat(stateOf(incident)).isEqualTo("APPROVED");
        assertThat(jobs()).containsExactly(new Job("APPLY", "READY"));

        worker.poll();
        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
    }

    // ---- 승인과 작업 등록

    @Test
    void approvalAndJobAreCommittedTogether() {
        Incident incident = withChange(insertIncident(FakeWaf.ASSET));

        transaction.executeWithoutResult(status -> {
            events.publishEvent(new PlanApproved(incident.id(), incident.plan()));
            assertThat(jobs()).containsExactly(new Job("APPLY", "READY"));
            status.setRollbackOnly();
        });

        assertThat(jobs()).isEmpty();
    }

    /** 사건이 없는 승인 이벤트는 외래 키에 걸린다. 받는 쪽의 실패가 발행한 쪽까지 올라와야 승인도 롤백된다. */
    @Test
    void failureToEnqueueReachesTheApproval() {
        assertThatThrownBy(() -> events.publishEvent(new PlanApproved(UUID.randomUUID(), UUID.randomUUID())))
                .isInstanceOf(DataAccessException.class);
    }

    // ---- 반영 확인

    /** 최대 대기 시간(5분)이 지나기 직전까지는 되돌리지 않는다. */
    @Test
    void pendingPolicyIsCheckedAgain() {
        Incident incident = appliedBefore("4 minutes 30 seconds");
        waf.propagation(() -> Propagation.PENDING);

        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(jobs())
                .containsExactly(
                        new Job("APPLY", "SUCCEEDED"),
                        new Job("CONFIRM_PROPAGATION", "SUCCEEDED"),
                        new Job("CONFIRM_PROPAGATION", "READY"));
        assertThat(delayOfReadyJob("CONFIRM_PROPAGATION")).isEqualTo(properties.confirmInterval());
        assertThat(waf.writes).containsExactly("apply");
    }

    @Test
    void failedCheckIsTreatedAsPending() {
        Incident incident = applied();
        waf.propagation(() -> {
            throw TIMEOUT;
        });

        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(jobs()).last().isEqualTo(new Job("CONFIRM_PROPAGATION", "READY"));
    }

    @Test
    void policyChangedWhileWaitingIsLeftAlone() {
        Incident incident = applied();
        waf.propagation(() -> Propagation.CHANGED);

        makeDue();
        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertHandedOver(incident, "켜지기를 기다리는 동안 다른 쪽이 WAF 정책을 바꿈");
    }

    @Test
    void confirmationOfAnIncidentStoppedByAPersonDoesNothing() {
        Incident incident = appliedLongAgo();
        setState(incident, "MANUAL_REQUIRED");
        waf.propagation(() -> Propagation.PENDING);

        makeDue();
        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertThat(jobs()).last().isEqualTo(new Job("CONFIRM_PROPAGATION", "FAILED"));
    }

    // ---- 되돌리기

    @Test
    void policyThatNeverBecomesActiveIsRolledBackAndHandedOver() {
        Incident incident = appliedLongAgo();
        waf.propagation(() -> Propagation.PENDING);

        makeDue();
        runDue();

        assertThat(waf.current().spec()).isEqualTo("{}");
        assertThat(revisions(incident)).last().isEqualTo(new Revision("ROLLED_BACK", "{}"));
        assertThat(history(incident))
                .endsWith(
                        "INCIDENT_TRANSITION ROLLING_BACK 바꾼 정책이 켜진 것을 최대 대기 시간 안에 확인하지 못함",
                        "INCIDENT_TRANSITION MANUAL_REQUIRED 변경 전 정책으로 되돌림. 원인 확인 필요");
        assertThat(jobs()).last().isEqualTo(new Job("ROLLBACK", "SUCCEEDED"));
    }

    @Test
    void rollbackOfAnIncidentStoppedByAPersonDoesNothing() {
        Incident incident = appliedLongAgo();
        waf.propagation(() -> Propagation.PENDING);
        makeDue();
        assertThat(worker.runNext()).isTrue();
        assertThat(stateOf(incident)).isEqualTo("ROLLING_BACK");
        setState(incident, "MANUAL_REQUIRED");

        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertThat(jobs()).last().isEqualTo(new Job("ROLLBACK", "FAILED"));
    }

    @Test
    void latePolicyIsKeptWhenItIsActive() {
        Incident incident = appliedLongAgo();

        makeDue();
        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
    }

    @Test
    void rollbackDoesNotOverwriteAnotherChange() {
        Incident incident = appliedLongAgo();
        waf.propagation(() -> Propagation.PENDING);
        waf.nextChange(ChangeResult.Conflict::new);

        makeDue();
        runDue();

        assertThat(waf.writes).containsExactly("apply", "rollback");
        assertHandedOver(incident, "적용한 뒤 다른 쪽이 WAF 정책을 바꿔 되돌리지 않음");
    }

    @Test
    void unknownRollbackResultIsHandedOver() {
        Incident incident = appliedLongAgo();
        waf.propagation(() -> Propagation.PENDING);
        waf.nextChange(fail());

        makeDue();
        runDue();

        assertHandedOver(incident, "WAF 정책을 되돌렸는지 알 수 없음. 지금 정책 확인 필요");
    }

    // ---- 준비

    private static Supplier<ChangeResult> fail() {
        return () -> {
            throw TIMEOUT;
        };
    }

    private Incident approved() {
        return approve(withChange(insertIncident(FakeWaf.ASSET)));
    }

    private Incident applied() {
        Incident incident = approved();
        runDue();
        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        return incident;
    }

    /** 정책을 쓴 지 최대 대기 시간(5분)이 지난 사건. */
    private Incident appliedLongAgo() {
        return appliedBefore("5 minutes");
    }

    /** 정책을 쓴 지 age가 지난 사건. 정책 사양은 고칠 수 없으므로, 그때 적용한 행을 새로 넣고 작업이 그 행을 보게 한다. */
    private Incident appliedBefore(String age) {
        Incident incident = applied();
        jdbc.sql("""
                        WITH old AS (
                            INSERT INTO policy_revision
                                (asset_id, incident_id, kind, spec, spec_sha256, lock_token, created_at)
                            SELECT asset_id, incident_id, kind, spec, spec_sha256, lock_token, now() - CAST(:age AS interval)
                            FROM policy_revision
                            WHERE incident_id = :incident AND kind = 'APPLIED'
                            RETURNING id
                        )
                        UPDATE job SET payload = jsonb_set(payload, '{appliedId}', to_jsonb(old.id::text))
                        FROM old
                        WHERE job.incident_id = :incident AND job.kind = 'CONFIRM_PROPAGATION'
                        """).param("incident", incident.id()).param("age", age).update();
        return incident;
    }

    private Incident insertIncident(String target) {
        UUID id = jdbc.sql("INSERT INTO incident (dedup_key, title, state, target_asset_id)"
                        + " VALUES (?, 'test', 'APPROVED', ?) RETURNING id")
                .params(UUID.randomUUID().toString(), target)
                .query(UUID.class)
                .single();
        UUID plan = insertPlan(id, target);
        jdbc.sql("UPDATE incident SET analysis_result_id = ? WHERE id = ?")
                .params(plan, id)
                .update();
        return new Incident(id, plan);
    }

    private UUID insertPlan(UUID incident, String target) {
        return jdbc.sql("INSERT INTO analysis_result (incident_id, raw, target_asset_id) VALUES (?, '{}', ?)"
                        + " RETURNING id")
                .params(incident, target)
                .query(UUID.class)
                .single();
    }

    private Incident withChange(Incident incident) {
        return withChange(incident, EMPTY);
    }

    private Incident withChange(Incident incident, PolicySnapshot base) {
        jdbc.sql("INSERT INTO policy_change (analysis_result_id, asset_id, rule_action, rule_ids, base_sha256)"
                        + " SELECT ?, target_asset_id, 'BLOCK', '{941100,941110,941100}', ? FROM incident WHERE id = ?")
                .params(incident.plan(), base.sha256(), incident.id())
                .update();
        return incident;
    }

    private Incident approve(Incident incident) {
        events.publishEvent(new PlanApproved(incident.id(), incident.plan()));
        return incident;
    }

    /** 실행할 때가 된 작업을 모두 돌린다. */
    private void runDue() {
        for (int i = 0; i < 10; i++) {
            if (!worker.runNext()) {
                return;
            }
        }
        throw new AssertionError("jobs never end");
    }

    private void makeDue() {
        jdbc.sql("UPDATE job SET run_after = now() WHERE state = 'READY'").update();
    }

    private void setState(Incident incident, String state) {
        jdbc.sql("UPDATE incident SET state = ? WHERE id = ?")
                .params(state, incident.id())
                .update();
    }

    // ---- 확인

    /** 기다리는 작업을 등록할 때 미룬 시간. 두 시각은 같은 트랜잭션의 now()다. */
    private Duration delayOfReadyJob(String kind) {
        return jdbc.sql("SELECT extract(epoch FROM run_after - created_at)::bigint FROM job"
                        + " WHERE state = 'READY' AND kind = ?")
                .param(kind)
                .query((rs, row) -> Duration.ofSeconds(rs.getLong(1)))
                .single();
    }

    /** 사람에게 넘기고 작업을 남기지 않았는지 본다. */
    private void assertHandedOver(Incident incident, String reason) {
        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(history(incident)).last().isEqualTo("INCIDENT_TRANSITION MANUAL_REQUIRED " + reason);
        assertThat(jobs()).extracting(Job::state).containsOnly("SUCCEEDED");
    }

    private String stateOf(Incident incident) {
        return jdbc.sql("SELECT state FROM incident WHERE id = ?")
                .param(incident.id())
                .query(String.class)
                .single();
    }

    private List<Job> jobs() {
        return jdbc.sql("SELECT kind, state FROM job ORDER BY created_at")
                .query(Job.class)
                .list();
    }

    private List<Job> jobsOf(Incident incident) {
        return jdbc.sql("SELECT kind, state FROM job WHERE incident_id = ? ORDER BY created_at")
                .param(incident.id())
                .query(Job.class)
                .list();
    }

    private List<Revision> revisions(Incident incident) {
        return jdbc.sql(
                        "SELECT kind, spec::text AS spec, lock_token FROM policy_revision WHERE incident_id = ? ORDER BY"
                                + " created_at")
                .param(incident.id())
                .query((rs, row) -> new Revision(
                        rs.getString("kind"),
                        new PolicySnapshot(rs.getString("spec"), rs.getString("lock_token")).spec()))
                .list();
    }

    private List<String> history(Incident incident) {
        return jdbc.sql("SELECT action, to_state, reason FROM audit_log WHERE subject_id = ? ORDER BY id")
                .param(incident.id().toString())
                .query((rs, row) ->
                        rs.getString("action") + " " + rs.getString("to_state") + " " + rs.getString("reason"))
                .list();
    }
}
