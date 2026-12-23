package io.github.gumwoo.defenseloop.response;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.audit.AuditLog;
import io.github.gumwoo.defenseloop.execution.ChangeResult;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.Propagation;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.incident.PlanApproved;
import io.github.gumwoo.defenseloop.incident.PlanProposed;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.jobs.JobQueue;
import io.github.gumwoo.defenseloop.validation.ResponseTemplate;
import io.github.gumwoo.defenseloop.waflog.RequestRules;
import io.github.gumwoo.defenseloop.waflog.SimulatedWaf;
import io.github.gumwoo.defenseloop.waflog.WafLogFormat;
import io.github.gumwoo.defenseloop.waflog.WafLogIngest;
import io.github.gumwoo.defenseloop.waflog.WafLogSource;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.io.UncheckedIOException;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.Resource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;

/** 대응안이나 승인된 사건을 넣고 작업을 하나씩 돌린다. 스스로 도는 주기는 길게 잡아 끼어들지 않게 한다. */
@Import({TestcontainersConfiguration.class, ResponseWorkerTest.Waf.class})
@SpringBootTest(
        properties = {
            "defenseloop.response.poll-interval=1h",
            "defenseloop.response.max-rule-changes=3",
            "defenseloop.response.request-set=classpath:small-request-set/manifest.json",
            "defenseloop.response.normal-request-rules.asset-fake-waf=classpath:normal-request-rules.json"
        })
class ResponseWorkerTest {

    private static final PolicySnapshot EMPTY = new PolicySnapshot("{}", "any");
    private static final RuntimeException TIMEOUT = new IllegalStateException("timeout");

    @TestConfiguration(proxyBeanMethods = false)
    static class Waf {
        @Bean
        FakeWaf fakeWaf() {
            return new FakeWaf();
        }

        @Bean
        WafLogSource fakeWafLogs(FakeWaf waf, WafLogIngest ingest) {
            return waf.traffic.logs(FakeWaf.ASSET, ingest);
        }
    }

    record Incident(UUID id, UUID plan) {}

    record Job(String kind, String state) {}

    record Revision(String kind, String spec) {}

    record Change(
            String assetId,
            String action,
            List<String> ruleIds,
            List<String> keptRuleIds,
            int uncoveredRequests,
            String baseSha256) {}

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
    RulePlanner planner;

    @Autowired
    Replays replays;

    @Autowired
    WafLogSource logs;

    @Autowired
    RequestRules requestRules;

    @Autowired
    WafLogIngest wafLog;

    @Autowired
    Environment environment;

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

    // ---- 바꿀 규칙 정하기

    @Test
    void proposedPlanGetsItsRulesAndWaitsForApproval() {
        Incident incident = proposed("911100", "942100", "942190", "942270", "980170");

        runDue();

        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
        assertThat(changes(incident))
                .containsExactly(new Change(
                        FakeWaf.ASSET,
                        "BLOCK",
                        List.of("942190", "942270"),
                        List.of("911100", "942100"),
                        0,
                        waf.current().sha256()));
        assertThat(history(incident)).containsExactly("INCIDENT_TRANSITION VALIDATED 바꿀 규칙 2개를 정함");
        assertThat(waf.writes).isEmpty();
        assertThat(jobs()).containsExactly(new Job("PLAN", "SUCCEEDED"));

        approve(incident);
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(waf.current().spec()).isEqualTo("{\"BLOCK\":\"[942190, 942270]\"}");
    }

    /** 승인하는 사람이 사건의 요청이 모두 막힌다고 읽으면 안 된다. */
    @Test
    void approverIsToldHowManyRequestsStillPass() {
        Incident incident = proposed("942270");
        Incident other = proposed("942100");
        jdbc.sql("INSERT INTO incident_evidence (incident_id, evidence_id) VALUES (?, ?)")
                .params(incident.id(), "ev-waf-" + other.id())
                .update();

        runDue();

        assertThat(changes(incident))
                .extracting(Change::ruleIds, Change::uncoveredRequests)
                .containsExactly(tuple(List.of("942270"), 1));
        assertThat(history(incident))
                .containsExactly("INCIDENT_TRANSITION VALIDATED 바꿀 규칙 1개를 정함. 사건의 요청 1건은 바꿔도 계속 통과함");
    }

    /** 모델이 고른 템플릿은 방향을 정한다. */
    @Test
    void falsePositiveLowersTheRuleThatStoppedTheRequest() {
        waf.changeOutside("{\"BLOCK\":\"[942100, 942270]\"}");
        Incident incident = proposedAsFalsePositive("942100");

        runDue();

        assertThat(changes(incident))
                .containsExactly(new Change(
                        FakeWaf.ASSET,
                        "COUNT",
                        List.of("942100"),
                        List.of(),
                        0,
                        waf.current().sha256()));

        approve(incident);
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(waf.current().spec()).isEqualTo("{\"COUNT\":\"[942100]\"}");
    }

    /** 사건에 붙지 않은 요청이나 WAF 로그가 아닌 근거로 규칙을 정하면 안 된다. */
    @Test
    void onlyRequestsAttachedToTheIncidentCount() {
        proposed("941100");
        jdbc.sql("DELETE FROM job").update();
        Incident incident = proposed();

        runDue();

        assertThat(changes(incident)).isEmpty();
        assertHandedOver(incident, "사건의 요청에 걸린 탐지 규칙이 없음");
    }

    @Test
    void planWithoutAnyWafLogIsHandedOver() {
        Incident incident = insertIncident(FakeWaf.ASSET, "PROPOSED");
        propose(incident);

        runDue();

        assertHandedOver(incident, "WAF를 통과한 요청의 기록이 사건에 없음");
    }

    @Test
    void tooManyRulesAreHandedOver() {
        Incident allowed = proposed("941100", "941110", "941160");
        runDue();
        assertThat(stateOf(allowed)).isEqualTo("VALIDATED");

        Incident incident = proposed("941100", "941110", "941160", "941390");
        runDue();

        assertThat(changes(incident)).isEmpty();
        assertHandedOver(incident, "한 번에 바꿀 수 있는 규칙은 3개까지인데 4개를 바꿔야 함");
    }

    @Test
    void rulesAreNotChosenOnAPolicyThatSomeoneElseWrote() {
        waf.changeOutside("{\"someone\":\"else\"}");
        Incident incident = proposed("942270");

        runDue();

        assertHandedOver(incident, "실행기가 쓰지 않은 내용이 정책에 있어 바꿀 규칙을 정하지 않음");
    }

    @Test
    void rulesAreNotChosenWithoutThePolicy() {
        waf.beforeRead(() -> {
            throw TIMEOUT;
        });
        Incident incident = proposed("942270");

        runDue();

        assertHandedOver(incident, "WAF 정책을 읽지 못해 바꿀 규칙을 정하지 못함");
    }

    @Test
    void planForATargetWithoutAdapterIsHandedOver() {
        Incident incident = insertIncident(insertAsset(), "PROPOSED");
        propose(incident);

        runDue();

        assertHandedOver(incident, "대상 자산을 바꿀 실행기가 없음");
    }

    @Test
    void planJobOfAReplacedPlanDoesNothing() {
        Incident old = proposed("942270");
        replacePlan(old);

        runDue();

        assertThat(stateOf(old)).isEqualTo("PROPOSED");
        assertThat(changes(old)).isEmpty();
        assertThat(jobs()).containsExactly(new Job("PLAN", "FAILED"));
    }

    /** WAF를 읽는 동안에는 사건을 잠그지 않는다. 그사이 사람이 멈췄으면 결과를 버린다. */
    @Test
    void incidentStoppedWhileThePolicyIsReadStaysStopped() {
        Incident incident = proposed("942270");
        waf.beforeRead(() -> setState(incident, "MANUAL_REQUIRED"));

        runDue();

        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(changes(incident)).isEmpty();
        assertThat(jobs()).containsExactly(new Job("PLAN", "FAILED"));
    }

    @Test
    void incidentStoppedWhileThePolicyCannotBeReadStaysStopped() {
        Incident incident = proposed("942270");
        waf.beforeRead(() -> {
            setState(incident, "MANUAL_REQUIRED");
            throw TIMEOUT;
        });

        runDue();

        assertThat(history(incident)).isEmpty();
        assertThat(jobs()).containsExactly(new Job("PLAN", "FAILED"));
    }

    @Test
    void planOfALostLeaseIsNotRecorded() {
        Incident incident = proposed("942270");
        waf.beforeRead(() -> jdbc.sql("UPDATE job SET attempt = attempt + 1").update());

        assertThatThrownBy(() -> worker.runNext())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("lease is lost");

        assertThat(stateOf(incident)).isEqualTo("PROPOSED");
        assertThat(changes(incident)).isEmpty();
    }

    /** 대응안이 저장됐는데 규칙을 정하는 작업이 없으면 사건이 PROPOSED에 갇힌다. */
    @Test
    void failureToEnqueueThePlanReachesTheAnalysis() {
        assertThatThrownBy(() -> events.publishEvent(new PlanProposed(UUID.randomUUID(), UUID.randomUUID())))
                .isInstanceOf(DataAccessException.class);
    }

    /** 허용 목록에는 있는데 계산이 없는 템플릿은 늘 사람에게 넘어간다. 목록과 계산을 함께 고치게 한다. */
    @Test
    void everyAllowedTemplateHasAWayToChooseRules() {
        List<ResponseTemplate> allowed = Binder.get(environment)
                .bind("defenseloop.validation.templates", Bindable.listOf(ResponseTemplate.class))
                .get();

        assertThat(allowed)
                .extracting(ResponseTemplate::id)
                .containsExactlyInAnyOrderElementsOf(RulePlanner.ACTION_OF_TEMPLATE.keySet());
        assertThat(planner.plan(UUID.randomUUID(), "unknown-v1", waf, EMPTY))
                .isEqualTo(new RulePlanner.Plan.NoChange("이 템플릿으로 바꿀 규칙을 정하는 방법이 없음"));
    }

    /** 기준이 없는 것을 비어 있는 것으로 보면 정상 요청에 걸리는 규칙까지 차단하게 된다. */
    @Test
    void wafWithoutRulesOfNormalRequestsDoesNotStart() {
        assertThatThrownBy(() -> new NormalRequestRules(withNormalRules(Map.of()), List.of(waf)))
                .hasMessageContaining("no file for asset-fake-waf");
        assertThatThrownBy(() -> new NormalRequestRules(
                        withNormalRules(Map.of(FakeWaf.ASSET, new ByteArrayResource("{}".getBytes()))), List.of(waf)))
                .hasMessageContaining("no rules in");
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
        assertThat(jobs())
                .containsExactly(
                        new Job("APPLY", "SUCCEEDED"),
                        new Job("BASELINE", "SUCCEEDED"),
                        new Job("CHANGE_POLICY", "SUCCEEDED"),
                        new Job("CONFIRM_PROPAGATION", "READY"));

        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("RESOLVED");
        assertThat(jobs())
                .containsExactly(
                        new Job("APPLY", "SUCCEEDED"),
                        new Job("BASELINE", "SUCCEEDED"),
                        new Job("CHANGE_POLICY", "SUCCEEDED"),
                        new Job("CONFIRM_PROPAGATION", "SUCCEEDED"),
                        new Job("REVERIFY", "SUCCEEDED"));
        assertThat(history(incident))
                .map(line -> line.replaceAll("약 \\d+초", "약 N초"))
                .containsExactly(
                        "INCIDENT_TRANSITION APPLYING 적용 시작",
                        "INCIDENT_TRANSITION VERIFYING WAF 정책 변경. 켜지기를 기다림",
                        "POLICY_ACTIVE null 정책을 바꾼 지 약 N초 뒤에 확인",
                        "INCIDENT_TRANSITION RESOLVED 재검증 통과: 정상 요청 2건 모두 통과, 공격 요청 3건 가운데 차단 0 → 1건");
    }

    @Test
    void policyChangedAfterApprovalIsPlannedAndApprovedAgain() {
        Incident incident = proposed("942190", "942270");
        runDue();
        approve(incident);
        waf.changeOutside("{\"BLOCK\":\"[941100]\"}");

        runDue();

        assertThat(waf.writes).isEmpty();
        assertThat(revisions(incident)).isEmpty();
        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
        assertThat(history(incident))
                .endsWith(
                        "INCIDENT_TRANSITION APPLYING 적용 시작",
                        "INCIDENT_TRANSITION PROPOSED 대응을 정한 뒤 WAF 정책이 바뀌어 바꿀 규칙을 다시 정함",
                        "INCIDENT_TRANSITION VALIDATED 바꿀 규칙 2개를 정함");
        Incident renewed = withCurrentPlan(incident);
        assertThat(renewed.plan()).isNotEqualTo(incident.plan());
        assertThat(jdbc.sql("""
                        SELECT count(*) FROM analysis_result a JOIN analysis_result b USING (incident_id, raw, target_asset_id, received_at, analyzer)
                        WHERE a.id = ? AND b.id = ?
                        """)
                        .params(incident.plan(), renewed.plan())
                        .query(Integer.class)
                        .single())
                .isEqualTo(1);
        assertThat(changes(renewed))
                .containsExactly(new Change(
                        FakeWaf.ASSET,
                        "BLOCK",
                        List.of("942190", "942270"),
                        List.of(),
                        0,
                        waf.current().sha256()));

        approve(renewed);
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
    }

    /** 승인을 기다리는 사이 새로 알게 된 오탐이 목록에 들어올 수 있다. 정책은 그대로라 해시로는 알 수 없다. */
    @Test
    void ruleThatNormalRequestsTurnedOutToHitIsNotBlocked() {
        Incident incident = decidedEarlier(proposed("942100", "942270"), "BLOCK", "{942100,942270}");
        approve(incident);

        runDue();

        assertThat(waf.writes).isEmpty();
        assertThat(history(incident))
                .containsExactly(
                        "INCIDENT_TRANSITION APPLYING 적용 시작",
                        "INCIDENT_TRANSITION PROPOSED 대응을 정한 뒤 정상 요청에 걸린 규칙 목록이 바뀌어 바꿀 규칙을 다시 정함",
                        "INCIDENT_TRANSITION VALIDATED 바꿀 규칙 1개를 정함");
        assertThat(changes(withCurrentPlan(incident)))
                .extracting(Change::ruleIds, Change::keptRuleIds)
                .containsExactly(tuple(List.of("942270"), List.of("942100")));
    }

    @Test
    void ruleNoLongerKnownToHitNormalRequestsIsNotLowered() {
        waf.changeOutside("{\"BLOCK\":\"[942270]\"}");
        Incident incident = decidedEarlier(proposedAsFalsePositive("942270"), "COUNT", "{942270}");
        approve(incident);

        runDue();

        assertThat(waf.writes).isEmpty();
        assertHandedOver(incident, "막은 규칙 가운데 정상 요청에 걸린 기록이 없는 것이 있어 관측으로 내리지 않음");
    }

    @Test
    void requestAlreadyStoppedByAnotherResponseIsHandedOver() {
        Incident incident = proposed("942190", "942270");
        runDue();
        approve(incident);
        waf.changeOutside("{\"BLOCK\":\"[942270]\"}");

        runDue();

        assertThat(waf.writes).isEmpty();
        assertHandedOver(incident, "지금 정책에 사건의 요청을 막는 규칙이 이미 있음");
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
    void conflictWithAnotherChangeIsPlannedAgain() {
        Incident incident = proposed("942270");
        runDue();
        approve(incident);
        waf.nextChange(() -> {
            waf.changeOutside("{\"BLOCK\":\"[941100]\"}");
            return new ChangeResult.Conflict();
        });

        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
        assertThat(withCurrentPlan(incident).plan()).isNotEqualTo(incident.plan());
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
        waf.beforeRead(() -> {
            throw TIMEOUT;
        });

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
        Incident incident = approve(withChange(insertIncident(insertAsset())));

        runDue();

        assertThat(waf.writes).isEmpty();
        assertHandedOver(incident, "대상 자산을 바꿀 실행기가 없음");
    }

    /** 처음 상태의 정책은 어느 WAF나 같아서 해시로는 거르지 못한다. */
    @Test
    void changePlannedForAnotherAssetIsNotWritten() {
        Incident incident = approve(withChange(insertIncident(insertAsset())));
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
            assertThatThrownBy(() -> intervals(wrong, ok, ok, ok)).hasMessageContaining("confirm-interval");
            assertThatThrownBy(() -> intervals(ok, wrong, ok, ok)).hasMessageContaining("max-propagation-wait");
            assertThatThrownBy(() -> intervals(ok, ok, wrong, ok)).hasMessageContaining("max-log-wait");
            assertThatThrownBy(() -> intervals(ok, ok, ok, wrong)).hasMessageContaining("busy-retry-interval");
        }
        assertThatThrownBy(() -> new ResponseConfiguration.Properties(ok, ok, ok, ok, 0, Map.of(), null))
                .hasMessageContaining("max-rule-changes");
    }

    private static ResponseConfiguration.Properties intervals(
            Duration confirm, Duration propagation, Duration log, Duration busy) {
        return new ResponseConfiguration.Properties(confirm, propagation, log, busy, 1, Map.of(), null);
    }

    private static ResponseConfiguration.Properties withNormalRules(Map<String, Resource> files) {
        Duration ok = Duration.ofSeconds(1);
        return new ResponseConfiguration.Properties(ok, ok, ok, ok, 1, files, null);
    }

    /** 기다리는 사이 사람이 중단하고, 다시 분석한 대응안을 승인했다. 옛 대응안의 작업은 쓰지 않아야 한다. */
    @Test
    void jobOfAReplacedPlanDoesNothing() {
        Incident old = approved();
        replacePlan(old);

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

        assertThatThrownBy(this::runDue)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("lease is lost");

        assertThat(stateOf(incident)).isEqualTo("APPLYING");
        assertThat(revisions(incident)).containsExactly(new Revision("BEFORE_CHANGE", "{}"));
        assertThat(jobs()).last().isEqualTo(new Job("CHANGE_POLICY", "RUNNING"));
    }

    /** 바꿀 WAF가 설정되지 않은 환경에서는 승인된 사건과 작업을 그대로 둔다. */
    @Test
    void workerWithoutAnyWafLeavesTheJobs() {
        Incident incident = approved();

        new ResponseWorker(
                        queue,
                        plans,
                        transitions,
                        audit,
                        policies,
                        planner,
                        replays,
                        List.of(),
                        properties,
                        transaction)
                .poll();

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
                .endsWith(new Job("CONFIRM_PROPAGATION", "SUCCEEDED"), new Job("CONFIRM_PROPAGATION", "READY"));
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
        assertThat(stateOf(incident)).isEqualTo("RESOLVED");
    }

    /** 다른 쪽이 정책을 바꿨다고 적으면 사람이 있지도 않은 변경을 찾게 된다. */
    @Test
    void refusedRollbackSaysWhy() {
        Incident incident = appliedLongAgo();
        waf.propagation(() -> Propagation.PENDING);
        waf.nextChange(() -> new ChangeResult.NotApplicable("이유"));

        makeDue();
        runDue();

        assertThat(waf.writes).containsExactly("apply", "rollback");
        assertHandedOver(incident, "변경 전 정책으로 되돌리지 못함: 이유");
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

    // ---- 바꾸기 전 기준과 재검증

    /** 같은 요청을 바꾸기 전과 켜진 뒤에 한 번씩 보내고, 시험 ID는 보낼 때마다 다르다. */
    @Test
    void sameRequestsAreSentBeforeAndAfterTheChange() {
        Incident incident = resolved();

        assertThat(jdbc.sql("""
                        SELECT r.id::text AS replay, p.kind, q.request_id, q.attack, q.status, count(e.id) AS events
                        FROM replay r
                        JOIN policy_revision p ON p.id = r.policy_revision_id
                        JOIN replay_request q ON q.replay_id = r.id
                        LEFT JOIN waf_event e ON e.test_id = q.test_id
                        WHERE p.incident_id = ?
                        GROUP BY r.id, p.kind, q.request_id, q.attack, q.status
                        ORDER BY r.started_at, q.request_id
                        """)
                        .param(incident.id())
                        .query((rs, row) -> "%s %s %s %d %d"
                                .formatted(
                                        rs.getString("kind"),
                                        rs.getString("request_id"),
                                        rs.getBoolean("attack"),
                                        rs.getInt("status"),
                                        rs.getInt("events")))
                        .list())
                .containsExactly(
                        "BEFORE_CHANGE attack-0001 true 200 1",
                        "BEFORE_CHANGE attack-0002 true 200 1",
                        "BEFORE_CHANGE attack-0003 true 200 1",
                        "BEFORE_CHANGE benign-0001 false 200 1",
                        "BEFORE_CHANGE benign-0002 false 200 1",
                        "APPLIED attack-0001 true 403 1",
                        "APPLIED attack-0002 true 200 1",
                        "APPLIED attack-0003 true 200 1",
                        "APPLIED benign-0001 false 200 1",
                        "APPLIED benign-0002 false 200 1");
    }

    /** 앱은 통과한 요청의 시험 ID를 본다. 그것으로 아직 보내지 않은 요청의 시험 ID를 알 수 있으면 결과를 꾸밀 수 있다. */
    @Test
    void testIdDoesNotTellTheIdsOfOtherRequests() {
        resolved();

        assertThat(jdbc.sql("SELECT left(test_id, 36) FROM replay_request")
                        .query(String.class)
                        .list())
                .doesNotHaveDuplicates()
                .allSatisfy(id -> assertThat(UUID.fromString(id)).isNotNull());
    }

    @Test
    void normalRequestThatIsNowBlockedRollsThePolicyBack() {
        waf.rulesOf("benign-0001", List.of("941110"));
        Incident incident = applied();

        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("ROLLED_BACK");
        assertThat(history(incident))
                .endsWith(
                        "INCIDENT_TRANSITION ROLLING_BACK 재검증 실패: 통과하던 정상 요청 1건이 막힘",
                        "INCIDENT_TRANSITION ROLLED_BACK 변경 전 정책으로 되돌림");
        assertThat(waf.current().spec()).isEqualTo("{}");
        assertThat(revisions(incident)).last().isEqualTo(new Revision("ROLLED_BACK", "{}"));
    }

    /** 바꾼 규칙과 상관없는 공격이라도 전에 막히던 것이 통과하면 되돌린다. */
    @Test
    void attackThatIsNoLongerBlockedRollsThePolicyBack() {
        waf.actuallyBlocks("930120");
        Incident incident = applied();
        waf.actuallyBlocks("941100");

        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("ROLLED_BACK");
        assertThat(history(incident)).contains("INCIDENT_TRANSITION ROLLING_BACK 재검증 실패: 막히던 공격 요청 1건이 통과함");
    }

    /** 나빠진 것이 없으면 되돌리지 않는다. 되돌리면 막고 있던 다른 공격까지 통과한다. */
    @Test
    void attackThatStillPassesIsHandedOverWithThePolicyKept() {
        Incident incident = applied();
        waf.actuallyBlocks();

        makeDue();
        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertHandedOver(incident, "재검증에서 확인할 것이 남음: 바꾼 규칙에 걸리는 공격 요청 1건을 그 규칙이 막지 않음. 바꾼 정책은 그대로 둠");
    }

    /** 기준을 재지 못하면 나빠졌는지 알 수 없으므로 정책을 바꾸지 않는다. */
    @Test
    void policyIsNotChangedWithoutACompleteBaseline() {
        waf.rulesOf("benign-0002", null);
        Incident incident = approved();

        runDue();

        assertThat(stateOf(incident)).isEqualTo("APPLYING");
        assertThat(delayOfReadyJob("CHANGE_POLICY")).isEqualTo(properties.confirmInterval());

        ageReplays(properties.maxLogWait().minusSeconds(30));
        makeDue();
        runDue();
        assertThat(stateOf(incident)).isEqualTo("APPLYING");

        ageReplays(Duration.ofSeconds(30));
        makeDue();
        runDue();

        assertThat(waf.writes).isEmpty();
        assertHandedOver(incident, "요청 1건의 WAF 로그를 찾지 못해 재검증 기준을 재지 못함. 적용하지 않음");
    }

    @Test
    void lateLogOfTheBaselineIsWaitedFor() {
        waf.rulesOf("benign-0002", null);
        Incident incident = approved();
        runDue();
        ingestPassed(lastTestId("benign-0002"));

        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
    }

    /** 누가 시험 ID를 따라 붙였으면 어느 쪽이 보낸 요청의 로그인지 알 수 없다. */
    @Test
    void requestWithTwoLogsHasNoResult() {
        Incident incident = approved();
        assertThat(worker.runNext()).isTrue();
        assertThat(worker.runNext()).isTrue();
        ingestPassed(lastTestId("benign-0002"));

        runDue();

        assertThat(waf.writes).isEmpty();
        assertThat(stateOf(incident)).isEqualTo("APPLYING");
    }

    /** 앞서 되돌린 정책이 아직 켜지지 않았으면 옛 정책으로 잰 기준이 된다. */
    @Test
    void baselineIsNotMeasuredUntilTheCurrentPolicyIsActive() {
        Incident incident = approved();
        waf.propagation(() -> Propagation.PENDING);

        runDue();

        assertThat(stateOf(incident)).isEqualTo("APPLYING");
        assertThat(replaysOf(incident)).isZero();
        assertThat(delayOfReadyJob("BASELINE")).isEqualTo(properties.confirmInterval());

        waf.propagation(() -> Propagation.ACTIVE);
        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
    }

    @Test
    void policyIsNotChangedWhenTheCurrentOneNeverBecomesActive() {
        Incident incident = approved();
        waf.propagation(() -> Propagation.PENDING);
        runDue();
        backdate(incident, "BEFORE_CHANGE", "beforeId", "5 minutes");

        makeDue();
        runDue();

        assertThat(waf.writes).isEmpty();
        assertHandedOver(incident, "WAF가 지금 정책으로 검사하는 것을 확인하지 못해 적용하지 않음");
    }

    @Test
    void policyChangedBeforeTheBaselineIsPlannedAgain() {
        Incident incident = proposed("942270");
        runDue();
        approve(incident);
        waf.propagation(() -> Propagation.CHANGED);

        runDue();

        assertThat(waf.writes).isEmpty();
        assertThat(replaysOf(incident)).isZero();
        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
        assertThat(withCurrentPlan(incident).plan()).isNotEqualTo(incident.plan());
    }

    /** 기준을 재는 동안 바뀐 정책 위에 쓰면 기준과 다른 정책에서 바꾼 것이 된다. */
    @Test
    void policyChangedWhileTheBaselineIsMeasuredIsPlannedAgain() {
        Incident incident = proposed("942270");
        runDue();
        approve(incident);
        assertThat(worker.runNext()).isTrue();
        assertThat(worker.runNext()).isTrue();
        waf.changeOutside("{\"BLOCK\":\"[941100]\"}");

        runDue();

        assertThat(waf.writes).isEmpty();
        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
    }

    @Test
    void incompleteLogAfterTheChangeIsHandedOverWithThePolicyKept() {
        Incident incident = applied();
        waf.rulesOf("attack-0003", null);

        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(delayOfReadyJob("REVERIFY")).isEqualTo(properties.confirmInterval());

        ageReplays(properties.maxLogWait());
        makeDue();
        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertHandedOver(incident, "요청 1건의 WAF 로그를 찾지 못해 재검증하지 못함. 바꾼 정책은 그대로 둠");
    }

    /** 정상 요청이 막힌 것이 보였으면 나머지 로그를 기다리는 동안 계속 막아 두지 않는다. */
    @Test
    void rollbackDoesNotWaitForTheRestOfTheLog() {
        waf.rulesOf("benign-0001", List.of("941110"));
        Incident incident = applied();
        waf.rulesOf("attack-0003", null);

        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("ROLLED_BACK");
    }

    @Test
    void policyChangedDuringTheRetestIsLeftAlone() {
        waf.rulesOf("benign-0001", List.of("941110"));
        Incident incident = retested();
        waf.propagation(() -> Propagation.CHANGED);

        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertHandedOver(incident, "재검증하는 동안 다른 쪽이 WAF 정책을 바꿈");
    }

    @Test
    void incidentIsNotResolvedUnlessThePolicyIsStillActive() {
        Incident incident = retested();
        waf.propagation(() -> Propagation.PENDING);

        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(jobs()).last().isEqualTo(new Job("REVERIFY", "READY"));

        ageReplays(properties.maxLogWait());
        makeDue();
        runDue();

        assertHandedOver(incident, "재검증한 뒤 WAF가 바꾼 정책으로 검사하는 것을 확인하지 못함. 바꾼 정책은 그대로 둠");
    }

    /** 멈춘 사건의 작업이 WAF에 공격 요청을 보내면 안 된다. */
    @Test
    void nothingIsSentForAnIncidentStoppedByAPerson() {
        Incident incident = approved();
        assertThat(worker.runNext()).isTrue();
        setState(incident, "MANUAL_REQUIRED");
        runDue();
        assertThat(replaysOf(incident)).isZero();
        assertThat(jobs()).last().isEqualTo(new Job("BASELINE", "FAILED"));

        Incident other = applied();
        setState(other, "MANUAL_REQUIRED");
        makeDue();
        runDue();
        assertThat(replaysOf(other)).isEqualTo(1);
        assertThat(jobs()).last().isEqualTo(new Job("CONFIRM_PROPAGATION", "FAILED"));
    }

    @Test
    void policyIsNotWrittenForAnIncidentStoppedWhileTheBaselineIsMeasured() {
        Incident incident = approved();
        assertThat(worker.runNext()).isTrue();
        assertThat(worker.runNext()).isTrue();
        setState(incident, "MANUAL_REQUIRED");

        runDue();

        assertThat(waf.writes).isEmpty();
        assertThat(jobs()).last().isEqualTo(new Job("CHANGE_POLICY", "FAILED"));
    }

    /** 나빠진 것을 봤으면 정책이 켜져 있는지 다시 확인될 때까지 기다리지 않는다. */
    @Test
    void worseResultRollsBackWithoutWaitingForTheCheck() {
        waf.rulesOf("benign-0001", List.of("941110"));
        Incident incident = retested();
        waf.propagation(() -> Propagation.PENDING);

        runDue();

        assertThat(stateOf(incident)).isEqualTo("ROLLED_BACK");
    }

    /** 로그를 모은 뒤에 확인해야, 보내고 모으는 동안 정책이 바뀐 것을 안다. */
    @Test
    void policyIsCheckedAfterTheLogsAreCollected() {
        Incident incident = retested();
        String retested = lastTestId("benign-0001");
        waf.propagation(
                () -> requestRules.byTestId(List.of(retested)).isEmpty() ? Propagation.ACTIVE : Propagation.CHANGED);

        runDue();

        assertHandedOver(incident, "재검증하는 동안 다른 쪽이 WAF 정책을 바꿈");
    }

    /** 기준을 잰 뒤 요청 세트가 다른 앱으로 바뀌어 다시 떴다. 시험 ID가 같아도 다른 요청일 수 있다. */
    @Test
    void differentRequestSetsAreNotCompared() {
        waf.rulesOf("benign-0001", List.of("941110"));
        Incident incident = applied();
        jdbc.sql("UPDATE replay SET request_set_sha256 = repeat('0', 64)").update();

        makeDue();
        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertHandedOver(incident, "기준을 잰 뒤 요청 세트가 바뀌어 전후를 견줄 수 없음. 바꾼 정책은 그대로 둠");
    }

    /** 보내는 도중에 앱이 죽어도, 이미 보낸 요청의 시험 ID는 남아 있어야 한다. */
    @Test
    void testIdsAreStoredBeforeTheRequestsAreSent() {
        applied();
        List<Integer> stored = new CopyOnWriteArrayList<>();
        SimulatedWaf receiver = new SimulatedWaf(
                requestId -> {
                    stored.add(jdbc.sql("SELECT count(*) FROM replay_request"
                                    + " WHERE replay_id = ? AND request_id = ? AND duration_ms IS NULL")
                            .params(lastReplay(), requestId)
                            .query(Integer.class)
                            .single());
                    return List.of();
                },
                Set::of);
        FakeWaf target = new FakeWaf() {
            @Override
            public URI entryUrl() {
                return receiver.url();
            }
        };
        UUID revision = jdbc.sql("SELECT policy_revision_id FROM replay LIMIT 1")
                .query(UUID.class)
                .single();

        replaysOf(target, logs).send(revision, target);

        assertThat(stored).isNotEmpty().containsOnly(1);
        assertThat(jdbc.sql("SELECT status FROM replay_request WHERE replay_id = ? AND duration_ms IS NOT NULL")
                        .param(lastReplay())
                        .query(Integer.class)
                        .list())
                .hasSameSizeAs(stored)
                .containsOnly(200);
        target.traffic.close();
        receiver.close();
    }

    @Test
    void logsAreAskedForSinceTheReplayStarted() {
        applied();
        ageReplays(Duration.ofSeconds(60));
        List<Duration> asked = new ArrayList<>();

        replaysOf(waf, logSource(asked::add)).result(lastReplay(), FakeWaf.ASSET);

        assertThat(asked)
                .singleElement()
                .satisfies(period -> assertThat(period).isGreaterThanOrEqualTo(Duration.ofSeconds(60)));
    }

    @Test
    void resolvedIncidentReleasesTheTarget() {
        resolved();
        Incident next = approve(withChange(insertIncident(FakeWaf.ASSET), waf.current()));

        runDue();

        assertThat(stateOf(next)).isEqualTo("VERIFYING");
    }

    /** 로그를 가져올 곳이 없으면 승인된 대응이 모두 기준을 재지 못하고 멈춘다. */
    @Test
    void wafWithoutALogSourceDoesNotStart() {
        assertThatThrownBy(() -> replaysOf(waf)).hasMessageContaining("no WAF log source for asset-fake-waf");
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://waf.test:8443", "http://waf.test"})
    void wafThatRequestsCannotBeSentToDoesNotStart(String url) {
        FakeWaf other = new FakeWaf() {
            @Override
            public URI entryUrl() {
                return URI.create(url);
            }
        };

        assertThatThrownBy(() -> replaysOf(other, logs))
                .hasMessageContaining("entry URL of asset-fake-waf must be http with a port");
        other.traffic.close();
    }

    /** 다음 확인 때 다시 가져온다. 여기서 예외가 나가면 작업이 RUNNING에 남아 자산이 잠긴 채가 된다. */
    @Test
    void failureToFetchTheLogIsNotAnError() {
        applied();
        WafLogSource broken = logSource(period -> {
            throw new IllegalStateException("API server is down");
        });

        assertThat(replaysOf(waf, broken).result(lastReplay(), FakeWaf.ASSET).complete())
                .isTrue(); // 이미 저장한 로그로 답한다.
    }

    // ---- 준비

    private Incident resolved() {
        Incident incident = applied();
        makeDue();
        runDue();
        assertThat(stateOf(incident)).isEqualTo("RESOLVED");
        return incident;
    }

    /** 바꾼 정책이 켜진 것을 확인하고 세트를 다시 보낸 뒤, 판정하기 전. */
    private Incident retested() {
        Incident incident = applied();
        makeDue();
        assertThat(worker.runNext()).isTrue();
        assertThat(replaysOf(incident)).isEqualTo(2);
        return incident;
    }

    /** 요청 세트를 보낸 때를 앞당긴다. */
    private void ageReplays(Duration by) {
        jdbc.sql("UPDATE replay SET started_at = started_at - make_interval(secs => ?)")
                .param(by.toSeconds())
                .update();
    }

    private int replaysOf(Incident incident) {
        return jdbc.sql("SELECT count(*) FROM replay r JOIN policy_revision p ON p.id = r.policy_revision_id"
                        + " WHERE p.incident_id = ?")
                .param(incident.id())
                .query(Integer.class)
                .single();
    }

    private Replays replaysOf(FakeWaf target, WafLogSource... sources) {
        return new Replays(new RequestSet(properties), List.of(target), List.of(sources), requestRules, jdbc);
    }

    private static WafLogSource logSource(Consumer<Duration> collect) {
        return new WafLogSource() {
            @Override
            public String assetId() {
                return FakeWaf.ASSET;
            }

            @Override
            public WafLogFormat format() {
                return WafLogFormat.CORAZA_AUDIT_JSON;
            }

            @Override
            public Duration maxDelay() {
                return Duration.ofMinutes(1);
            }

            @Override
            public void collect(Duration period) {
                collect.accept(period);
            }
        };
    }

    private UUID lastReplay() {
        return jdbc.sql("SELECT id FROM replay ORDER BY started_at DESC LIMIT 1")
                .query(UUID.class)
                .single();
    }

    private String lastTestId(String requestId) {
        return jdbc.sql("SELECT test_id FROM replay_request WHERE replay_id = ? AND request_id = ?")
                .params(lastReplay(), requestId)
                .query(String.class)
                .single();
    }

    /** 아무 규칙에도 걸리지 않고 통과한 요청의 로그. */
    private void ingestPassed(String testId) {
        ingest("""
                {"transaction": {"id": "%s", "unix_timestamp": 1, "is_interrupted": false, \
                "request": {"headers": {"x-defenseloop-test-id": ["%s"]}}}, "messages": []}""".formatted(UUID.randomUUID(), testId));
    }

    private void ingest(String line) {
        try {
            wafLog.ingest(WafLogFormat.CORAZA_AUDIT_JSON, new BufferedReader(new StringReader(line)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static Supplier<ChangeResult> fail() {
        return () -> {
            throw TIMEOUT;
        };
    }

    /** 통과한 요청 하나에 이 규칙들이 걸린 사건의 대응안. */
    private Incident proposed(String... matchedRules) {
        String messages = Stream.of(matchedRules)
                .map("{\"error_message\": \"[id \\\"%s\\\"]\"}"::formatted)
                .collect(Collectors.joining(","));
        return propose(insertIncident(FakeWaf.ASSET, "PROPOSED"), false, messages);
    }

    /** 이 규칙이 막은 요청 하나를 모델이 오탐이라고 한 사건의 대응안. */
    private Incident proposedAsFalsePositive(String terminatingRule) {
        String message = """
                {"error_message": "[client \\"192.0.2.1\\"] Coraza: Access denied [id \\"%s\\"]"}""".formatted(terminatingRule);
        return propose(insertIncident(FakeWaf.ASSET, "PROPOSED", "waf-rule-count-v1"), true, message);
    }

    private Incident propose(Incident incident, boolean interrupted, String messages) {
        String log = """
                {"transaction": {"id": "%s", "unix_timestamp": 1, "is_interrupted": %s}, "messages": [%s]}""".formatted(incident.id(), interrupted, messages);
        ingest(log);
        jdbc.sql("""
                        WITH event AS (SELECT id FROM waf_event WHERE source_event_id = :incident::text),
                             log AS (
                                INSERT INTO evidence
                                    (id, source, source_ref, content, content_sha256, collected_at, waf_event_id)
                                SELECT 'ev-waf-' || :incident, 'WAF_LOG', 'test', '', repeat('0', 64), now(), event.id
                                FROM event
                                RETURNING id
                             ),
                             other AS (
                                INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at)
                                VALUES ('ev-kev-' || :incident, 'KEV', 'test', '', repeat('0', 64), now())
                                RETURNING id
                             )
                        INSERT INTO incident_evidence (incident_id, evidence_id)
                        SELECT :incident, id FROM (SELECT id FROM log UNION ALL SELECT id FROM other) AS attached
                        """).param("incident", incident.id()).update();
        return propose(incident);
    }

    private Incident propose(Incident incident) {
        events.publishEvent(new PlanProposed(incident.id(), incident.plan()));
        return incident;
    }

    private Incident withCurrentPlan(Incident incident) {
        return new Incident(
                incident.id(),
                jdbc.sql("SELECT analysis_result_id FROM incident WHERE id = ?")
                        .param(incident.id())
                        .query(UUID.class)
                        .single());
    }

    private void replacePlan(Incident incident) {
        UUID newPlan = insertPlan(incident.id(), FakeWaf.ASSET, "waf-rule-block-v1");
        jdbc.sql("UPDATE incident SET analysis_result_id = ? WHERE id = ?")
                .params(newPlan, incident.id())
                .update();
    }

    private String insertAsset() {
        String id = "asset-" + UUID.randomUUID();
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, 'WAF_WEB_ACL', 'other', 'AWS')")
                .param(id)
                .update();
        return id;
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

    /** 정책을 쓴 지 age가 지난 사건. */
    private Incident appliedBefore(String age) {
        Incident incident = applied();
        backdate(incident, "APPLIED", "appliedId", age);
        return incident;
    }

    /** 정책 사양은 고칠 수 없으므로, age 전에 남긴 행을 새로 넣고 기다리는 작업이 그 행을 보게 한다. */
    private void backdate(Incident incident, String kind, String payloadField, String age) {
        jdbc.sql("""
                        WITH old AS (
                            INSERT INTO policy_revision
                                (asset_id, incident_id, kind, spec, spec_sha256, lock_token, created_at)
                            SELECT asset_id, incident_id, kind, spec, spec_sha256, lock_token, now() - CAST(:age AS interval)
                            FROM policy_revision
                            WHERE incident_id = :incident AND kind = :kind
                            RETURNING id
                        )
                        UPDATE job SET payload = jsonb_set(payload, ARRAY[:field], to_jsonb(old.id::text))
                        FROM old
                        WHERE job.incident_id = :incident AND job.state = 'READY'
                        """)
                .param("incident", incident.id())
                .param("kind", kind)
                .param("field", payloadField)
                .param("age", age)
                .update();
    }

    private Incident insertIncident(String target) {
        return insertIncident(target, "APPROVED");
    }

    private Incident insertIncident(String target, String state) {
        return insertIncident(target, state, "waf-rule-block-v1");
    }

    private Incident insertIncident(String target, String state, String templateId) {
        UUID id = jdbc.sql("INSERT INTO incident (dedup_key, title, state, target_asset_id)"
                        + " VALUES (?, 'test', ?, ?) RETURNING id")
                .params(UUID.randomUUID().toString(), state, target)
                .query(UUID.class)
                .single();
        UUID plan = insertPlan(id, target, templateId);
        jdbc.sql("UPDATE incident SET analysis_result_id = ? WHERE id = ?")
                .params(plan, id)
                .update();
        return new Incident(id, plan);
    }

    private UUID insertPlan(UUID incident, String target, String templateId) {
        String raw = """
                {"incidentId": "%s", "incidentType": "WAF_MISS", "riskLevel": "HIGH", "uncertainty": "LOW",
                 "templateId": "%s",
                 "impactScope": [], "findings": [{"field": "a", "value": "941999", "evidenceIds": ["b"]}]}""".formatted(incident, templateId);
        return jdbc.sql("INSERT INTO analysis_result (incident_id, raw, target_asset_id, received_at, analyzer)"
                        + " VALUES (?, ?, ?, now() - interval '1 hour', 'RULES') RETURNING id")
                .params(incident, raw, target)
                .query(UUID.class)
                .single();
    }

    /** 정상 요청에 걸린 규칙 목록이 지금과 다를 때 정해 둔 대응안. 지금 목록으로는 나올 수 없는 규칙을 직접 넣는다. */
    private Incident decidedEarlier(Incident incident, String action, String ruleIds) {
        jdbc.sql("DELETE FROM job").update();
        jdbc.sql("INSERT INTO policy_change (analysis_result_id, asset_id, rule_action, rule_ids, base_sha256)"
                        + " VALUES (?, ?, ?, CAST(? AS text[]), ?)")
                .params(
                        incident.plan(),
                        FakeWaf.ASSET,
                        action,
                        ruleIds,
                        waf.current().sha256())
                .update();
        return incident;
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
        setState(incident, "APPROVED");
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

    private List<Change> changes(Incident incident) {
        return jdbc.sql("SELECT * FROM policy_change" + " WHERE analysis_result_id = ?")
                .param(incident.plan())
                .query((rs, row) -> new Change(
                        rs.getString("asset_id"),
                        rs.getString("rule_action"),
                        List.of((String[]) rs.getArray("rule_ids").getArray()),
                        List.of((String[]) rs.getArray("kept_rule_ids").getArray()),
                        rs.getInt("uncovered_requests"),
                        rs.getString("base_sha256")))
                .list();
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
