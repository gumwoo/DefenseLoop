package io.github.gumwoo.defenseloop.response;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.audit.AuditLog;
import io.github.gumwoo.defenseloop.execution.ChangeResult;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import io.github.gumwoo.defenseloop.execution.Propagation;
import io.github.gumwoo.defenseloop.execution.WafAdapter;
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
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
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
class ResponseWorkerTest implements ResponseSteps {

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
    @Qualifier("wafResponseWorker")
    ResponseWorker worker;

    @Autowired
    @Qualifier("networkPolicyResponseWorker")
    ResponseWorker networkWorker;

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

    @Override
    public JdbcClient jdbc() {
        return jdbc;
    }

    @Override
    public ResponseWorker worker() {
        return worker;
    }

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

    /** 정상 요청에도 걸리는 규칙이지만 시험 공격 하나를 혼자 막고 있다(normal-request-rules.json). */
    @Test
    void falsePositiveOfARuleThatAloneStopsAnAttackIsHandedOver() {
        waf.changeOutside("{\"BLOCK\":\"[911100, 942270]\"}");
        Incident incident = proposedAsFalsePositive("911100");

        runDue();

        assertThat(changes(incident)).isEmpty();
        assertHandedOver(incident, "막은 규칙만 막던 시험 공격 1건이 통과하게 되어 관측으로 내리지 않음");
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
    void everyAllowedTemplateHasAWayToChooseTheChange() {
        List<ResponseTemplate> allowed = Binder.get(environment)
                .bind("defenseloop.validation.templates", Bindable.listOf(ResponseTemplate.class))
                .get();

        assertThat(allowed)
                .extracting(ResponseTemplate::id)
                .containsExactlyInAnyOrderElementsOf(Stream.concat(
                                RulePlanner.ACTION_OF_TEMPLATE.keySet().stream(),
                                Stream.of(NetworkPolicyTarget.TEMPLATE))
                        .toList());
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
        assertThatThrownBy(() -> new NormalRequestRules(
                        withNormalRules(Map.of(FakeWaf.ASSET, new ByteArrayResource("{\"rules\": {}}".getBytes()))),
                        List.of(waf)))
                .hasMessageContaining("no attacks in");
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
                .map(line -> line.replaceAll("약 \\d+(~\\d+)?초", "약 N초"))
                .containsExactly(
                        "INCIDENT_TRANSITION APPLYING 적용 시작",
                        "INCIDENT_TRANSITION VERIFYING WAF 정책 변경. 켜지기를 기다림",
                        "POLICY_ACTIVE null 정책을 쓴 지 약 N초 뒤에 확인",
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

    /** 바로 다시 부르면 늦게 반영되는 앞의 쓰기를 놓칠 수 있다. lease가 지날 때까지 작업을 그대로 둔다. */
    @Test
    void unknownResultIsLeftToTheNextAttemptAndKeepsThePolicyToRestore() {
        Incident incident = approved();
        waf.nextChange(fail());

        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertThat(stateOf(incident)).isEqualTo("APPLYING");
        assertThat(jobs()).last().isEqualTo(new Job("CHANGE_POLICY", "RUNNING"));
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
            assertThatThrownBy(() -> intervals(wrong, ok, ok, ok, ok)).hasMessageContaining("confirm-interval");
            assertThatThrownBy(() -> intervals(ok, wrong, ok, ok, ok)).hasMessageContaining("max-propagation-wait");
            assertThatThrownBy(() -> intervals(ok, ok, wrong, ok, ok)).hasMessageContaining("max-log-wait");
            assertThatThrownBy(() -> intervals(ok, ok, ok, wrong, ok)).hasMessageContaining("max-retest-wait");
            assertThatThrownBy(() -> intervals(ok, ok, ok, ok, wrong)).hasMessageContaining("busy-retry-interval");
        }
        assertThatThrownBy(() -> new ResponseConfiguration.Properties(ok, ok, ok, ok, ok, ok, 0, Map.of(), null))
                .hasMessageContaining("max-rule-changes");
        assertThatThrownBy(() -> new ResponseConfiguration.Properties(
                        ok, ok, ok, ok, ok, Duration.ofMillis(999), 1, Map.of(), null))
                .hasMessageContaining("lease");
    }

    private static ResponseConfiguration.Properties intervals(
            Duration confirm, Duration propagation, Duration log, Duration retest, Duration busy) {
        return new ResponseConfiguration.Properties(
                confirm, propagation, log, retest, busy, Duration.ofSeconds(1), 1, Map.of(), null);
    }

    private static ResponseConfiguration.Properties withNormalRules(Map<String, Resource> files) {
        Duration ok = Duration.ofSeconds(1);
        return new ResponseConfiguration.Properties(ok, ok, ok, ok, ok, ok, 1, files, null);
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

        workerWith(List.of(), properties).poll();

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

    /** 대상 자산의 종류로 어느 실행기의 작업이 될지 정한다. 워커는 자기 것만 가져간다. */
    @ParameterizedTest
    @CsvSource({"K8S_NAMESPACE, NETWORK_PLAN, NETWORK_APPLY", "WAF_WEB_ACL, PLAN, APPLY"})
    void jobsGoToTheExecutorOfTheAsset(String kind, String plan, String apply) {
        String asset = "asset-" + UUID.randomUUID();
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, ?, 'other', 'LOCAL')")
                .params(asset, kind)
                .update();
        Incident incident = insertIncident(asset, "PROPOSED");

        propose(incident);
        events.publishEvent(new PlanApproved(incident.id(), incident.plan()));

        assertThat(jobs()).containsExactlyInAnyOrder(new Job(plan, "READY"), new Job(apply, "READY"));
        assertThat((kind.equals("K8S_NAMESPACE") ? worker : networkWorker).runNext())
                .isFalse();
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
        Incident incident = rollingBack();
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
    void unknownRollbackResultIsLeftToTheNextAttempt() {
        Incident incident = rollingBack();
        waf.nextChange(fail());

        runDue();

        assertThat(waf.writes).containsExactly("apply", "rollback");
        assertThat(stateOf(incident)).isEqualTo("ROLLING_BACK");
        assertThat(jobs()).last().isEqualTo(new Job("ROLLBACK", "RUNNING"));
    }

    // ---- 이어받기(docs/design/job-recovery.md)

    /** 처리하던 프로세스가 사라졌다. 워커는 RuntimeException만 받으므로 이것은 뒤처리 없이 그대로 빠져나간다. */
    private static final class Died extends Error {}

    /** 워커가 죽을 수 있는 시점. 끝까지 갔을 때의 상태가 함께 있다. */
    enum DeathPoint {
        PLAN_READING("PROPOSED", "VALIDATED"),
        APPLY_READING("APPLYING", "RESOLVED"),
        BASELINE_CHECKING("APPLYING", "RESOLVED"),
        BASELINE_SENDING("APPLYING", "RESOLVED"),
        CHANGE_READING("APPLYING", "RESOLVED"),
        CHANGE_BEFORE_IT_REACHES_THE_WAF("APPLYING", "RESOLVED"),
        CHANGE_AFTER_THE_POLICY_CHANGED("APPLYING", "RESOLVED"),
        CONFIRM_CHECKING("VERIFYING", "RESOLVED"),
        CONFIRM_SENDING("VERIFYING", "RESOLVED"),
        REVERIFY_CHECKING("VERIFYING", "RESOLVED"),
        ROLLBACK_BEFORE_IT_REACHES_THE_WAF("ROLLING_BACK", "ROLLED_BACK"),
        ROLLBACK_AFTER_THE_POLICY_CHANGED("ROLLING_BACK", "ROLLED_BACK");

        final String stateLeft;
        final String finalState;

        DeathPoint(String stateLeft, String finalState) {
            this.stateLeft = stateLeft;
            this.finalState = finalState;
        }

        /** 이 작업의 차례가 오기 전에 끝내 둘 작업 수. */
        int jobsBefore() {
            String kind = name().substring(0, name().indexOf('_'));
            return switch (kind) {
                case "PLAN", "APPLY" -> 0;
                case "BASELINE" -> 1;
                case "CHANGE" -> 2;
                case "CONFIRM" -> 3;
                case "REVERIFY" -> 4;
                default -> 5;
            };
        }
    }

    @ParameterizedTest
    @EnumSource
    void deathAtAnyPointEndsWithOneChangeAndNothingLeftBehind(DeathPoint point) {
        boolean rollsBack = point.finalState.equals("ROLLED_BACK");
        if (rollsBack) {
            waf.rulesOf("benign-0001", List.of("941110"));
        }
        Incident incident = point == DeathPoint.PLAN_READING ? proposed("942270") : approved();
        for (int i = 0; i < point.jobsBefore(); i++) {
            assertThat(worker.runNext()).isTrue();
            makeDue();
        }
        dieAt(point);
        assertThatThrownBy(() -> worker.runNext()).isInstanceOf(Died.class);

        // 전에는 여기서 멈춰 있었다. lease가 남은 동안에는 아무도 건드리지 않는다.
        assertThat(stateOf(incident)).isEqualTo(point.stateLeft);
        assertThat(jobs()).last().extracting(Job::state).isEqualTo("RUNNING");
        assertThat(worker.runNext()).isFalse();

        liveAgain();
        for (int i = 0; i < 5; i++) {
            runDue();
            makeDue();
        }

        assertThat(stateOf(incident)).isEqualTo(point.finalState);
        assertThat(jobs()).extracting(Job::state).containsOnly("SUCCEEDED");
        List<String> kinds = new ArrayList<>();
        if (point != DeathPoint.PLAN_READING) {
            assertThat(waf.changed).hasSize(rollsBack ? 2 : 1);
            kinds.addAll(List.of("BEFORE_CHANGE", "APPLIED"));
        }
        if (rollsBack) {
            kinds.add("ROLLED_BACK");
            assertThat(waf.current().spec()).isEqualTo("{}");
        }
        assertThat(revisions(incident)).extracting(Revision::kind).containsExactlyElementsOf(kinds);
    }

    private void dieAt(DeathPoint point) {
        Runnable die = () -> {
            throw new Died();
        };
        switch (point) {
            case PLAN_READING, APPLY_READING, CHANGE_READING -> waf.beforeRead(die);
            case BASELINE_CHECKING, CONFIRM_CHECKING, REVERIFY_CHECKING ->
                waf.propagation(() -> {
                    throw new Died();
                });
            case BASELINE_SENDING, CONFIRM_SENDING -> {
                AtomicInteger sent = new AtomicInteger();
                waf.beforeSend(() -> {
                    if (sent.incrementAndGet() == 3) {
                        die.run();
                    }
                });
            }
            case CHANGE_BEFORE_IT_REACHES_THE_WAF, ROLLBACK_BEFORE_IT_REACHES_THE_WAF -> waf.beforeWrite(die);
            case CHANGE_AFTER_THE_POLICY_CHANGED, ROLLBACK_AFTER_THE_POLICY_CHANGED -> waf.afterWrite(die);
        }
    }

    /** 프로세스가 다시 떴고, 죽은 시도의 lease가 지났다. */
    private void liveAgain() {
        waf.beforeRead(() -> {});
        waf.propagation(() -> Propagation.ACTIVE);
        waf.beforeSend(() -> {});
        expireLeases();
    }

    @Test
    void changeThatTookEffectIsNotWrittenAgain() {
        Incident incident = approved();
        waf.afterWrite(() -> {
            throw TIMEOUT;
        });
        runDue();
        assertThat(jobs()).last().isEqualTo(new Job("CHANGE_POLICY", "RUNNING"));

        expireLeases();
        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertThat(revisions(incident))
                .containsExactly(
                        new Revision("BEFORE_CHANGE", "{}"),
                        new Revision("APPLIED", waf.current().spec()));
        assertThat(history(incident))
                .last()
                .isEqualTo("INCIDENT_TRANSITION VERIFYING 앞서 쓴 WAF 정책이 반영된 것을 확인. 켜지기를 기다림");
    }

    /** 켜진 것을 본 뒤 요청 세트를 보내는 데 걸린 시간은 넣지 않는다. */
    @Test
    void timeSinceTheWriteEndsWhenThePolicyIsSeenActive() {
        Incident incident = applied();
        List<Long> whenSending = new ArrayList<>();
        waf.beforeSend(() -> {
            whenSending.add(jdbc.sql("""
                            SELECT floor(extract(epoch FROM now() - created_at))
                            FROM policy_write_intent WHERE incident_id = ?
                            """).param(incident.id()).query(Long.class).single());
            sleep(Duration.ofMillis(500));
        });

        makeDue();
        assertThat(worker.runNext()).isTrue();

        assertThat(whenSending).hasSizeGreaterThan(3);
        assertThat(history(incident))
                .last()
                .asString()
                .matches("POLICY_ACTIVE null 정책을 쓴 지 약 [\\d~]+초 뒤에 확인")
                .satisfies(it -> assertThat(Long.parseLong(it.replaceAll(".*\\D(\\d+)초.*", "$1")))
                        .isLessThanOrEqualTo(whenSending.getFirst()));
    }

    /** 의도만 남기고 끊긴 시도를 이어받아 썼다. 확인할 때는 앞 시도가 썼는지 이어받은 쪽이 썼는지 모르므로 범위로 적는다. */
    @Test
    void timeSinceTheWriteIsARangeWhenAnotherAttemptStartedIt() {
        Incident incident = approved();
        jdbc.sql("""
                        INSERT INTO policy_write_intent
                            (idempotency_key, incident_id, asset_id, from_sha256, to_sha256, created_at)
                        VALUES (?, ?, ?, ?, repeat('0', 64), now() - interval '40 seconds')
                        """)
                .params("apply:" + incident.plan(), incident.id(), FakeWaf.ASSET, EMPTY.sha256())
                .update();

        runDue();
        makeDue();
        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertThat(history(incident))
                .filteredOn(it -> it.startsWith("POLICY_ACTIVE"))
                .singleElement()
                .asString()
                .matches("POLICY_ACTIVE null 정책을 쓴 지 약 \\d~4\\d초 뒤에 확인");
    }

    /** 앞서 쓴 뒤 정상 요청 목록이 바뀌었어도 정책은 이미 바뀌었다. 다시 정하러 가면 바뀐 정책이 확인 없이 남는다. */
    @Test
    void changeThatTookEffectIsVerifiedEvenIfItIsNoLongerAllowed() {
        Incident incident = decidedEarlier(proposed("942270"), "BLOCK", "{941100,911100}");
        jdbc.sql("INSERT INTO policy_write_intent (idempotency_key, incident_id, asset_id, from_sha256, to_sha256)"
                        + " VALUES (?, ?, ?, ?, ?)")
                .params(
                        "apply:" + incident.plan(),
                        incident.id(),
                        FakeWaf.ASSET,
                        EMPTY.sha256(),
                        new PolicySnapshot("{\"BLOCK\":\"[911100, 941100]\"}", "any").sha256())
                .update();
        waf.changeOutside("{\"BLOCK\":\"[911100, 941100]\"}");
        setState(incident, "APPLYING");
        enqueueChange(incident);

        runDue();

        assertThat(waf.writes).isEmpty();
        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
    }

    @Test
    void changeIsHandedOverWhenThePolicyIsNeitherTheOldNorTheNewOne() {
        Incident incident = approved();
        waf.nextChange(fail());
        runDue();
        waf.changeOutside("{\"BLOCK\":\"[941100]\"}");

        expireLeases();
        runDue();

        assertThat(waf.writes).containsExactly("apply");
        assertHandedOver(incident, "앞서 쓴 WAF 정책이 반영됐는지 알 수 없는데, 지금 정책이 적용 전과도 적용할 것과도 다름. 지금 정책 확인 필요");
    }

    /** 읽지 못했다고 적용하지 않은 것으로 적으면, 이미 바뀐 정책을 아무도 확인하지 않는다. */
    @Test
    void changeIsNotJudgedWhileThePolicyCannotBeRead() {
        Incident incident = approved();
        waf.afterWrite(() -> {
            throw TIMEOUT;
        });
        runDue();
        waf.beforeRead(() -> {
            throw TIMEOUT;
        });
        expireLeases();
        runDue();
        assertThat(stateOf(incident)).isEqualTo("APPLYING");
        assertThat(jobs()).last().isEqualTo(new Job("CHANGE_POLICY", "RUNNING"));

        waf.beforeRead(() -> {});
        expireLeases();
        runDue();

        assertThat(waf.changed).hasSize(1);
        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
    }

    /** 의도가 커밋된 뒤에만 WAF를 부른다. 다른 연결에서 보이는지 확인한다. */
    @Test
    void intentIsCommittedBeforeEachWrite() {
        Incident incident = rollingBack();
        waf.reset();
        Incident other = approve(withChange(insertIncident(FakeWaf.ASSET)));
        setState(incident, "MANUAL_REQUIRED");
        List<String> seen = new ArrayList<>();
        waf.beforeWrite(() -> seen.addAll(intents(other)));

        runDue();

        assertThat(seen)
                .containsExactly("apply:%s %s %s"
                        .formatted(other.plan(), EMPTY.sha256(), waf.current().sha256()));
        waf.propagation(() -> Propagation.PENDING);
        backdate(other, "APPLIED", "appliedId", "5 minutes");
        String applied = waf.current().sha256();
        seen.clear();
        waf.beforeWrite(() -> seen.addAll(intents(other)));
        makeDue();
        runDue();
        assertThat(seen).last().isEqualTo("rollback:%s %s %s".formatted(other.plan(), applied, EMPTY.sha256()));
    }

    @Test
    void rollbackThatTookEffectIsNotWrittenAgain() {
        Incident incident = rollingBack();
        waf.afterWrite(() -> {
            throw TIMEOUT;
        });
        runDue();

        expireLeases();
        runDue();

        assertThat(waf.changed).hasSize(2).last().isEqualTo("{}");
        assertThat(revisions(incident)).last().isEqualTo(new Revision("ROLLED_BACK", "{}"));
        assertHandedOver(incident, "변경 전 정책으로 되돌림. 원인 확인 필요");
    }

    @Test
    void rollbackIsHandedOverWhenThePolicyIsNeitherTheOldNorTheNewOne() {
        Incident incident = rollingBack();
        waf.nextChange(fail());
        runDue();
        waf.changeOutside("{\"BLOCK\":\"[941100]\"}");

        expireLeases();
        runDue();

        assertThat(waf.changed).hasSize(1);
        assertHandedOver(incident, "앞서 WAF 정책을 되돌린 결과를 모르는데, 지금 정책이 우리가 적용한 것과 다름. 지금 정책 확인 필요");
    }

    /** 이미 되돌아갔는데 읽기부터 거절됐다. 되돌리지 못했다고 적으면 사람이 반대로 안다. */
    @Test
    void refusedRollbackIsNotReportedWhileAnEarlierResultIsUnknown() {
        Incident incident = rollingBack();
        waf.afterWrite(() -> {
            throw TIMEOUT;
        });
        runDue();
        waf.nextChange(() -> new ChangeResult.NotApplicable("AWS가 요청을 거절함(ThrottlingException)"));
        expireLeases();
        runDue();
        assertThat(stateOf(incident)).isEqualTo("ROLLING_BACK");
        assertThat(jobs()).last().isEqualTo(new Job("ROLLBACK", "RUNNING"));

        expireLeases();
        runDue();

        assertThat(waf.changed).hasSize(2);
        assertThat(revisions(incident)).last().isEqualTo(new Revision("ROLLED_BACK", "{}"));
        assertHandedOver(incident, "변경 전 정책으로 되돌림. 원인 확인 필요");
    }

    /**
     * 앞 시도의 쓰기가 늦게 반영돼 이어받은 쓰기가 충돌했다. 바로 다시 쓴 요청은 또 충돌하거나, AWS가 한도로 거절한다. 적용하지 않았다고 적으면 바뀐 정책이 확인 없이 남는다.
     */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void failedWriteIsNotReportedWhileAnEarlierResultIsUnknown(boolean refused) {
        Incident incident = approved();
        waf.nextChange(fail());
        runDue();
        waf.nextChange(ChangeResult.Conflict::new);
        waf.nextChange(() -> {
            waf.changeOutside("{\"BLOCK\":\"[941100, 941110]\"}");
            return refused
                    ? new ChangeResult.NotApplicable("AWS가 요청을 거절함(ThrottlingException)")
                    : new ChangeResult.Conflict();
        });
        expireLeases();
        runDue();
        assertThat(stateOf(incident)).isEqualTo("APPLYING");
        assertThat(jobs()).last().isEqualTo(new Job("CHANGE_POLICY", "RUNNING"));

        expireLeases();
        runDue();

        assertThat(waf.writes).containsExactly("apply", "apply", "apply");
        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(revisions(incident)).extracting(Revision::kind).containsExactly("BEFORE_CHANGE", "APPLIED");
    }

    /** 앞 시도가 요청을 보내기 직전에 멈춰 있다가, 다음 시도가 끝낸 뒤에 깨어났다. 늦은 쓰기는 잠금 토큰이 막고, 이미 남은 기록은 다시 남기지 않는다. */
    @Test
    void lateWriteOfAnAttemptThatLostItsLeaseChangesNothing() {
        Incident incident = approved();
        ResponseWorker next = workerWith(properties);
        waf.beforeWrite(() -> {
            expireLeases();
            assertThat(next.runNext()).isTrue();
            assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        });

        runDue();

        assertThat(waf.writes).containsExactly("apply", "apply");
        assertThat(waf.changed).hasSize(1);
        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(revisions(incident)).extracting(Revision::kind).containsExactly("BEFORE_CHANGE", "APPLIED");
        assertThat(jobs()).last().isEqualTo(new Job("CONFIRM_PROPAGATION", "READY"));
    }

    @Test
    void lateRollbackOfAnAttemptThatLostItsLeaseChangesNothing() {
        Incident incident = rollingBack();
        ResponseWorker next = workerWith(properties);
        waf.beforeWrite(() -> {
            expireLeases();
            assertThat(next.runNext()).isTrue();
        });

        runDue();

        assertThat(waf.changed).hasSize(2);
        assertThat(revisions(incident))
                .filteredOn(revision -> revision.kind().equals("ROLLED_BACK"))
                .hasSize(1);
        assertHandedOver(incident, "변경 전 정책으로 되돌림. 원인 확인 필요");
    }

    /** 멈춰 있는 사이 다른 워커가 사람에게 넘겼다. 그사이 아무도 정책을 쓰지 않아 토큰이 그대로라 늦은 쓰기가 성공한다. */
    @ParameterizedTest
    @CsvSource({"CHANGE_POLICY, APPLIED", "ROLLBACK, ROLLED_BACK"})
    void lateWriteThatSucceedsAfterTheIncidentWasHandedOverIsRecorded(String kind, String recorded) {
        Incident incident = beforeJob(kind);
        ResponseWorker other = workerWith(properties);
        waf.beforeWrite(() -> {
            jdbc.sql("UPDATE job SET attempt = max_attempts WHERE state = 'RUNNING'")
                    .update();
            expireLeases();
            assertThat(other.runNext()).isTrue();
            assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        });

        runDue();

        assertOnlyTheWriteIsRecorded(incident, kind, recorded);
    }

    /** 정책을 읽는 사이 lease를 잃었다. 의도도 남기지 않고 WAF도 부르지 않아야 한다. */
    @Test
    void policyIsNotWrittenWithoutTheLease() {
        Incident incident = approved();
        runJobs(2);
        waf.beforeRead(() -> jdbc.sql("UPDATE job SET attempt = attempt + 1 WHERE state = 'RUNNING'")
                .update());

        assertThatThrownBy(() -> worker.runNext())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("lease is lost");

        assertThat(waf.writes).isEmpty();
        assertThat(intents(incident)).isEmpty();
    }

    /** 자산을 잠그는 전이도 lease가 그대로일 때만 한다. 사건 행을 기다리는 사이 다른 시도가 작업을 가져간 경우다. */
    @Test
    void targetIsNotLockedWithoutTheLease() throws Exception {
        Incident incident = approved();
        try (ExecutorService pool = Executors.newSingleThreadExecutor()) {
            Future<Boolean> late = transaction.execute(status -> {
                jdbc.sql("SELECT id FROM incident WHERE id = ? FOR UPDATE")
                        .param(incident.id())
                        .query(UUID.class)
                        .single();
                Future<Boolean> started = pool.submit(worker::runNext);
                awaitClaim();
                jdbc.sql("UPDATE job SET attempt = attempt + 1").update();
                return started;
            });

            assertThatThrownBy(() -> late.get(10, TimeUnit.SECONDS)).rootCause().hasMessageContaining("lease is lost");
        }

        assertThat(stateOf(incident)).isEqualTo("APPROVED");
    }

    /** 같은 상태에 있어도 대응안이 바뀌었으면 옛 작업이다. */
    @ParameterizedTest
    @ValueSource(strings = {"BASELINE", "CHANGE_POLICY", "CONFIRM_PROPAGATION", "REVERIFY", "ROLLBACK"})
    void jobOfAReplacedPlanDoesNothingInAnyState(String kind) {
        Incident incident = beforeJob(kind);
        String state = stateOf(incident);
        int sent = replaysOf(incident);
        List<String> writes = List.copyOf(waf.writes);
        replacePlan(incident);

        runDue();

        assertThat(waf.writes).isEqualTo(writes);
        assertThat(replaysOf(incident)).isEqualTo(sent);
        assertThat(stateOf(incident)).isEqualTo(state);
        assertThat(jobs()).last().isEqualTo(new Job(kind, "FAILED"));
    }

    /** 사람이 중단해도 이미 바뀐 정책은 남는다. 무엇을 썼는지 모르면 되돌릴 수 없다. */
    @ParameterizedTest
    @CsvSource({"CHANGE_POLICY, APPLIED", "ROLLBACK, ROLLED_BACK"})
    void policyWrittenWhileTheIncidentWasStoppedIsStillRecorded(String kind, String recorded) {
        Incident incident = beforeJob(kind);
        waf.afterWrite(() -> setState(incident, "MANUAL_REQUIRED"));

        runDue();

        assertOnlyTheWriteIsRecorded(incident, kind, recorded);
    }

    @ParameterizedTest
    @CsvSource({
        "PLAN, 적용하지 않음",
        "APPLY, 적용하지 않음",
        "BASELINE, 적용하지 않음",
        "CHANGE_POLICY, 적용하지 않음",
        "CONFIRM_PROPAGATION, 바꾼 정책은 그대로 둠",
        "REVERIFY, 바꾼 정책은 그대로 둠",
        "ROLLBACK, 바꾼 정책은 그대로 둠"
    })
    void jobThatNeverEndsIsHandedOver(String kind, String policy) {
        Incident incident = beforeJob(kind);
        giveUpOn(kind);

        runDue();

        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(history(incident))
                .last()
                .isEqualTo("INCIDENT_TRANSITION MANUAL_REQUIRED 작업(%s)을 3번 시도했지만 끝내지 못함. %s".formatted(kind, policy));
        assertThat(jobs()).last().isEqualTo(new Job(kind, "FAILED"));
    }

    /** 자산을 잠근 채 끝나지 않는 적용 작업. */
    @Test
    void applyJobThatNeverEndsReleasesTheTarget() {
        Incident incident = approved();
        waf.beforeRead(() -> {
            throw new Died();
        });
        for (int attempt = 1; attempt <= 3; attempt++) {
            assertThatThrownBy(() -> worker.runNext()).isInstanceOf(Died.class);
            assertThat(stateOf(incident)).isEqualTo("APPLYING");
            expireLeases();
        }

        runDue();

        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(jobs()).containsExactly(new Job("APPLY", "FAILED"));
    }

    @Test
    void writeWhoseResultIsNeverKnownSaysSo() {
        Incident incident = approved();
        for (int attempt = 1; attempt <= 3; attempt++) {
            waf.nextChange(fail());
            runDue();
            expireLeases();
        }

        runDue();

        assertThat(waf.writes).containsExactly("apply", "apply", "apply");
        assertThat(history(incident))
                .last()
                .isEqualTo("INCIDENT_TRANSITION MANUAL_REQUIRED 작업(CHANGE_POLICY)을 3번 시도했지만 끝내지 못함."
                        + " WAF 정책이 바뀌었는지 알 수 없음. 지금 정책 확인 필요");
    }

    @Test
    void rollbackWhoseResultIsNeverKnownSaysSo() {
        Incident incident = rollingBack();
        for (int attempt = 1; attempt <= 3; attempt++) {
            waf.nextChange(fail());
            runDue();
            expireLeases();
        }

        runDue();

        assertThat(history(incident))
                .last()
                .isEqualTo("INCIDENT_TRANSITION MANUAL_REQUIRED 작업(ROLLBACK)을 3번 시도했지만 끝내지 못함."
                        + " WAF 정책을 되돌렸는지 알 수 없음. 지금 정책 확인 필요");
    }

    /** 적용한 뒤 대상 WAF가 설정에서 빠졌다. 되돌리기를 부른 적이 없으니 되돌렸는지 모른다고 적으면 안 된다. */
    @Test
    void rollbackThatCannotReachTheWafIsNotRecordedAsTried() {
        Incident incident = rollingBack();
        ResponseWorker withoutTheWaf = workerWith(List.of(), properties);
        for (int attempt = 1; attempt <= 3; attempt++) {
            assertThatThrownBy(withoutTheWaf::runNext).isInstanceOf(RuntimeException.class);
            expireLeases();
        }

        runDue();

        assertThat(intents(incident)).singleElement().asString().startsWith("apply:");
        assertThat(waf.writes).containsExactly("apply");
        assertThat(history(incident))
                .last()
                .isEqualTo("INCIDENT_TRANSITION MANUAL_REQUIRED 작업(ROLLBACK)을 3번 시도했지만 끝내지 못함. 바꾼 정책은 그대로 둠");
    }

    @Test
    void jobThatNeverEndsDoesNotMoveAnIncidentThatNoLongerWaitsForIt() {
        Incident stopped = beforeJob("CHANGE_POLICY");
        setState(stopped, "RESOLVED");
        giveUpOn("CHANGE_POLICY");
        runDue();
        assertThat(stateOf(stopped)).isEqualTo("RESOLVED");
        assertThat(jobs()).last().isEqualTo(new Job("CHANGE_POLICY", "FAILED"));

        clean();
        Incident replaced = beforeJob("CHANGE_POLICY");
        replacePlan(replaced);
        giveUpOn("CHANGE_POLICY");
        runDue();
        assertThat(stateOf(replaced)).isEqualTo("APPLYING");
        assertThat(jobs()).last().isEqualTo(new Job("CHANGE_POLICY", "FAILED"));
    }

    /** 요청 세트를 보내는 데 lease보다 오래 걸려도 다른 워커가 가져가지 않는다. */
    @Test
    void longJobKeepsItsLease() throws Exception {
        Incident incident = beforeJob("BASELINE");
        ResponseWorker slow = workerWith(withLease(Duration.ofSeconds(1)));
        waf.beforeSend(() -> sleep(Duration.ofMillis(500)));
        try (ExecutorService pool = Executors.newSingleThreadExecutor()) {
            Future<Boolean> running = pool.submit(slow::runNext);
            awaitClaim();
            while (!running.isDone() && !worker.runNext()) {
                sleep(Duration.ofMillis(50));
            }
            assertThat(running.get(20, TimeUnit.SECONDS)).isTrue();
        }

        // 다른 워커가 무엇을 가져갔는지로 보지 않는다. BASELINE이 끝나는 순간 등록된 다음 작업일 수 있다.
        assertThat(jdbc.sql("SELECT attempt FROM job WHERE kind = 'BASELINE'")
                        .query(Integer.class)
                        .single())
                .isEqualTo(1);
        assertThat(replaysOf(incident)).isEqualTo(1);
        assertThat(jdbc.sql("SELECT updated_at - created_at > interval '2 seconds' FROM job WHERE kind = 'BASELINE'")
                        .query(Boolean.class)
                        .single())
                .isTrue();
    }

    /** 앱을 정상으로 끄면 스케줄러가 워커 스레드를 끊는다. 그래서 실패한 읽기를 사람에게 넘기면 배포할 때마다 대응이 멈춘다. */
    @Test
    void stoppingTheAppLeavesTheJobToTheNextAttempt() {
        Incident incident = approved();
        waf.beforeRead(() -> {
            Thread.currentThread().interrupt();
            throw TIMEOUT;
        });
        try {
            assertThatThrownBy(() -> worker.runNext()).hasMessageContaining("worker is stopping");
        } finally {
            assertThat(Thread.interrupted()).isTrue();
        }
        assertThat(stateOf(incident)).isEqualTo("APPLYING");
        assertThat(jobs()).last().isEqualTo(new Job("APPLY", "RUNNING"));

        waf.beforeRead(() -> {});
        expireLeases();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
    }

    /** 성공했다는 응답까지 받았으면 정책이 바뀐 것이 분명하다. 끊긴 뒤라도 반영한다. */
    @Test
    void writeThatSucceededIsRecordedEvenIfTheAppIsStopping() {
        Incident incident = beforeJob("CHANGE_POLICY");
        waf.afterWrite(() -> Thread.currentThread().interrupt());
        try {
            assertThat(worker.runNext()).isTrue();
        } finally {
            assertThat(Thread.interrupted()).isTrue();
        }

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(revisions(incident)).extracting(Revision::kind).containsExactly("BEFORE_CHANGE", "APPLIED");
    }

    /** 정책을 쓰다 끊기면 예외 없이 돌아온다. 그 뒤로 작업을 더 가져가면 그 작업의 시도만 하나 준다. */
    @Test
    void stoppingWorkerDoesNotTakeAnotherJob() {
        approved();
        Thread.currentThread().interrupt();
        try {
            worker.poll();
        } finally {
            assertThat(Thread.interrupted()).isTrue();
        }

        assertThat(jobs()).containsExactly(new Job("APPLY", "READY"));
    }

    /** 예외로 끝난 뒤에도 lease를 늘리면 아무도 이어받지 못한다. */
    @Test
    void leaseIsNotKeptAfterTheWorkerFailed() {
        beforeJob("CHANGE_POLICY");
        waf.beforeRead(() -> {
            throw new Died();
        });
        ResponseWorker failing = workerWith(withLease(Duration.ofSeconds(1)));
        assertThatThrownBy(failing::runNext).isInstanceOf(Died.class);
        waf.beforeRead(() -> {});

        sleep(Duration.ofMillis(1_500));

        assertThat(worker.runNext()).isTrue();
    }

    @Test
    void sendingStopsWhenTheLeaseIsLost() {
        Incident incident = beforeJob("BASELINE");
        ResponseWorker slow = workerWith(withLease(Duration.ofSeconds(1)));
        AtomicInteger sent = new AtomicInteger();
        waf.beforeSend(() -> {
            if (sent.incrementAndGet() == 2) {
                jdbc.sql("UPDATE job SET attempt = attempt + 1 WHERE state = 'RUNNING'")
                        .update();
                sleep(Duration.ofSeconds(1));
            }
        });

        assertThatThrownBy(slow::runNext)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("lease is lost");

        assertThat(sent).hasValue(2);
        assertThat(stateOf(incident)).isEqualTo("APPLYING");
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

        replaysOf(target, logs).send(revision, target, () -> {});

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

    /** 다음 확인 때 다시 가져온다. 여기서 예외가 나가면 lease가 지날 때까지 멈추고 시도만 하나 쓴다. */
    @Test
    void failureToFetchTheLogIsNotAnError() {
        applied();
        WafLogSource broken = logSource(period -> {
            throw new IllegalStateException("API server is down");
        });

        assertThat(replaysOf(waf, broken).result(lastReplay(), FakeWaf.ASSET).complete())
                .isTrue(); // 이미 저장한 로그로 답한다.
    }

    /** 사람에게 넘어간 사건은 그대로고, 무엇을 썼는지만 남았다. */
    private void assertOnlyTheWriteIsRecorded(Incident incident, String kind, String recorded) {
        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(revisions(incident))
                .last()
                .isEqualTo(new Revision(recorded, waf.current().spec()));
        assertThat(jobs()).last().isEqualTo(new Job(kind, "FAILED"));
    }

    // ---- 준비

    /** 정책을 되돌리는 작업이 기다리는 사건. 정책은 켜지지 않는다. */
    private Incident rollingBack() {
        Incident incident = appliedLongAgo();
        waf.propagation(() -> Propagation.PENDING);
        makeDue();
        assertThat(worker.runNext()).isTrue();
        assertThat(stateOf(incident)).isEqualTo("ROLLING_BACK");
        return incident;
    }

    /** 이 종류의 작업이 청구를 기다리는 사건. */
    private Incident beforeJob(String kind) {
        Incident incident = switch (kind) {
            case "PLAN" -> proposed("942270");
            case "ROLLBACK" -> rollingBack();
            default -> approved();
        };
        runJobs(
                switch (kind) {
                    case "BASELINE" -> 1;
                    case "CHANGE_POLICY" -> 2;
                    case "CONFIRM_PROPAGATION" -> 3;
                    case "REVERIFY" -> 4;
                    default -> 0;
                });
        assertThat(jobs()).last().isEqualTo(new Job(kind, "READY"));
        return incident;
    }

    private void runJobs(int count) {
        for (int i = 0; i < count; i++) {
            assertThat(worker.runNext()).isTrue();
            makeDue();
        }
    }

    /** 마지막 시도까지 죽은 작업으로 만든다. */
    private void giveUpOn(String kind) {
        jdbc.sql("UPDATE job SET state = 'RUNNING', attempt = max_attempts, lease_owner = 'dead',"
                        + " lease_expires_at = now() - interval '1 second' WHERE kind = ? AND state = 'READY'")
                .param(kind)
                .update();
    }

    /** 가져간 채 끝나지 않은 작업의 lease가 지났다. */
    private void expireLeases() {
        jdbc.sql("UPDATE job SET lease_expires_at = now() - interval '1 second' WHERE state = 'RUNNING'")
                .update();
    }

    private void enqueueChange(Incident incident) {
        UUID before = policies.add(PolicyRecords.Kind.BEFORE_CHANGE, FakeWaf.ASSET, incident.id(), EMPTY);
        queue.enqueue(
                "CHANGE_POLICY",
                incident.id(),
                null,
                "{\"planId\": \"%s\", \"beforeId\": \"%s\"}".formatted(incident.plan(), before));
    }

    private List<String> intents(Incident incident) {
        return jdbc.sql("SELECT idempotency_key || ' ' || from_sha256 || ' ' || to_sha256 FROM policy_write_intent"
                        + " WHERE incident_id = ? ORDER BY created_at")
                .param(incident.id())
                .query(String.class)
                .list();
    }

    private ResponseWorker workerWith(ResponseConfiguration.Properties settings) {
        return workerWith(List.of(waf), settings);
    }

    private ResponseWorker workerWith(List<WafAdapter> wafs, ResponseConfiguration.Properties settings) {
        WafTarget target = new WafTarget(plans, policies, planner, replays, wafs, settings);
        return new ResponseWorker(queue, plans, transitions, audit, policies, target, settings, transaction);
    }

    private ResponseConfiguration.Properties withLease(Duration lease) {
        return new ResponseConfiguration.Properties(
                properties.confirmInterval(),
                properties.maxPropagationWait(),
                properties.maxLogWait(),
                properties.maxRetestWait(),
                properties.busyRetryInterval(),
                lease,
                properties.maxRuleChanges(),
                properties.normalRequestRules(),
                properties.requestSet());
    }

    /** 다른 스레드의 워커가 작업을 가져갈 때까지 기다린다. */
    private void awaitClaim() {
        for (int i = 0; i < 500; i++) {
            if (jdbc.sql("SELECT count(*) FROM job WHERE state = 'RUNNING'")
                            .query(Integer.class)
                            .single()
                    > 0) {
                return;
            }
            sleep(Duration.ofMillis(20));
        }
        throw new AssertionError("no job was claimed");
    }

    private static void sleep(Duration time) {
        try {
            Thread.sleep(time);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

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
}
