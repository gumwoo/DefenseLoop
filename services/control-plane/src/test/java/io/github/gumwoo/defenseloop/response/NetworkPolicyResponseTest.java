package io.github.gumwoo.defenseloop.response;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.github.gumwoo.defenseloop.FakeProbes;
import io.github.gumwoo.defenseloop.RoleAccountTest;
import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRuns;
import io.github.gumwoo.defenseloop.execution.NetworkPolicyAdapter;
import io.github.gumwoo.defenseloop.execution.NetworkPolicyApi;
import io.github.gumwoo.defenseloop.execution.PolicySnapshot;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * 느슨해진 ledger-ingress를 고치는 대응을 작업 하나씩 돌린다. 앱은 네트워크 정책 실행기의 DB 권한만 갖는다.
 *
 * <p>API 서버와 프로브는 흉내이고, 프로브는 정책이 여는 대로 답한다.
 *
 * <p>적용과 되돌리기를 이어받는 규칙은 WAF와 함께 쓰는 워커에 있어 ResponseWorkerTest가 본다. 여기서는 네트워크 정책에서 달라지는 것을 본다.
 */
@Import({TestcontainersConfiguration.class, NetworkPolicyResponseTest.Shop.class})
@SpringBootTest(
        properties = {
            "defenseloop.response.poll-interval=1h",
            "defenseloop.connectivity.asset-id=asset-shop",
            "spring.datasource.hikari.connection-init-sql=SET ROLE defenseloop_network_policy_executor"
        })
class NetworkPolicyResponseTest extends RoleAccountTest implements ResponseSteps {

    private static final String SHOP = "asset-shop";
    private static final String LEDGER = "ledger-ingress";
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final FakeProbes probes = new FakeProbes();
    private static final NetworkPolicyApi api = new NetworkPolicyApi();

    /** 네임스페이스 안의 모두에게 열렸다. */
    private static final String OPEN_TO_ALL = """
            [{"from": [{"podSelector": {}}], "ports": [{"port": 5432, "protocol": "TCP"}]}]""";

    private static final String ONLY_ORDERS = """
            [{"from": [{"podSelector": {"matchLabels": {"network-role": "orders"}}}],
              "ports": [{"port": 5432, "protocol": "TCP"}]}]""";

    @TestConfiguration(proxyBeanMethods = false)
    static class Shop {
        @Bean
        NetworkPolicyAdapter shopPolicies() {
            return new NetworkPolicyAdapter(SHOP, api.client(), "shop");
        }
    }

    @DynamicPropertySource
    static void probes(DynamicPropertyRegistry properties) {
        probes.settings().forEach((name, url) -> properties.add(name, () -> url));
    }

    @AfterAll
    static void stop() {
        api.close();
        probes.close();
    }

    record Change(
            String policy, String destination, int port, List<String> before, List<String> after, String matrix) {}

    @Autowired
    @Qualifier("networkPolicyResponseWorker")
    ResponseWorker worker;

    @Autowired
    NetworkPolicyAdapter adapter;

    @Autowired
    ConnectivityRuns connectivity;

    @Autowired
    TransactionTemplate transaction;

    NetworkPolicyResponseTest() {
        super("defenseloop_network_policy_executor");
    }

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
        probes.reset();
        api.reset();
        api.drives(probes);
        api.changeIngress(LEDGER, OPEN_TO_ALL);
        jdbc.sql("DELETE FROM job").update();
        jdbc.sql("UPDATE incident SET state = 'MANUAL_REQUIRED'").update();
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, 'K8S_NAMESPACE', 'shop', 'LOCAL')"
                        + " ON CONFLICT DO NOTHING")
                .param(SHOP)
                .update();
    }

    // ---- 바꿀 출발지 정하기

    @Test
    void planLeavesOnlyTheSourcesInTheMatrixAndWaitsForApproval() {
        Incident incident = proposed();

        runDue();

        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
        assertThat(changes(incident))
                .containsExactly(new Change(
                        LEDGER, "ledger", 5432, List.of("*"), List.of("orders"), connectivity.matrixSha256()));
        assertThat(history(incident))
                .containsExactly("INCIDENT_TRANSITION VALIDATED ledger-ingress에 출발지 orders만 남기기로 함");
        assertThat(api.dryRuns()).isEqualTo(1);
        assertThat(api.writes()).isZero();
        assertThat(jobs()).containsExactly("NETWORK_PLAN SUCCEEDED");
    }

    @Test
    void planThatTheApiServerRefusesNeverReachesApproval() {
        api.failPatchWith(403);
        Incident incident = proposed();

        runDue();

        assertThat(changes(incident)).isEmpty();
        assertHandedOver(incident, "바꿀 내용을 정하지 못함(ledger-ingress): API 서버가 요청을 거절함(HTTP 403)");
    }

    /** 정책은 맞는데 통신이 열려 있다. 다른 정책이 연 것이라 이 정책을 고쳐도 풀리지 않는다. */
    @Test
    void violationThatThisPolicyDidNotCauseIsHandedOver() {
        api.changeIngress(LEDGER, ONLY_ORDERS);
        Incident incident = proposed();

        runDue();

        assertHandedOver(incident, "바꿀 내용을 정하지 못함(ledger-ingress): 정책은 이미 허용한 출발지만 열고 있음. 다른 정책이 연 것인지 확인 필요");
        assertThat(api.dryRuns()).isZero();
    }

    @Test
    void unreadablePolicyIsHandedOver() {
        api.failReadWith(500);
        Incident incident = proposed();

        runDue();

        assertHandedOver(incident, "네트워크 정책을 읽거나 적용해 보지 못해 바꿀 내용을 정하지 못함");
    }

    @Test
    void anotherTemplateOrAnUnknownDestinationIsHandedOver() {
        Incident anotherTemplate = insertIncident("PROPOSED", "waf-rule-block-v1", "ledger");
        propose(anotherTemplate);
        runDue();
        assertHandedOver(anotherTemplate, "네트워크 정책을 고치는 대응이 아님");

        for (String destination : new String[] {null, "web", "../secrets"}) {
            Incident unknown = insertIncident("PROPOSED", NetworkPolicyTarget.TEMPLATE, destination);
            propose(unknown);
            runDue();
            assertHandedOver(unknown, "사건의 목적지로 오는 통신 가운데 허용 목록에 있는 것이 없어 바꿀 내용을 정하지 못함");
        }
    }

    // ---- 적용과 재검증

    @Test
    void approvedChangeClosesTheViolationAndIsResolved() {
        Incident incident = approved();

        runToTheEnd();

        assertThat(stateOf(incident)).isEqualTo("RESOLVED");
        assertThat(api.ingress(LEDGER)).isEqualTo(JSON.readTree(ONLY_ORDERS));
        assertThat(api.writes()).isEqualTo(1);
        assertThat(history(incident))
                .map(line -> line.replaceAll("약 \\d+(~\\d+)?초", "약 N초"))
                .containsExactly(
                        "INCIDENT_TRANSITION VALIDATED ledger-ingress에 출발지 orders만 남기기로 함",
                        "INCIDENT_TRANSITION APPLYING 적용 시작",
                        "INCIDENT_TRANSITION VERIFYING 네트워크 정책 변경. 켜지기를 기다림",
                        "POLICY_ACTIVE null 정책을 쓴 지 약 N초 뒤에 확인",
                        "INCIDENT_TRANSITION RESOLVED"
                                + " 재검증 통과: 필수 통신은 열려 있고 막혀 있어야 할 통신은 막힘(orders-to-ledger, web-to-ledger)");
        assertThat(jobs())
                .containsExactly(
                        "NETWORK_PLAN SUCCEEDED",
                        "NETWORK_APPLY SUCCEEDED",
                        "NETWORK_BASELINE SUCCEEDED",
                        "NETWORK_CHANGE_POLICY SUCCEEDED",
                        "NETWORK_CONFIRM_PROPAGATION SUCCEEDED",
                        "NETWORK_REVERIFY SUCCEEDED");
        // 시험마다 그때 켜져 있던 정책이 남는다.
        assertThat(tests(incident))
                .containsExactly(
                        "BEFORE_CHANGE web-to-ledger OPEN",
                        "BEFORE_CHANGE orders-to-ledger OPEN",
                        "APPLIED web-to-ledger BLOCKED",
                        "APPLIED orders-to-ledger OPEN");
    }

    /** orders의 라벨이 전부터 어긋나 있었고, 정책이 모두에게 열려 있어 드러나지 않았다. 고친 정책이 필수 통신을 끊는다. */
    @Test
    void requiredConnectionThatIsCutRollsThePolicyBack() {
        api.relabel("orders", "order");
        Incident incident = approved();

        runToTheEnd();

        assertHandedOver(incident, "변경 전 정책으로 되돌림. 필수 통신이 끊긴 원인 확인 필요. 허용되지 않은 통신이 열려 있을 수 있음");
        assertThat(history(incident))
                .contains("INCIDENT_TRANSITION ROLLING_BACK 재검증 실패: 열려 있던 필수 통신이 막힘(orders-to-ledger)")
                // 위반이 막힌 것도 봤으므로 켜진 것은 맞다.
                .anyMatch(it -> it.startsWith("POLICY_ACTIVE"));
        assertThat(api.ingress(LEDGER)).isEqualTo(JSON.readTree(OPEN_TO_ALL));
        assertThat(api.writes()).isEqualTo(2);
        assertThat(revisions(incident)).containsExactly("BEFORE_CHANGE", "APPLIED", "ROLLED_BACK");
    }

    /** 필수 통신은 끊겼는데 위반은 아직 열려 있다. 위반이 막히기를 기다리는 5분 동안 끊어 두지 않는다. */
    @Test
    void cutConnectionIsRolledBackWithoutWaitingForTheViolationToClose() {
        Incident incident = writtenButNotYetActive();
        probes.answer("orders", "ledger:5432", FakeProbes.TIMED_OUT);

        makeDue();
        runDue();

        assertHandedOver(incident, "변경 전 정책으로 되돌림. 필수 통신이 끊긴 원인 확인 필요. 허용되지 않은 통신이 열려 있을 수 있음");
        // 막을 통신이 아직 열려 있으므로 켜졌다고 적지 않는다.
        assertThat(history(incident)).noneMatch(it -> it.startsWith("POLICY_ACTIVE"));
    }

    /** 쓰기 전부터 막혀 있었으면, 쓴 뒤에 막혀 있는 것은 정책이 켜졌다는 증거가 아니다. */
    @Test
    void violationThatWasAlreadyClosedIsResolvedWithoutSayingThePolicyIsActive() {
        Incident incident = approved();
        probes.answer("web", "ledger:5432", FakeProbes.TIMED_OUT);

        runToTheEnd();

        assertThat(tests(incident)).contains("BEFORE_CHANGE web-to-ledger BLOCKED", "APPLIED web-to-ledger BLOCKED");
        assertThat(api.writes()).isEqualTo(1);
        assertThat(stateOf(incident)).isEqualTo("RESOLVED");
        assertThat(history(incident))
                .noneMatch(it -> it.startsWith("POLICY_ACTIVE"))
                .last()
                .asString()
                .endsWith(". 정책을 바꾸기 전부터 막혀 있어 정책이 켜졌는지는 확인하지 못함(web-to-ledger)");
    }

    @Test
    void waitsUntilTheViolationIsClosed() {
        Incident incident = writtenButNotYetActive();
        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(jobs()).last().isEqualTo("NETWORK_CONFIRM_PROPAGATION READY");

        probes.answer("web", "ledger:5432", FakeProbes.TIMED_OUT);
        runToTheEnd();

        assertThat(stateOf(incident)).isEqualTo("RESOLVED");
    }

    /** 되돌리면 열린 채로 두는 것과 같다. 켜진 것을 보지 못했으므로 켜졌다는 기록도 남기지 않는다. */
    @Test
    void violationThatNeverClosesIsHandedOverWithThePolicyKept() {
        Incident incident = writtenButNotYetActive();
        backdate(incident, "APPLIED", "appliedId", "5 minutes");

        makeDue();
        runDue();

        assertHandedOver(incident, "재검증에서 확인할 것이 남음: 막혀 있어야 할 통신이 아직 열려 있음(web-to-ledger). 바꾼 정책은 그대로 둠");
        assertThat(api.ingress(LEDGER)).isEqualTo(JSON.readTree(ONLY_ORDERS));
        assertThat(history(incident)).noneMatch(it -> it.startsWith("POLICY_ACTIVE"));
    }

    /** 5분 안에 막힌 것을 확인하지 못했어도, 그때 시험해서 막혀 있으면 해결이다. */
    @Test
    void violationThatClosedLateIsResolved() {
        Incident incident = writtenButNotYetActive();
        backdate(incident, "APPLIED", "appliedId", "5 minutes");
        probes.answer("web", "ledger:5432", FakeProbes.TIMED_OUT);

        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("RESOLVED");
    }

    /** 전에 열려 있었는지 모르면, 바꾼 뒤 끊겨도 되돌려야 하는지 알 수 없다. */
    @Test
    void policyIsNotChangedUntilTheBaselineIsKnown() {
        probes.answer("orders", "ledger:5432", FakeProbes.REFUSED);
        Incident incident = approved();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("APPLYING");
        assertThat(jobs()).last().isEqualTo("NETWORK_BASELINE READY");
        backdate(incident, "BEFORE_CHANGE", "beforeId", "5 minutes");
        makeDue();
        runDue();

        assertHandedOver(incident, "결과를 알 수 없는 통신이 있어 재검증 기준을 재지 못함(orders-to-ledger). 적용하지 않음");
        assertThat(api.writes()).isZero();
    }

    /** 고치지 않을 목적지의 결과를 모르는 것은 막지 않는다. */
    @Test
    void unknownResultElsewhereDoesNotStopTheBaseline() {
        probes.answer("web", "orders:8080", FakeProbes.REFUSED);
        Incident incident = approved();

        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
    }

    @Test
    void unknownRetestIsTriedAgainAndThenHandedOverWithThePolicyKept() {
        Incident incident = written();
        probes.answer("web", "orders:8080", FakeProbes.REFUSED);
        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(jobs()).last().isEqualTo("NETWORK_REVERIFY READY");

        backdate(incident, "APPLIED", "appliedId", "9 minutes");
        makeDue();
        runDue();
        assertThat(jobs()).last().isEqualTo("NETWORK_REVERIFY READY");

        backdate(incident, "APPLIED", "appliedId", "10 minutes");
        makeDue();
        runDue();
        assertHandedOver(incident, "결과를 알 수 없는 통신이 있어 재검증하지 못함(web-to-orders). 바꾼 정책은 그대로 둠");
        assertThat(api.writes()).isEqualTo(1);
    }

    /** 정책을 다시 읽지 못했으면 시험 결과가 우리 정책의 것인지 모른다. */
    @Test
    void isNotResolvedWhileThePolicyCannotBeRead() {
        Incident incident = atReverify();
        api.failReadWith(500);
        makeDue();
        runDue();
        assertThat(stateOf(incident)).isEqualTo("VERIFYING");

        backdate(incident, "APPLIED", "appliedId", "10 minutes");
        makeDue();
        runDue();
        assertHandedOver(incident, "재검증한 뒤 네트워크 정책이 그대로인지 확인하지 못함. 바꾼 정책은 그대로 둠");
    }

    @Test
    void policyChangedByOthersIsLeftAlone() {
        Incident waiting = written();
        api.changeIngress(LEDGER, OPEN_TO_ALL);
        makeDue();
        runDue();
        assertHandedOver(waiting, "켜지기를 기다리는 동안 다른 쪽이 네트워크 정책을 바꿈");

        jdbc.sql("DELETE FROM job").update();
        Incident retesting = atReverify();
        api.changeIngress(LEDGER, OPEN_TO_ALL);
        makeDue();
        runDue();
        assertHandedOver(retesting, "재검증하는 동안 다른 쪽이 네트워크 정책을 바꿈");
        assertThat(api.ingress(LEDGER)).isEqualTo(JSON.readTree(OPEN_TO_ALL));
    }

    // ---- 정한 뒤 달라진 것

    @Test
    void policyOrMatrixChangedAfterPlanningIsPlannedAgain() {
        Incident incident = approved();
        api.changeOutside(
                LEDGER,
                it -> ((ObjectNode) it.path("metadata")).putObject("labels").put("team", "platform"));
        runDue();
        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
        assertThat(history(incident)).contains("INCIDENT_TRANSITION PROPOSED 대응을 정한 뒤 네트워크 정책이 바뀌어 바꿀 규칙을 다시 정함");

        jdbc.sql("DELETE FROM job").update();
        Incident older = decidedWithAnotherMatrix();
        approve(older);
        runDue();
        assertThat(stateOf(older)).isEqualTo("VALIDATED");
        assertThat(history(older)).contains("INCIDENT_TRANSITION PROPOSED 대응을 정한 뒤 허용 목록이 바뀌어 바꿀 규칙을 다시 정함");
        assertThat(api.writes()).isZero();
    }

    /** 앞서 쓴 뒤 매트릭스가 바뀌었어도 정책은 이미 바뀌었다. 다시 정하러 가면 바뀐 정책이 확인 없이 남는다. */
    @Test
    void writtenPolicyIsVerifiedEvenIfTheMatrixChanged() {
        Incident incident = decidedWithAnotherMatrix();
        PolicySnapshot before = adapter.read(LEDGER);
        UUID beforeId = insertRevision(incident, before);
        api.changeIngress(LEDGER, ONLY_ORDERS);
        jdbc.sql("INSERT INTO policy_write_intent (idempotency_key, incident_id, asset_id, from_sha256, to_sha256)"
                        + " VALUES (?, ?, ?, ?, ?)")
                .params(
                        "apply:" + incident.plan(),
                        incident.id(),
                        SHOP,
                        before.sha256(),
                        adapter.read(LEDGER).sha256())
                .update();
        jdbc.sql("UPDATE incident SET state = 'APPLYING' WHERE id = ?")
                .param(incident.id())
                .update();
        jdbc.sql("INSERT INTO job (kind, incident_id, payload) VALUES ('NETWORK_CHANGE_POLICY', ?, CAST(? AS jsonb))")
                .params(
                        incident.id(),
                        "{\"planId\": \"%s\", \"beforeId\": \"%s\"}".formatted(incident.plan(), beforeId))
                .update();

        runDue();

        assertThat(stateOf(incident)).isEqualTo("VERIFYING");
        assertThat(api.writes()).isZero();
    }

    /** 매트릭스가 다르면 무엇을 시험했는지가 다르다. */
    @Test
    void runsOfDifferentMatricesAreNotCompared() {
        Incident incident = atReverify();
        ConnectivityRun run = connectivityOf(incident);
        ConnectivityRun other =
                new ConnectivityRun(UUID.randomUUID(), "0".repeat(64), run.startedAt(), run.finishedAt(), run.checks());
        transaction.executeWithoutResult(status -> connectivity.save(other, null));
        jdbc.sql("UPDATE job SET payload = jsonb_set(payload, '{baselineId}', to_jsonb(CAST(? AS text)))"
                        + " WHERE state = 'READY'")
                .param(other.id().toString())
                .update();

        makeDue();
        runDue();

        assertHandedOver(incident, "기준을 잰 뒤 허용 목록이 바뀌어 전후를 견줄 수 없음. 바꾼 정책은 그대로 둠");
    }

    /** 정책은 저장됐는데 답을 받지 못했다. 다시 쓰지 않고 지금 정책과 대조해 이어 간다. */
    @Test
    void writeWhoseAnswerWasLostIsPickedUpWithoutWritingAgain() {
        Incident incident = approved();
        api.loseNextAnswer();
        runDue();
        assertThat(jobs()).last().isEqualTo("NETWORK_CHANGE_POLICY RUNNING");

        jdbc.sql("UPDATE job SET lease_expires_at = now() - interval '1 second' WHERE state = 'RUNNING'")
                .update();
        runToTheEnd();

        assertThat(stateOf(incident)).isEqualTo("RESOLVED");
        assertThat(api.writes()).isEqualTo(1);
        assertThat(history(incident)).contains("INCIDENT_TRANSITION VERIFYING 앞서 쓴 네트워크 정책이 반영된 것을 확인. 켜지기를 기다림");
    }

    /** 클러스터를 다시 만들면 정책은 초기 구성으로 돌아가 있다. 옛 정책의 기록으로 새 클러스터를 고치지 않는다. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void policyOfARebuiltClusterIsNotTouched(boolean written) {
        Incident incident = written ? written() : approved();
        api.reset();

        makeDue();
        runDue();

        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(api.writes()).isZero();
        assertThat(history(incident))
                .last()
                .isEqualTo("INCIDENT_TRANSITION MANUAL_REQUIRED "
                        + (written
                                ? "켜지기를 기다리는 동안 다른 쪽이 네트워크 정책을 바꿈"
                                : "바꿀 내용을 정하지 못함(ledger-ingress): 정책은 이미 허용한 출발지만 열고 있음." + " 다른 정책이 연 것인지 확인 필요"));
    }

    // ---- 설정

    @Test
    void executorAndTestsMustBeAboutTheSameNamespace() {
        ConnectivityRuns another = mock();
        when(another.assetId()).thenReturn("asset-other");

        for (Optional<ConnectivityRuns> runs : List.of(Optional.of(another), Optional.<ConnectivityRuns>empty())) {
            assertThatThrownBy(() -> target(Optional.of(adapter), runs))
                    .hasMessageContaining("must be the same as defenseloop.network-policy.asset-id");
        }
        assertThat(target(Optional.empty(), Optional.of(another)).isConfigured())
                .isFalse();
    }

    private static NetworkPolicyTarget target(
            Optional<NetworkPolicyAdapter> adapter, Optional<ConnectivityRuns> connectivity) {
        return new NetworkPolicyTarget(null, null, adapter, connectivity, null, null, null);
    }

    // ---- 준비

    private Incident proposed() {
        return propose(insertIncident("PROPOSED", NetworkPolicyTarget.TEMPLATE, "ledger"));
    }

    private Incident approved() {
        Incident incident = proposed();
        runDue();
        assertThat(stateOf(incident)).isEqualTo("VALIDATED");
        return approve(incident);
    }

    /** 정책을 썼고, 켜졌는지는 아직 보지 않았다. */
    private Incident written() {
        Incident incident = approved();
        runDue();
        assertThat(jobs()).last().isEqualTo("NETWORK_CONFIRM_PROPAGATION READY");
        return incident;
    }

    /** 정책을 썼지만 노드에는 아직 옛 규칙이 남아 web의 연결이 된다. */
    private Incident writtenButNotYetActive() {
        Incident incident = written();
        probes.answer("web", "ledger:5432", FakeProbes.OPEN);
        return incident;
    }

    /** 막힌 것을 확인했고, 재검증 작업이 기다린다. */
    private Incident atReverify() {
        Incident incident = written();
        makeDue();
        assertThat(worker.runNext()).isTrue();
        assertThat(jobs()).last().isEqualTo("NETWORK_REVERIFY READY");
        return incident;
    }

    private Incident decidedWithAnotherMatrix() {
        Incident incident = insertIncident("VALIDATED", NetworkPolicyTarget.TEMPLATE, "ledger");
        jdbc.sql("""
                        INSERT INTO network_policy_change
                            (analysis_result_id, asset_id, policy_name, destination, port, sources_before,
                             sources_after, base_sha256, matrix_sha256)
                        VALUES (?, ?, 'ledger-ingress', 'ledger', 5432, '{*}', '{orders}', ?, repeat('0', 64))
                        """)
                .params(incident.plan(), SHOP, adapter.read(LEDGER).sha256())
                .update();
        return incident;
    }

    private Incident insertIncident(String state, String template, String destination) {
        UUID id = jdbc.sql("INSERT INTO incident (dedup_key, title, state, target_asset_id)"
                        + " VALUES (?, 'test', ?, ?) RETURNING id")
                .params(UUID.randomUUID().toString(), state, SHOP)
                .query(UUID.class)
                .single();
        String raw = """
                {"incidentId": "%s", "incidentType": "NETWORK_POLICY_VIOLATION", "riskLevel": "HIGH",
                 "uncertainty": "LOW", "templateId": "%s", "impactScope": [],
                 "findings": [{"field": "a", "value": "b", "evidenceIds": ["c"]}]}""".formatted(id, template);
        UUID plan = jdbc.sql("INSERT INTO analysis_result (incident_id, raw, target_asset_id, received_at, analyzer)"
                        + " VALUES (?, ?, ?, now() - interval '1 hour', 'RULES') RETURNING id")
                .params(id, raw, SHOP)
                .query(UUID.class)
                .single();
        jdbc.sql("UPDATE incident SET analysis_result_id = ? WHERE id = ?")
                .params(plan, id)
                .update();
        if (destination != null) {
            UUID run = UUID.randomUUID();
            jdbc.sql("INSERT INTO connectivity_run (id, asset_id, matrix_sha256, started_at, finished_at)"
                            + " VALUES (?, ?, ?, now(), now())")
                    .params(run, SHOP, connectivity.matrixSha256())
                    .update();
            jdbc.sql("INSERT INTO network_incident (incident_id, asset_id, destination, run_id) VALUES (?, ?, ?, ?)")
                    .params(id, SHOP, destination, run)
                    .update();
        }
        return new Incident(id, plan);
    }

    private Incident propose(Incident incident) {
        enqueue("NETWORK_PLAN", incident);
        return incident;
    }

    private Incident approve(Incident incident) {
        jdbc.sql("UPDATE incident SET state = 'APPROVED' WHERE id = ?")
                .param(incident.id())
                .update();
        enqueue("NETWORK_APPLY", incident);
        return incident;
    }

    /** 대응안을 저장하거나 승인하는 쪽은 control-plane이라, 첫 작업은 소유자 계정으로 넣는다. */
    private void enqueue(String kind, Incident incident) {
        jdbc.sql("INSERT INTO job (kind, incident_id, payload) VALUES (?, ?, CAST(? AS jsonb))")
                .params(kind, incident.id(), "{\"planId\": \"%s\"}".formatted(incident.plan()))
                .update();
    }

    private UUID insertRevision(Incident incident, PolicySnapshot policy) {
        return jdbc.sql("""
                        INSERT INTO policy_revision (asset_id, incident_id, kind, spec, spec_sha256, lock_token)
                        VALUES (?, ?, 'BEFORE_CHANGE', CAST(? AS jsonb), ?, ?) RETURNING id
                        """)
                .params(SHOP, incident.id(), policy.spec(), policy.sha256(), policy.lockToken())
                .query(UUID.class)
                .single();
    }

    private void runToTheEnd() {
        for (int i = 0; i < 5; i++) {
            makeDue();
            runDue();
        }
    }

    // ---- 확인

    private void assertHandedOver(Incident incident, String reason) {
        assertThat(stateOf(incident)).isEqualTo("MANUAL_REQUIRED");
        assertThat(history(incident)).last().isEqualTo("INCIDENT_TRANSITION MANUAL_REQUIRED " + reason);
        assertThat(jobs()).allMatch(it -> it.endsWith(" SUCCEEDED"));
    }

    private List<Change> changes(Incident incident) {
        return jdbc.sql("SELECT * FROM network_policy_change WHERE analysis_result_id = ?")
                .param(incident.plan())
                .query((rs, row) -> new Change(
                        rs.getString("policy_name"),
                        rs.getString("destination"),
                        rs.getInt("port"),
                        List.of((String[]) rs.getArray("sources_before").getArray()),
                        List.of((String[]) rs.getArray("sources_after").getArray()),
                        rs.getString("matrix_sha256")))
                .list();
    }

    private List<String> jobs() {
        return jdbc.sql("SELECT kind || ' ' || state FROM job ORDER BY created_at")
                .query(String.class)
                .list();
    }

    private List<String> revisions(Incident incident) {
        return jdbc.sql("SELECT kind FROM policy_revision WHERE incident_id = ? ORDER BY created_at")
                .param(incident.id())
                .query(String.class)
                .list();
    }

    private ConnectivityRun connectivityOf(Incident incident) {
        return connectivity.find(
                jdbc.sql("""
                        SELECT r.id FROM connectivity_run r JOIN policy_revision p ON p.id = r.policy_revision_id
                        WHERE p.incident_id = ?
                        """).param(incident.id()).query(UUID.class).single());
    }

    /** 사건에 딸린 시험에서 ledger로 가는 통신의 결과. */
    private List<String> tests(Incident incident) {
        return jdbc.sql("""
                        SELECT p.kind || ' ' || c.name || ' ' || c.result
                        FROM connectivity_run r
                        JOIN policy_revision p ON p.id = r.policy_revision_id
                        JOIN connectivity_check c ON c.run_id = r.id
                        WHERE p.incident_id = ? AND c.destination = 'ledger'
                        ORDER BY r.started_at, c.name DESC
                        """).param(incident.id()).query(String.class).list();
    }
}
