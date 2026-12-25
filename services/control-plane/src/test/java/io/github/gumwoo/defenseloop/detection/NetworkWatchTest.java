package io.github.gumwoo.defenseloop.detection;

import static io.github.gumwoo.defenseloop.FakeProbes.OPEN;
import static io.github.gumwoo.defenseloop.FakeProbes.REFUSED;
import static io.github.gumwoo.defenseloop.FakeProbes.TIMED_OUT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.doCallRealMethod;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.github.gumwoo.defenseloop.FakeProbes;
import io.github.gumwoo.defenseloop.RoleAccountTest;
import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Check;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Result;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRuns;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.DetectedIncidents;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.util.AopTestUtils;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/** 프로브의 답이 사건이 되기까지. 규칙은 docs/design/network-incident.md. 앱은 로그 수집기의 DB 권한만 갖는다. */
@Import(TestcontainersConfiguration.class)
@ExtendWith(OutputCaptureExtension.class)
@SpringBootTest(
        properties = {
            "defenseloop.connectivity.asset-id=asset-shop",
            "spring.datasource.hikari.connection-init-sql=SET ROLE defenseloop_log_collector"
        })
class NetworkWatchTest extends RoleAccountTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String SHOP = "asset-shop";
    private static final FakeProbes probes = new FakeProbes();

    private record Incident(UUID id, String title, String state, String destination) {}

    @DynamicPropertySource
    static void probeAddresses(DynamicPropertyRegistry registry) {
        probes.settings().forEach((name, url) -> registry.add(name, () -> url));
    }

    @AfterAll
    static void stop() {
        probes.close();
    }

    @Autowired
    ConnectivityRuns connectivity;

    @Autowired
    IncidentEvidence evidence;

    @Autowired
    DetectedIncidents incidents;

    @Autowired
    IncidentTransitions transitions;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    JdbcClient app;

    private NetworkWatch watch;

    NetworkWatchTest() {
        super("defenseloop_log_collector");
    }

    @BeforeEach
    void forgetEarlierTests() {
        probes.reset();
        // 대상 하나에서 진행 중인 변경은 하나뿐이라, 끝내 두지 않으면 다음 시험이 같은 상태로 옮기지 못한다.
        jdbc.sql("UPDATE incident SET state = 'RESOLVED'").update();
        jdbc.sql("DELETE FROM network_incident").update();
        jdbc.sql("DELETE FROM connectivity_check").update();
        jdbc.sql("DELETE FROM connectivity_run").update();
        jdbc.sql("""
                        INSERT INTO asset (id, kind, name, environment) VALUES (?, 'K8S_NAMESPACE', 'shop', 'LOCAL')
                        ON CONFLICT DO NOTHING
                        """).param(SHOP).update();
        watch = watch(recorder(connectivity));
    }

    // ---- 사건 만들기

    @Test
    void openConnectionThatShouldBeBlockedIsAnIncident() {
        probes.answer("web", "ledger:5432", OPEN);

        watch.run();

        Incident incident = onlyIncident();
        assertThat(incident.title()).isEqualTo("허용되지 않은 내부 통신: web → ledger:5432");
        assertThat(incident.state()).isEqualTo("TRIAGED");
        assertThat(incident.destination()).isEqualTo("ledger");
        assertThat(jdbc.sql("""
                                SELECT source_asset_id || ' ' || target_asset_id || ' ' || (dedup_key = 'network:' || n.run_id || ':ledger')
                                FROM incident i JOIN network_incident n ON n.incident_id = i.id
                                """).query(String.class).single()).isEqualTo(SHOP + " " + SHOP + " true");
        assertThat(jdbc.sql("""
                                SELECT actor, from_state, to_state, reason, db_account FROM audit_log WHERE subject_id = ?
                                """)
                        .param(incident.id().toString())
                        .query()
                        .singleRow()
                        .values())
                .containsExactly(
                        "system:detection",
                        "DETECTED",
                        "TRIAGED",
                        "막혀 있어야 할 통신이 잇따른 시험 두 번에서 모두 열림(web → ledger:5432)",
                        "defenseloop_log_collector");
    }

    /** 허용한 통신이 열려 있는지도 같이 봐야 정책을 어떻게 고칠지 판단할 수 있다. */
    @Test
    void everyCheckToTheDestinationIsAttachedAsEvidence() {
        probes.answer("web", "ledger:5432", OPEN);

        watch.run();

        UUID run = jdbc.sql("SELECT run_id FROM network_incident")
                .query(UUID.class)
                .single();
        var attached = jdbc.sql("""
                        SELECT e.id, e.source, e.source_ref, e.content, e.collected_at = r.started_at AS at_the_test,
                               e.content_sha256 = encode(sha256(convert_to(e.content, 'UTF8')), 'hex') AS hashed,
                               e.waf_event_id
                        FROM incident_evidence ie JOIN evidence e ON e.id = ie.evidence_id
                        JOIN network_incident n ON n.incident_id = ie.incident_id
                        JOIN connectivity_run r ON r.id = n.run_id ORDER BY e.id
                        """).query().listOfRows();
        assertThat(attached)
                .extracting(
                        it -> it.get("id"),
                        it -> it.get("source"),
                        it -> it.get("source_ref"),
                        it -> it.get("at_the_test"),
                        it -> it.get("hashed"),
                        it -> it.get("waf_event_id"))
                .containsExactly(
                        tuple(
                                "ev-net-" + run + "-orders-to-ledger",
                                "CONNECTIVITY",
                                run + "-orders-to-ledger",
                                true,
                                true,
                                null),
                        tuple(
                                "ev-net-" + run + "-web-to-ledger",
                                "CONNECTIVITY",
                                run + "-web-to-ledger",
                                true,
                                true,
                                null));
        var violation = JSON.readTree((String) attached.getLast().get("content"));
        assertThat(violation.propertyNames())
                .containsExactly("testedAt", "source", "destination", "port", "allowed", "result");
        assertThat(violation.path("allowed").asBoolean()).isFalse();
        assertThat(violation.path("result").asString()).isEqualTo("OPEN");
    }

    @Test
    void eachDestinationHasItsOwnIncident() {
        probes.answer("web", "ledger:5432", OPEN);
        probes.answer("ledger", "orders:8080", OPEN);

        watch.run();

        assertThat(all()).extracting(Incident::destination).containsExactlyInAnyOrder("ledger", "orders");
        assertThat(savedRuns()).hasSize(1);
    }

    @Test
    void openIncidentDoesNotHideAnotherDestination() {
        probes.answer("web", "ledger:5432", OPEN);
        watch.run();
        probes.answer("ledger", "orders:8080", OPEN);
        watch.run();

        assertThat(all()).extracting(Incident::destination).containsExactlyInAnyOrder("ledger", "orders");
    }

    @Test
    void sourcesToOneDestinationShareAnIncident() throws Exception {
        ConnectivityRun measured = connectivity.run();
        List<Check> open = List.of(
                new Check("a-to-ledger", "a", "ledger", 5432, false, Result.OPEN, List.of("CONNECTED")),
                new Check("b-to-ledger", "b", "ledger", 5432, false, Result.OPEN, List.of("CONNECTED")));

        recorder(connectivity)
                .record(
                        new ConnectivityRun(
                                UUID.randomUUID(),
                                measured.matrixSha256(),
                                measured.startedAt(),
                                measured.finishedAt(),
                                open),
                        open,
                        measured.startedAt(),
                        false);

        assertThat(onlyIncident().title()).isEqualTo("허용되지 않은 내부 통신: a, b → ledger:5432");
    }

    /** 자산으로 등록하지 않은 네임스페이스는 고칠 대상이 정해지지 않아 사람이 본다. */
    @Test
    void unregisteredNamespaceGoesToAPerson() {
        ConnectivityRuns unregistered = spy(AopTestUtils.<ConnectivityRuns>getTargetObject(connectivity));
        doReturn("asset-unknown").when(unregistered).assetId();
        probes.answer("web", "ledger:5432", OPEN);

        watch(recorder(unregistered)).run();

        assertThat(onlyIncident().state()).isEqualTo("MANUAL_REQUIRED");
        assertThat(jdbc.sql("SELECT reason FROM audit_log WHERE subject_id = ?")
                        .param(onlyIncident().id().toString())
                        .query(String.class)
                        .single())
                .startsWith("대상 네임스페이스가 등록된 자산이 아님(asset-unknown). 막혀 있어야 할 통신이");
    }

    // ---- 만들지 않는 때

    @Test
    void connectionThatWasOpenOnlyOnceIsNotAnIncident() {
        probes.answer("web", "ledger:5432", OPEN, TIMED_OUT);
        watch.run();
        assertThat(all()).isEmpty();

        // 앞에서는 web에서, 뒤에서는 ledger에서만 열렸다. 같은 통신이 두 번 열린 것이 아니다.
        probes.answer("web", "ledger:5432", OPEN, TIMED_OUT);
        probes.answer("ledger", "orders:8080", TIMED_OUT, OPEN);
        watch.run();
        assertThat(all()).isEmpty();
    }

    @Test
    void waitsBeforeTestingAgain() throws Exception {
        probes.answer("web", "ledger:5432", OPEN);
        ConnectivityRuns runs = spy(AopTestUtils.<ConnectivityRuns>getTargetObject(connectivity));
        Duration confirmAfter = Duration.ofMillis(300);

        long start = System.nanoTime();
        new NetworkWatch(runs, mock(), Duration.ofHours(1), confirmAfter).run();

        verify(runs, times(2)).run();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThanOrEqualTo(confirmAfter);
    }

    /** 필수 통신이 막힌 것은 대응이 풀어 줄 위반이 아니다. 결과만 남긴다. */
    @Test
    void blockedConnectionThatShouldBeOpenIsOnlySaved() {
        probes.answer("orders", "ledger:5432", TIMED_OUT);

        watch.run();

        assertThat(all()).isEmpty();
        assertThat(savedResults()).contains("orders-to-ledger true BLOCKED {TIMEOUT,TIMEOUT,TIMEOUT}");
    }

    @ParameterizedTest
    @EnumSource(
            value = IncidentState.class,
            mode = EnumSource.Mode.EXCLUDE,
            names = {"RESOLVED", "ROLLED_BACK"})
    void openIncidentIsNotRepeated(IncidentState state) {
        probes.answer("web", "ledger:5432", OPEN);
        watch.run();
        setState(onlyIncident().id(), state);

        watch.run();
        watch(recorder(connectivity)).run(); // 앱이 다시 떠도 같다.

        assertThat(all()).hasSize(1);
    }

    @ParameterizedTest
    @EnumSource(
            value = IncidentState.class,
            names = {"RESOLVED", "ROLLED_BACK"})
    void connectionStillOpenAfterTheIncidentEndedIsANewIncident(IncidentState state) {
        probes.answer("web", "ledger:5432", OPEN);
        watch.run();
        setState(onlyIncident().id(), state);

        watch.run();

        assertThat(all()).extracting(Incident::state).containsExactlyInAnyOrder(state.name(), "TRIAGED");
    }

    /** 사건이 끝나기 전에 시작한 시험은 고치기 전의 정책을 본 것일 수 있다. */
    @Test
    void testStartedBeforeTheIncidentEndedDoesNotReopenIt() throws Exception {
        probes.answer("web", "ledger:5432", OPEN);
        watch.run();
        ConnectivityRun early = connectivity.run();
        setState(onlyIncident().id(), IncidentState.RESOLVED);

        recorder(connectivity).record(early, violations(early), early.startedAt(), false);
        assertThat(all()).hasSize(1);

        ConnectivityRun late = connectivity.run();
        recorder(connectivity).record(late, violations(late), late.startedAt(), false);
        assertThat(all()).hasSize(2);
    }

    /** 앞 시험과 뒤 시험 사이에 사람이 정책을 고치고 닫았으면, 앞 시험은 고치기 전의 정책을 본 것이다. */
    @Test
    void incidentEndedBetweenTheTwoTestsIsNotReopened() throws Exception {
        probes.answer("web", "ledger:5432", OPEN);
        watch.run();
        UUID ended = onlyIncident().id();
        ConnectivityRuns closing = spy(AopTestUtils.<ConnectivityRuns>getTargetObject(connectivity));
        doCallRealMethod()
                .doAnswer(second -> {
                    setState(ended, IncidentState.RESOLVED);
                    return second.callRealMethod();
                })
                .when(closing)
                .run();

        new NetworkWatch(closing, recorder(connectivity), Duration.ofHours(1), Duration.ZERO).run();
        assertThat(all()).hasSize(1);

        watch.run();
        assertThat(all()).hasSize(2);
    }

    @Test
    void twoWatchersMakeOneIncident() throws Exception {
        probes.answer("web", "ledger:5432", OPEN);
        List<ConnectivityRun> runs = List.of(connectivity.run(), connectivity.run(), connectivity.run());

        CompletableFuture.allOf(runs.stream()
                        .map(run -> CompletableFuture.runAsync(
                                () -> recorder(connectivity).record(run, violations(run), run.startedAt(), false)))
                        .toArray(CompletableFuture[]::new))
                .join();

        assertThat(all()).hasSize(1);
    }

    // ---- 결과 남기기

    @Test
    void resultsAreSavedOnlyWhenTheyChange() {
        IntStream.range(0, 3).forEach(i -> watch.run());
        assertThat(savedRuns()).hasSize(1);
        assertThat(savedResults())
                .containsExactly(
                        "ledger-to-orders false BLOCKED {TIMEOUT,TIMEOUT,TIMEOUT}",
                        "orders-to-ledger true OPEN {CONNECTED}",
                        "web-to-ledger false BLOCKED {TIMEOUT,TIMEOUT,TIMEOUT}",
                        "web-to-orders true OPEN {CONNECTED}");

        probes.kill("ledger");
        IntStream.range(0, 3).forEach(i -> watch.run());
        assertThat(savedRuns()).hasSize(2);

        probes.reset();
        watch.run();
        assertThat(savedRuns()).hasSize(3);
    }

    /** 저장하지 못한 결과를 본 것으로 치면, 바뀐 결과가 영영 남지 않는다. */
    @Test
    void resultThatCouldNotBeSavedIsTriedAgain() throws Exception {
        NetworkIncidents broken = mock();
        doThrow(new IllegalStateException("database down"))
                .doNothing()
                .when(broken)
                .record(any(), any(), any(), anyBoolean());
        NetworkWatch flaky = watch(broken);

        assertThatThrownBy(flaky::run).hasMessage("database down");
        flaky.run();
        flaky.run();

        var kept = ArgumentCaptor.forClass(Boolean.class);
        verify(broken, times(3)).record(any(), any(), any(), kept.capture());
        assertThat(kept.getAllValues()).containsExactly(true, true, false);
    }

    @Test
    void warnsWhenAConnectionStaysUntestable(CapturedOutput output) {
        probes.answer("web", "ledger:5432", REFUSED);

        watch.run();
        assertThat(output).doesNotContain("시험하지 못하고 있다");

        watch.run();
        assertThat(output).contains("asset-shop의 통신을 시험하지 못하고 있다: [web-to-ledger[REFUSED, REFUSED, REFUSED]]");
        assertThat(all()).isEmpty();
    }

    /** 한 번 실패했다고 멈추면 그 뒤의 위반을 아무도 모른다. */
    @Test
    void keepsRunningAfterAFailure() throws Exception {
        ConnectivityRuns failsOnce = mock();
        when(failsOnce.run())
                .thenThrow(new IllegalStateException("database down"))
                .thenReturn(new ConnectivityRun(UUID.randomUUID(), "", Instant.now(), Instant.now(), List.of()));
        NetworkIncidents recorded = mock();
        try (NetworkWatch started = new NetworkWatch(failsOnce, recorded, Duration.ofMillis(10), Duration.ZERO)) {
            started.start();
            verify(recorded, timeout(5000).atLeastOnce()).record(any(), any(), any(), anyBoolean());
        }
    }

    // ----

    private NetworkWatch watch(NetworkIncidents recorder) {
        return new NetworkWatch(connectivity, recorder, Duration.ofHours(1), Duration.ZERO);
    }

    private NetworkIncidents recorder(ConnectivityRuns runs) {
        return new NetworkIncidents(runs, evidence, incidents, transitions, app, transaction);
    }

    private static List<Check> violations(ConnectivityRun run) {
        return run.checks().stream().filter(Check::violation).toList();
    }

    private Incident onlyIncident() {
        assertThat(all()).hasSize(1);
        return all().getFirst();
    }

    private List<Incident> all() {
        return jdbc.sql("""
                        SELECT i.id, i.title, i.state, n.destination
                        FROM incident i JOIN network_incident n ON n.incident_id = i.id
                        """).query(Incident.class).list();
    }

    private void setState(UUID incident, IncidentState state) {
        jdbc.sql("UPDATE incident SET state = ?, state_changed_at = clock_timestamp() WHERE id = ?")
                .params(state.name(), incident)
                .update();
    }

    private List<UUID> savedRuns() {
        return jdbc.sql("SELECT id FROM connectivity_run").query(UUID.class).list();
    }

    private List<String> savedResults() {
        return jdbc.sql("SELECT name || ' ' || allowed || ' ' || result || ' ' || attempts::text"
                        + " FROM connectivity_check ORDER BY name")
                .query(String.class)
                .list();
    }
}
