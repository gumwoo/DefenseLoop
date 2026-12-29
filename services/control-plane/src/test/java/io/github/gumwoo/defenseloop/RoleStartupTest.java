package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import io.github.gumwoo.defenseloop.incident.PlanApproved;
import io.github.gumwoo.defenseloop.incident.PlanProposed;
import java.nio.file.Path;
import java.sql.Connection;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * 역할마다 프로필, DB 계정, 그 역할의 설정으로 앱을 띄우고, 자기 작업만 가져가는지와 콘솔 API가 control-plane에만 있는지 본다(docs/design/process-roles.md).
 *
 * <p>WAF와 에이전트에는 닿지 않는다. 작업을 가져갔는지만 보므로 닿을 필요가 없다. 역할이 같은 DB를 쓰므로, 다음 역할을 띄우기 전에 앞 역할을 끈다.
 */
class RoleStartupTest {

    private static final String WAF = "asset-coraza-crs";
    private static final String UNREACHABLE = "https://127.0.0.1:1";
    private static final List<String> RESPONSE_JOBS =
            List.of("PLAN", "APPLY", "BASELINE", "CHANGE_POLICY", "CONFIRM_PROPAGATION", "REVERIFY", "ROLLBACK");
    private static final List<String> NETWORK_JOBS =
            RESPONSE_JOBS.stream().map(kind -> "NETWORK_" + kind).toList();
    private static final List<String> ALL_JOBS = Stream.of(RESPONSE_JOBS, NETWORK_JOBS, List.of("ANALYZE"))
            .flatMap(List::stream)
            .toList();

    private static RoleDatabase database;

    private static String certificate;

    @BeforeAll
    static void start(@TempDir Path dir) throws Exception {
        database = RoleDatabase.start().allowLogin();
        certificate = "base64:" + SelfSignedServer.kubeconfigCa(SelfSignedServer.certificate(dir, "server"), "server");
    }

    @AfterAll
    static void stop() {
        database.close();
    }

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", () -> database.url());
        properties.add("spring.datasource.password", () -> RoleDatabase.PASSWORD);
        // Kubernetes에 접속하지 않아도 CA는 읽을 수 있어야 뜬다.
        properties.add("spring.ssl.bundle.pem.kubernetes.truststore.certificate", () -> certificate);
    }

    @Nested
    @SpringBootTest(
            properties = {
                "spring.datasource.username=defenseloop_control_plane",
                "defenseloop.analysis.agent.url=http://127.0.0.1:1",
                "defenseloop.analysis.agent.interval=100ms"
            })
    @AutoConfigureMockMvc
    @ActiveProfiles("control-plane")
    @DirtiesContext
    class ControlPlane extends StartedRole {

        @Test
        void analyzesAndServesTheConsole() throws Exception {
            awaitHandled(List.of("ANALYZE"));

            assertLeftAlone(allJobsExcept(List.of("ANALYZE")));
            assertThat(ownPaths())
                    .containsExactlyInAnyOrder(
                            "/api/session",
                            "/api/incidents",
                            "/api/incidents/events",
                            "/api/incidents/{id}",
                            "/api/incidents/{id}/close",
                            "/api/response-plans/{id}/approve",
                            "/api/response-plans/{id}/reject");
            assertThat(responseWorkers()).isEmpty();
        }

        /** 처리하는 것은 실행기지만 넣는 것은 여기다. 넣지 않으면 승인만 되고 작업이 없는 사건이 생긴다. */
        @Test
        void enqueuesTheFirstResponseJobs(@Autowired ApplicationEventPublisher events) {
            UUID incident = jdbc.sql("SELECT id FROM incident LIMIT 1")
                    .query(UUID.class)
                    .single();
            UUID plan = UUID.randomUUID();

            events.publishEvent(new PlanProposed(incident, plan));
            events.publishEvent(new PlanApproved(incident, plan));

            assertThat(jdbc.sql("SELECT kind || ' ' || state FROM job WHERE payload ->> 'planId' = ?")
                            .param(plan.toString())
                            .query(String.class)
                            .list())
                    .containsExactlyInAnyOrder("PLAN READY", "APPLY READY");
        }
    }

    @Nested
    @SpringBootTest(
            properties = {
                "spring.datasource.username=defenseloop_log_collector",
                "defenseloop.detection.enabled=true", // Gradle이 테스트에서 환경 변수로 꺼서, 프로필의 값이 가려진다. 프로필의 값은
                // RoleConfigurationTest가 본다.
                "defenseloop.detection.waf-asset-id=" + WAF,
                "defenseloop.detection.app-asset-id=" + WAF,
                "defenseloop.waflog.coraza.asset-id=" + WAF,
                "defenseloop.waflog.coraza.kubernetes-url=" + UNREACHABLE,
                "defenseloop.waflog.coraza.ssl-bundle=kubernetes",
                "defenseloop.waflog.coraza.token=test-token",
                "defenseloop.waflog.coraza.namespace=lab",
                "defenseloop.waflog.coraza.pod-label=app=coraza",
                "defenseloop.waflog.coraza.container=coraza",
                "defenseloop.waflog.account.key=test-account-key-0123456789",
                "defenseloop.waflog.account.claim=data.id"
            })
    @AutoConfigureMockMvc
    @ActiveProfiles("log-collector")
    @DirtiesContext
    class LogCollector extends StartedRole {

        @Test
        void readsLogsAndTakesNoJob() throws Exception {
            await(() -> jdbc.sql("SELECT EXISTS (SELECT 1 FROM waf_log_read WHERE asset_id = ?)")
                    .param(WAF)
                    .query(Boolean.class)
                    .single());
            assertTakesNoJobAndServesNothing();
        }
    }

    @Nested
    @SpringBootTest(
            properties = {
                "spring.datasource.username=defenseloop_waf_executor",
                "defenseloop.response.normal-request-rules." + WAF + "=classpath:normal-request-rules.json",
                "defenseloop.execution.coraza.asset-id=" + WAF,
                "defenseloop.execution.coraza.kubernetes-url=" + UNREACHABLE,
                "defenseloop.execution.coraza.ssl-bundle=kubernetes",
                "defenseloop.execution.coraza.token=test-token",
                "defenseloop.execution.coraza.namespace=lab",
                "defenseloop.execution.coraza.config-map=coraza-policy",
                "defenseloop.execution.coraza.waf-url=http://127.0.0.1:1",
                "defenseloop.waflog.coraza.asset-id=" + WAF,
                "defenseloop.waflog.coraza.kubernetes-url=" + UNREACHABLE,
                "defenseloop.waflog.coraza.ssl-bundle=kubernetes",
                "defenseloop.waflog.coraza.token=test-token",
                "defenseloop.waflog.coraza.namespace=lab",
                "defenseloop.waflog.coraza.pod-label=app=coraza",
                "defenseloop.waflog.coraza.container=coraza",
                "defenseloop.waflog.account.key=test-account-key-0123456789",
                "defenseloop.waflog.account.claim=data.id"
            })
    @AutoConfigureMockMvc
    @ActiveProfiles("waf-executor")
    @DirtiesContext
    class WafExecutor extends StartedRole {

        @Test
        void takesEveryResponseJobAndNothingElse() throws Exception {
            awaitHandled(RESPONSE_JOBS);

            assertLeftAlone(allJobsExcept(RESPONSE_JOBS));
            assertThat(ownPaths()).isEmpty();
            assertThat(responseWorkers()).containsExactly("wafResponseWorker");
        }
    }

    @Nested
    @SpringBootTest(
            properties = {
                "spring.datasource.username=defenseloop_network_policy_executor",
                "defenseloop.network-policy.asset-id=asset-shop",
                "defenseloop.network-policy.kubernetes-url=" + UNREACHABLE,
                "defenseloop.network-policy.ssl-bundle=kubernetes",
                "defenseloop.network-policy.token=test-token",
                "defenseloop.network-policy.namespace=shop",
                "defenseloop.connectivity.asset-id=asset-shop",
                "defenseloop.connectivity.probes.web=http://127.0.0.1:1",
                "defenseloop.connectivity.probes.orders=http://127.0.0.1:1",
                "defenseloop.connectivity.probes.ledger=http://127.0.0.1:1"
            })
    @AutoConfigureMockMvc
    @ActiveProfiles("network-policy-executor")
    @DirtiesContext
    class NetworkPolicyExecutor extends StartedRole {

        @Test
        void takesOnlyTheNetworkJobs() throws Exception {
            awaitHandled(NETWORK_JOBS);

            assertLeftAlone(allJobsExcept(NETWORK_JOBS));
            assertThat(ownPaths()).isEmpty();
            assertThat(responseWorkers()).containsExactly("networkPolicyResponseWorker");
        }
    }

    @Nested
    @SpringBootTest(
            properties = {
                "spring.datasource.username=defenseloop_vulnerability_collector",
                "defenseloop.collector.enabled=true" // LogCollector와 같은 이유로 다시 켠다.
            })
    @AutoConfigureMockMvc
    @ActiveProfiles("vulnerability-collector")
    @DirtiesContext
    class VulnerabilityCollector extends StartedRole {

        /** 바깥 클래스에 두면 다른 역할에도 적용된다. */
        @TestConfiguration
        static class WithoutInternet {

            /** 수집기는 뜨자마자 인터넷에서 받는다. 만들기 직전에 뺀다. 수집기가 켜지지 않았으면 뺄 것이 없어 실패한다. */
            @Bean
            static BeanFactoryPostProcessor removeCollector() {
                return beans -> ((BeanDefinitionRegistry) beans).removeBeanDefinition("vulnerabilityCollector");
            }
        }

        @Test
        void takesNoJob() throws Exception {
            assertTakesNoJobAndServesNothing();
        }
    }

    abstract static class StartedRole {

        /** 이 역할이 가져가지 않는 작업을 그대로 두는지 볼 때 기다리는 시간. 작업을 찾는 간격(100ms나 1초)보다 길다. */
        static final Duration LONG_ENOUGH = Duration.ofSeconds(2);

        @Autowired
        ApplicationContext app;

        /** 넣고 살펴보는 것은 소유 계정으로 한다. 작업을 지울 수 있는 역할이 없고, 수집기의 계정은 읽지도 못한다. */
        final JdbcClient jdbc = database.owner();

        @Autowired
        MockMvc mvc;

        @Autowired
        @Qualifier("requestMappingHandlerMapping") // actuator의 것이 하나 더 있다.
        RequestMappingHandlerMapping mappings;

        /** 종류마다 새 작업 하나와, 세 번 다 시도하고 끝나지 않은 작업 하나를 넣는다. 사건은 어느 작업도 기다리지 않으므로 가져간 작업은 끝까지 가지 못한다. */
        @BeforeEach
        void insertJobs() {
            jdbc.sql("""
                    INSERT INTO asset (id, kind, name, environment) VALUES (?, 'WAF_WEB_ACL', 'waf', 'LOCAL')
                    ON CONFLICT DO NOTHING
                    """).param(WAF).update();
            jdbc.sql("DELETE FROM job").update();
            for (String kind : ALL_JOBS) {
                jdbc.sql("""
                        WITH waiting AS (
                            INSERT INTO incident (dedup_key, title, state, target_asset_id)
                            VALUES (gen_random_uuid()::text, 'test', 'MANUAL_REQUIRED', :waf)
                            RETURNING id)
                        INSERT INTO job (kind, incident_id, payload, state, attempt, lease_owner, lease_expires_at)
                        SELECT :kind, id, CAST(:payload AS jsonb), 'READY', 0, NULL, NULL FROM waiting
                        UNION ALL
                        SELECT :kind, id, CAST(:payload AS jsonb), 'RUNNING', 3, 'gone', now() - interval '1 hour'
                        FROM waiting
                        """)
                        .param("waf", WAF)
                        .param("kind", kind)
                        .param("payload", """
                                {"planId": "00000000-0000-0000-0000-000000000001", "triagedAt": "2026-01-01T00:00:00Z"}
                                """)
                        .update();
            }
        }

        /** 헬스 체크는 모든 역할이 받는다. */
        @Test
        void answersHealthChecks() throws Exception {
            assertThat(mvc.perform(get("/actuator/health"))
                            .andReturn()
                            .getResponse()
                            .getStatus())
                    .isEqualTo(200);
        }

        /** 없으면 DB와의 통신이 소리 없이 끊겼을 때 잠금이 풀리지 않고, 끊긴 앱도 돌아오지 못한다(TS-007). */
        @Test
        void limitsHowLongAConnectionWaits(@Autowired DataSource dataSource) throws Exception {
            assertThat(JdbcClient.create(dataSource)
                            .sql("SHOW idle_in_transaction_session_timeout")
                            .query(String.class)
                            .single())
                    .isEqualTo("20s");
            try (Connection connection = dataSource.getConnection()) {
                assertThat(connection.getNetworkTimeout()).isEqualTo(30_000);
            }
        }

        void awaitHandled(List<String> kinds) throws Exception {
            await(() -> Stream.concat(untouchedJobs().stream(), unfinishedExhaustedJobs().stream())
                    .noneMatch(kinds::contains));
            Thread.sleep(LONG_ENOUGH);
        }

        void assertTakesNoJobAndServesNothing() throws Exception {
            Thread.sleep(LONG_ENOUGH);

            assertLeftAlone(ALL_JOBS);
            assertThat(ownPaths()).isEmpty();
            assertThat(responseWorkers()).isEmpty();
        }

        void assertLeftAlone(List<String> kinds) {
            assertThat(untouchedJobs()).containsExactlyInAnyOrderElementsOf(kinds);
            assertThat(unfinishedExhaustedJobs()).containsExactlyInAnyOrderElementsOf(kinds);
        }

        static List<String> allJobsExcept(List<String> kinds) {
            return ALL_JOBS.stream().filter(kind -> !kinds.contains(kind)).toList();
        }

        /** 대상이 설정되지 않은 역할에서는 워커가 있어도 작업을 가져가지 않는다. 그래서 작업만 보지 않고 빈이 없는지도 본다. 워커의 클래스는 모듈 밖에서 보이지 않는다. */
        List<String> responseWorkers() {
            return Stream.of(app.getBeanDefinitionNames())
                    .filter(name -> name.endsWith("ResponseWorker"))
                    .toList();
        }

        void await(BooleanSupplier done) throws Exception {
            long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
            while (!done.getAsBoolean()) {
                assertThat(System.nanoTime())
                        .as("새 작업 %s, 시도를 다 쓴 작업 %s", untouchedJobs(), unfinishedExhaustedJobs())
                        .isLessThan(deadline);
                Thread.sleep(50);
            }
        }

        List<String> untouchedJobs() {
            return jdbc.sql("SELECT kind FROM job WHERE state = 'READY' AND attempt = 0")
                    .query(String.class)
                    .list();
        }

        List<String> unfinishedExhaustedJobs() {
            return jdbc.sql("SELECT kind FROM job WHERE state = 'RUNNING' AND lease_owner = 'gone'")
                    .query(String.class)
                    .list();
        }

        /** 우리 코드가 받는 경로. */
        List<String> ownPaths() {
            return mappings.getHandlerMethods().entrySet().stream()
                    .filter(mapped -> mapped.getValue()
                            .getBeanType()
                            .getPackageName()
                            .startsWith(ControlPlaneApplication.class.getPackageName()))
                    .flatMap(mapped -> mapped.getKey().getPatternValues().stream())
                    .toList();
        }
    }
}
