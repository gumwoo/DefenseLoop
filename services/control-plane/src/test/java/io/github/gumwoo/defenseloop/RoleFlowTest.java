package io.github.gumwoo.defenseloop;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsServer;
import io.github.gumwoo.defenseloop.execution.ConfigMapApi;
import io.github.gumwoo.defenseloop.execution.NetworkPolicyApi;
import io.github.gumwoo.defenseloop.waflog.SimulatedWaf;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.TypeExcludeFilter;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.type.classreading.MetadataReader;
import org.springframework.core.type.classreading.MetadataReaderFactory;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * 역할마다 앱을 따로 띄우고 각자의 DB 계정만 준 채로, WAF가 요청을 받은 때부터 정책을 바꾸고 되돌릴 때까지 돌린다(docs/design/process-roles.md).
 *
 * <p>역할의 권한이 모자라면 여기서 멈춘다. WAF 실행기는 배포할 때처럼 둘을 띄운다. Kubernetes API와 WAF는 이 테스트 안의 대역이다.
 */
class RoleFlowTest {

    private static final String WAF = "asset-coraza-crs";
    private static final String APP = "asset-juice-shop";
    private static final String SHOP = "asset-shop";
    private static final String CONFIG_MAP = "/api/v1/namespaces/lab/configmaps/coraza-policy";
    private static final String PODS = "/api/v1/namespaces/lab/pods";
    private static final String OPEN_TO_ALL =
            "[{\"from\":[{\"podSelector\":{}}],\"ports\":[{\"port\":5432,\"protocol\":\"TCP\"}]}]";

    @TempDir
    Path dir;

    private final List<ConfigurableApplicationContext> apps = new ArrayList<>();
    private final List<String> policies = new CopyOnWriteArrayList<>();
    private final ExecutorService threads = Executors.newCachedThreadPool();
    private volatile String policy = "";
    private volatile boolean normalRequestHitsTheRule = true;
    private RoleDatabase database;
    private JdbcClient owner;
    private FakeProbes probes;
    private ConfigMapApi configMap;
    private NetworkPolicyApi networkPolicies;
    private SimulatedWaf waf;
    private HttpsServer kubernetes;

    @BeforeEach
    void start() throws Exception {
        database = RoleDatabase.start().allowLogin();
        owner = database.owner();
        LocalSamples.asset(owner, WAF, "WAF_WEB_ACL", "waf", "LOCAL");
        LocalSamples.asset(owner, APP, "WEB_APP", "app", "LOCAL");
        LocalSamples.asset(owner, SHOP, "K8S_NAMESPACE", "shop", "LOCAL");
        probes = new FakeProbes();
        configMap = new ConfigMapApi(this::changePolicy);
        networkPolicies = new NetworkPolicyApi();
        networkPolicies.drives(probes);
        waf = SimulatedWaf.reading(() -> policy, this::rulesOf);
        KeyStore certificate = SelfSignedServer.certificate(dir, "kubernetes");
        kubernetes = SelfSignedServer.create(certificate, this::kubernetesApi);
        kubernetes.setExecutor(threads);
        kubernetes.start();

        String api = "https://127.0.0.1:" + kubernetes.getAddress().getPort();
        Map<String, String> tls = Map.of(
                "spring.ssl.bundle.pem.kubernetes.truststore.certificate",
                "base64:" + SelfSignedServer.kubeconfigCa(certificate, "kubernetes"));
        Map<String, String> logs = Map.of(
                "defenseloop.waflog.coraza.asset-id", WAF,
                "defenseloop.waflog.coraza.kubernetes-url", api,
                "defenseloop.waflog.coraza.ssl-bundle", "kubernetes",
                "defenseloop.waflog.coraza.token", "test-token",
                "defenseloop.waflog.coraza.namespace", "lab",
                "defenseloop.waflog.coraza.pod-label", "app=coraza",
                "defenseloop.waflog.coraza.container", "coraza");
        run(
                "control-plane",
                Map.of(
                        "server.address", "127.0.0.2",
                        "defenseloop.analysis.rules.enabled", "true",
                        "defenseloop.analysis.rules.interval", "100ms",
                        "defenseloop.auth.accounts[0].id", "operator",
                        "defenseloop.auth.accounts[0].role", "SECURITY_OPERATOR",
                        "defenseloop.auth.accounts[0].password-hash", ConsoleLogin.PASSWORD_HASH));
        run(
                "log-collector",
                tls,
                logs,
                Map.of(
                        "defenseloop.detection.enabled", "true",
                        "defenseloop.detection.waf-asset-id", WAF,
                        "defenseloop.detection.app-asset-id", APP,
                        "defenseloop.detection.interval", "100ms",
                        "defenseloop.detection.gathering", "0s",
                        "defenseloop.connectivity.asset-id", SHOP,
                        "defenseloop.detection.network.interval", "100ms",
                        "defenseloop.detection.network.confirm-after", "0s"),
                probes.settings());
        Map<String, String> execution = Map.of(
                "defenseloop.execution.coraza.asset-id", WAF,
                "defenseloop.execution.coraza.kubernetes-url", api,
                "defenseloop.execution.coraza.ssl-bundle", "kubernetes",
                "defenseloop.execution.coraza.token", "test-token",
                "defenseloop.execution.coraza.namespace", "lab",
                "defenseloop.execution.coraza.config-map", "coraza-policy",
                "defenseloop.execution.coraza.waf-url", waf.url().toString());
        Map<String, String> response = Map.of(
                "defenseloop.response.poll-interval",
                "100ms",
                "defenseloop.response.confirm-interval",
                "100ms",
                "defenseloop.response.request-set",
                "classpath:small-request-set/manifest.json",
                "defenseloop.response.normal-request-rules." + WAF,
                "classpath:normal-request-rules.json");
        run("waf-executor", tls, logs, execution, response);
        run("waf-executor", tls, logs, execution, response);
        run(
                "network-policy-executor",
                tls,
                Map.of(
                        "defenseloop.network-policy.asset-id", SHOP,
                        "defenseloop.network-policy.kubernetes-url", api,
                        "defenseloop.network-policy.ssl-bundle", "kubernetes",
                        "defenseloop.network-policy.token", "test-token",
                        "defenseloop.network-policy.namespace", "shop",
                        "defenseloop.connectivity.asset-id", SHOP,
                        "defenseloop.response.poll-interval", "100ms",
                        "defenseloop.response.confirm-interval", "100ms"),
                probes.settings());
    }

    @AfterEach
    void stop() {
        apps.forEach(ConfigurableApplicationContext::close);
        if (kubernetes != null) {
            kubernetes.stop(0);
        }
        if (waf != null) {
            waf.close();
        }
        if (configMap != null) {
            configMap.close();
        }
        if (networkPolicies != null) {
            networkPolicies.close();
        }
        if (probes != null) {
            probes.close();
        }
        threads.shutdownNow();
        if (database != null) {
            database.close();
        }
    }

    @Test
    void policyIsChangedAndRolledBackWithOnlyTheRightsOfEachRole() throws Exception {
        ConsoleLogin operator = new ConsoleLogin(console());
        assertThat(operator.login("operator", ConsoleLogin.PASSWORD)).isEqualTo(204);

        // 정상 요청에도 걸리는 규칙이라, 바꾼 뒤 재검증이 되돌린다.
        attack("/rest/first");
        approve(operator, awaitPlan("/rest/first"));
        awaitState("/rest/first", "ROLLED_BACK");
        assertThat(policies).hasSize(2).last().isEqualTo("");

        readsRejectsAndClosesOnTheConsole(operator);

        normalRequestHitsTheRule = false;
        attack("/rest/second");
        approve(operator, awaitPlan("/rest/second"));
        awaitState("/rest/second", "RESOLVED");
        assertThat(policies).hasSize(3);
        assertThat(SimulatedWaf.blockedBy(policy)).containsExactlyInAnyOrder("941100", "941110");
        assertThat(attack("/rest/third")).isEqualTo(403);

        // 역할마다 자기 계정으로 붙었다. 다른 계정이면 시작할 때 멈춘다(DatabaseRolesTest).
        assertThat(owner.sql("SELECT DISTINCT usename::text FROM pg_stat_activity WHERE usename LIKE 'defenseloop\\_%'")
                        .query(String.class)
                        .list())
                .containsExactlyInAnyOrder(
                        "defenseloop_control_plane",
                        "defenseloop_log_collector",
                        "defenseloop_waf_executor",
                        "defenseloop_network_policy_executor");
        assertThat(owner.sql(
                                "SELECT DISTINCT db_account FROM audit_log WHERE action IN ('PLAN_APPROVED', 'PLAN_REJECTED')")
                        .query(String.class)
                        .list())
                .containsExactly("defenseloop_control_plane");
        assertThat(owner.sql("SELECT DISTINCT state FROM job")
                        .query(String.class)
                        .list())
                .containsExactly("SUCCEEDED");
    }

    /** 느슨해진 정책을 찾아 고치고, 고친 정책이 필수 통신을 끊으면 되돌린다. */
    @Test
    void networkPolicyIsRestoredAndRolledBackWithOnlyTheRightsOfEachRole() throws Exception {
        ConsoleLogin operator = new ConsoleLogin(console());
        assertThat(operator.login("operator", ConsoleLogin.PASSWORD)).isEqualTo(204);
        await().atMost(Duration.ofSeconds(60))
                .until(() -> owner.sql("SELECT count(*) FROM connectivity_run")
                                .query(Integer.class)
                                .single()
                        > 0);
        assertThat(networkIncidents()).isEmpty();

        networkPolicies.changeIngress("ledger-ingress", OPEN_TO_ALL);
        awaitNetworkIncidents("VALIDATED");
        assertThat(networkPolicies.writes()).isZero();
        assertThat(read(operator, "incidents/" + latestNetworkIncident("id")))
                .contains(
                        "허용되지 않은 내부 통신: web → ledger:5432",
                        "NETWORK_POLICY_VIOLATION",
                        "web -> ledger:5432",
                        "-web-to-ledger",
                        "network-policy-restore-v1",
                        "ledger-ingress에 출발지 orders만 남기기로 함",
                        """
                        "networkChange":{"policy":"ledger-ingress","destination":"ledger","port":5432,\
                        "sourcesBefore":["*"],"sourcesAfter":["orders"]}""");
        approve(operator, latestNetworkIncident("analysis_result_id"));
        awaitNetworkIncidents("RESOLVED");
        assertThat(networkPolicies.writes()).isEqualTo(1);
        assertThat(networkPolicies.ingress("ledger-ingress").toString())
                .contains("orders")
                .doesNotContain("{}");

        // 다시 모두에게 열렸고, 그사이 orders의 라벨이 어긋났다. 열려 있는 동안에는 드러나지 않는다.
        networkPolicies.changeIngress("ledger-ingress", OPEN_TO_ALL);
        networkPolicies.relabel("orders", "order");
        awaitNetworkIncidents("RESOLVED", "VALIDATED");
        approve(operator, latestNetworkIncident("analysis_result_id"));
        awaitNetworkIncidents("RESOLVED", "MANUAL_REQUIRED");
        assertThat(networkPolicies.writes()).isEqualTo(3);
        assertThat(networkPolicies.ingress("ledger-ingress")).hasToString(OPEN_TO_ALL);
        assertThat(read(operator, "incidents/" + latestNetworkIncident("id")))
                .contains(
                        "열려 있던 필수 통신이 막힘(orders-to-ledger)",
                        "변경 전 정책으로 되돌림. 필수 통신이 끊긴 원인 확인 필요. 허용되지 않은 통신이 열려 있을 수 있음");

        // WAF의 작업과 섞이지 않는다. 규칙 분석은 작업 큐를 쓰지 않는다.
        assertThat(policies).isEmpty();
        assertThat(owner.sql("SELECT DISTINCT kind FROM job WHERE kind NOT LIKE 'NETWORK\\_%'")
                        .query(String.class)
                        .list())
                .isEmpty();
    }

    private void awaitNetworkIncidents(String... states) {
        await().atMost(Duration.ofSeconds(60)).until(() -> networkIncidents().equals(List.of(states)));
    }

    private UUID latestNetworkIncident(String column) {
        return owner.sql("SELECT i." + column + " FROM incident i JOIN network_incident n ON n.incident_id = i.id"
                        + " ORDER BY i.created_at DESC LIMIT 1")
                .query(UUID.class)
                .single();
    }

    private List<String> networkIncidents() {
        return owner.sql("""
                        SELECT i.state FROM incident i JOIN network_incident n ON n.incident_id = i.id
                        ORDER BY i.created_at
                        """).query(String.class).list();
    }

    /** 콘솔이 쓰는 나머지. 목록, 상세, 실시간 이벤트, 반려, 사람이 닫기. */
    private void readsRejectsAndClosesOnTheConsole(ConsoleLogin operator) throws Exception {
        try (HttpClient client = HttpClient.newHttpClient();
                Stream<String> events = client.send(
                                HttpRequest.newBuilder(URI.create(console() + "/api/incidents/events"))
                                        .header("Cookie", operator.cookie())
                                        .build(),
                                BodyHandlers.ofLines())
                        .body()) {
            attack("/rest/rejected");
            UUID plan = awaitPlan("/rest/rejected");
            assertThat(events.anyMatch("event:incident-transition"::equals)).isTrue();

            assertThat(decide(operator, "response-plans/" + plan + "/reject")).isEqualTo(204);
            awaitState("/rest/rejected", "MANUAL_REQUIRED");
            UUID incident = owner.sql("SELECT incident_id FROM waf_incident WHERE path_pattern = '/rest/rejected'")
                    .query(UUID.class)
                    .single();
            assertThat(decide(operator, "incidents/" + incident + "/close")).isEqualTo(204);

            assertThat(read(operator, "incidents")).contains(incident.toString());
            assertThat(read(operator, "incidents/" + incident)).contains("PLAN_REJECTED", "RESOLVED");
        }
    }

    private String read(ConsoleLogin operator, String path) throws Exception {
        HttpResponse<String> response = operator.send(
                HttpRequest.newBuilder(URI.create(console() + "/api/" + path)).GET());
        assertThat(response.statusCode()).isEqualTo(200);
        return response.body();
    }

    @SafeVarargs
    private void run(String role, Map<String, String>... settings) {
        SpringApplicationBuilder app = new SpringApplicationBuilder(ControlPlaneApplication.class)
                .profiles(role)
                .initializers(context ->
                        context.getBeanFactory().registerSingleton("withoutTestConfiguration", new WithoutTests()));
        List<String> arguments = new ArrayList<>(List.of(
                "--server.port=0",
                "--spring.datasource.url=" + database.url(),
                "--spring.datasource.username=defenseloop_" + role.replace('-', '_'),
                "--spring.datasource.password=" + RoleDatabase.PASSWORD,
                "--spring.datasource.hikari.maximum-pool-size=4"));
        for (Map<String, String> some : settings) {
            some.forEach((name, value) -> arguments.add("--" + name + "=" + value));
        }
        apps.add(app.run(arguments.toArray(String[]::new)));
    }

    /** 테스트 classpath로 띄우므로, 다른 테스트의 설정까지 읽지 않게 한다. */
    private static final class WithoutTests extends TypeExcludeFilter {

        @Override
        public boolean match(MetadataReader reader, MetadataReaderFactory factory) {
            return reader.getAnnotationMetadata().hasAnnotation(TestConfiguration.class.getName());
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof WithoutTests;
        }

        @Override
        public int hashCode() {
            return WithoutTests.class.hashCode();
        }
    }

    private String console() {
        return "http://127.0.0.2:" + apps.getFirst().getEnvironment().getProperty("local.server.port");
    }

    private int attack(String path) throws IOException, InterruptedException {
        try (HttpClient client = HttpClient.newHttpClient()) {
            return client.send(
                            HttpRequest.newBuilder(waf.url().resolve(path + "?q=x"))
                                    .header("X-DefenseLoop-Test-Id", UUID.randomUUID() + "-attack-0001")
                                    .build(),
                            BodyHandlers.discarding())
                    .statusCode();
        }
    }

    private void approve(ConsoleLogin operator, UUID plan) throws Exception {
        assertThat(decide(operator, "response-plans/" + plan + "/approve")).isEqualTo(204);
    }

    private int decide(ConsoleLogin operator, String path) throws Exception {
        return operator.send(operator.withCsrf(HttpRequest.newBuilder(URI.create(console() + "/api/" + path)))
                        .header("Content-Type", "application/json")
                        .POST(BodyPublishers.ofString("{\"reason\": \"test\"}")))
                .statusCode();
    }

    private UUID awaitPlan(String path) throws InterruptedException {
        awaitState(path, "VALIDATED");
        return owner.sql("""
                        SELECT i.analysis_result_id FROM incident i JOIN waf_incident w ON w.incident_id = i.id
                        WHERE w.path_pattern = ?
                        """).param(path).query(UUID.class).single();
    }

    private void awaitState(String path, String state) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
        while (!states(path).equals(List.of(state))) {
            assertThat(System.nanoTime())
                    .as(
                            "%s: %s가 되지 않음. 사건 %s, 작업 %s",
                            path,
                            state,
                            states(path),
                            owner.sql("SELECT kind || ' ' || state || ' ' || COALESCE(last_error, '') FROM job")
                                    .query(String.class)
                                    .list())
                    .isLessThan(deadline);
            Thread.sleep(50);
        }
    }

    private List<String> states(String path) {
        return owner.sql("""
                        SELECT i.state FROM incident i JOIN waf_incident w ON w.incident_id = i.id
                        WHERE w.path_pattern = ?
                        """).param(path).query(String.class).list();
    }

    // ---- 대역

    private void kubernetesApi(HttpExchange exchange) throws IOException {
        try (exchange) {
            byte[] body = exchange.getRequestBody().readAllBytes();
            String answer = switch (exchange.getRequestURI().getPath()) {
                case CONFIG_MAP ->
                    configMap
                            .client()
                            .method(HttpMethod.valueOf(exchange.getRequestMethod()))
                            .uri(CONFIG_MAP)
                            .contentType(MediaType.APPLICATION_JSON)
                            .body(body)
                            .retrieve()
                            .body(String.class);
                case PODS -> """
                                {"items": [{"metadata": {"name": "coraza-0"}, "status": {"phase": "Running"}}]}""";
                case PODS + "/coraza-0/log" -> waf.log();
                case NetworkPolicyApi.PATH + "ledger-ingress" ->
                    networkPolicies
                            .client()
                            .method(HttpMethod.valueOf(exchange.getRequestMethod()))
                            .uri(exchange.getRequestURI().toString())
                            .contentType(MediaType.valueOf("application/merge-patch+json"))
                            .body(body)
                            .retrieve()
                            .body(String.class);
                default -> throw new IOException("unexpected path: " + exchange.getRequestURI());
            };
            byte[] bytes = answer.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length == 0 ? -1 : bytes.length);
            exchange.getResponseBody().write(bytes);
        }
    }

    private void changePolicy(Map<String, String> data) {
        policy = data.getOrDefault("defenseloop.conf", "");
        policies.add(policy);
    }

    private List<String> rulesOf(String requestId) {
        return switch (requestId) {
            case "benign-0001" -> normalRequestHitsTheRule ? List.of("941110") : List.of();
            case "attack-0001" -> List.of("941100", "941110");
            default -> List.of();
        };
    }
}
