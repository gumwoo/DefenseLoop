package io.github.gumwoo.defenseloop.response;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsServer;
import io.github.gumwoo.defenseloop.ControlPlaneApplication;
import io.github.gumwoo.defenseloop.SelfSignedServer;
import io.github.gumwoo.defenseloop.execution.ConfigMapApi;
import io.github.gumwoo.defenseloop.waflog.SimulatedWaf;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * control-plane을 별도 프로세스로 띄우고, 적용하는 도중의 정해 둔 시점마다 강제로 끝낸 뒤 다시 띄운다(docs/design/job-recovery.md).
 *
 * <p>프로세스는 실제 앱과 실제 Coraza 어댑터다. DB는 PostgreSQL 컨테이너이고, Kubernetes API와 WAF는 이 테스트 안의 대역이다. 대역이 요청을 받은 채 멈춰 있는 동안 죽이므로 죽는
 * 시점이 돌릴 때마다 같다.
 */
class ResponseWorkerKillTest {

    private static final String ASSET = "asset-coraza-crs";
    private static final String CONFIG_MAP = "/api/v1/namespaces/lab/configmaps/coraza-policy";
    private static final String PODS = "/api/v1/namespaces/lab/pods";
    private static final Pattern BLOCKED = Pattern.compile("SecRuleUpdateActionById (\\d+)");

    /** 프로세스가 멈춰 있을 곳. */
    private enum Point {
        /** 정책을 읽는 요청에 답하기 전. */
        READING,
        /** 재검증 요청을 보내는 중. */
        SENDING,
        /** 정책을 바꾸는 요청을 보냈고 아직 바뀌지 않았다. */
        WRITE_NOT_DONE,
        /** 정책이 바뀌었고 응답은 받지 못했다. */
        WRITE_DONE,
        /** 응답을 받았고 결과를 커밋하지 못했다. */
        RESULT_NOT_COMMITTED,
        /** 판정하려고 WAF 로그를 읽는 중. */
        READING_LOG
    }

    /** 프로세스가 point에 닿으면 멈춰 세운다. */
    private static final class Trap {
        final Point point;
        final CountDownLatch reached = new CountDownLatch(1);
        final CountDownLatch killed = new CountDownLatch(1);

        Trap(Point point) {
            this.point = point;
        }
    }

    @TempDir
    Path dir;

    private final PostgreSQLContainer postgres = new PostgreSQLContainer(
            DockerImageName.parse("pgvector/pgvector:pg17").asCompatibleSubstituteFor("postgres"));
    private final ExecutorService threads = Executors.newCachedThreadPool();
    private final List<String> policies = new CopyOnWriteArrayList<>();
    private final List<String> writes = new CopyOnWriteArrayList<>();
    private volatile String policy = "";
    private volatile Trap trap;
    private volatile UUID incident;
    private ConfigMapApi configMap;
    private SimulatedWaf waf;
    private HttpsServer kubernetes;
    private String ca;
    private JdbcClient jdbc;
    private Process app;
    private int starts;

    @BeforeEach
    void start() throws Exception {
        postgres.start();
        DriverManagerDataSource database =
                new DriverManagerDataSource(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
        Flyway.configure().dataSource(database).load().migrate();
        jdbc = JdbcClient.create(database);
        configMap = new ConfigMapApi(data -> {
            policy = data.getOrDefault("defenseloop.conf", "");
            policies.add(policy);
        });
        waf = new SimulatedWaf(this::rulesOf, this::blockedRules, () -> sha256(policy));
        KeyStore certificate = SelfSignedServer.certificate(dir, "kubernetes");
        ca = SelfSignedServer.kubeconfigCa(certificate, "kubernetes");
        kubernetes = SelfSignedServer.create(certificate, this::kubernetesApi);
        kubernetes.setExecutor(threads); // 하나가 멈춰 있어도 다음에 뜬 프로세스의 요청을 받는다.
        kubernetes.start();
    }

    @AfterEach
    void stop() throws Exception {
        if (app != null) {
            app.destroyForcibly().waitFor();
        }
        kubernetes.stop(0);
        waf.close();
        configMap.close();
        threads.shutdownNow();
        postgres.stop();
    }

    @Test
    void killedAtEachPointTheResponseIsAppliedOnceAndRolledBackOnce() throws Exception {
        propose();

        killAt(Point.READING); // PLAN
        startApp();
        await("바꿀 규칙이 정해짐", () -> state().equals("VALIDATED"));

        trap = new Trap(Point.READING);
        approve();
        killRunningAppAt("APPLY", "APPLYING");
        killAt(Point.SENDING, "BASELINE", "APPLYING");
        killAt(Point.WRITE_NOT_DONE, "CHANGE_POLICY", "APPLYING");
        assertThat(policies).isEmpty();
        killAt(Point.WRITE_DONE, "CHANGE_POLICY", "APPLYING");
        assertThat(policies).hasSize(1);
        killAt(Point.SENDING, "CONFIRM_PROPAGATION", "VERIFYING");
        killAt(Point.READING_LOG, "REVERIFY", "VERIFYING");
        killAt(Point.WRITE_NOT_DONE, "ROLLBACK", "ROLLING_BACK");
        assertThat(policies).hasSize(1);
        killAt(Point.RESULT_NOT_COMMITTED, "ROLLBACK", "ROLLING_BACK");
        assertThat(policies).hasSize(2);
        startApp();
        await("되돌리기가 끝남", () -> state().equals("ROLLED_BACK"));

        // 중복 적용 0건. 정책은 한 번 바뀌고 한 번 되돌아갔다. 요청은 반영되지 않은 것까지 두 번씩 갔다.
        assertThat(policies)
                .containsExactly(
                        "SecRuleUpdateActionById 941100 \"deny,status:403\"\nSecRuleUpdateActionById 941110 \"deny,status:403\"\n",
                        "");
        assertThat(writes).hasSize(4);
        assertThat(jdbc.sql("SELECT kind FROM policy_revision ORDER BY created_at")
                        .query(String.class)
                        .list())
                .containsExactly("BEFORE_CHANGE", "APPLIED", "ROLLED_BACK");
        assertThat(jdbc.sql("SELECT idempotency_key FROM policy_write_intent ORDER BY created_at")
                        .query(String.class)
                        .list())
                .hasSize(2);
        // 유실 0건. 끝나지 않은 작업이 없고, 사건은 거치는 상태를 한 번씩만 지났다.
        assertThat(jobs())
                .containsExactly(
                        "PLAN SUCCEEDED 2",
                        "APPLY SUCCEEDED 2",
                        "BASELINE SUCCEEDED 2",
                        "CHANGE_POLICY SUCCEEDED 3",
                        "CONFIRM_PROPAGATION SUCCEEDED 2",
                        "REVERIFY SUCCEEDED 2",
                        "ROLLBACK SUCCEEDED 3");
        assertThat(jdbc.sql("SELECT to_state FROM audit_log WHERE action = 'INCIDENT_TRANSITION' ORDER BY id")
                        .query(String.class)
                        .list())
                .containsExactly("VALIDATED", "APPLYING", "VERIFYING", "ROLLING_BACK", "ROLLED_BACK");
    }

    // ---- 프로세스

    private void killAt(Point point, String job, String state) throws Exception {
        trap = new Trap(point);
        startApp();
        killRunningAppAt(job, state);
    }

    private void killAt(Point point) throws Exception {
        killAt(point, "PLAN", "PROPOSED");
    }

    /** 멈춰 설 때까지 기다렸다가 강제로 끝낸다. 그때 남은 것이 표와 같은지 본다. */
    private void killRunningAppAt(String job, String state) throws Exception {
        Trap armed = trap;
        await(armed.point + "에서 멈춤", () -> armed.reached.getCount() == 0);
        app.destroyForcibly(); // Windows는 TerminateProcess, Linux는 SIGKILL이다. 종료 처리가 돌지 않는다.
        assertThat(app.waitFor(10, TimeUnit.SECONDS)).isTrue();
        assertThat(state()).isEqualTo(state);
        assertThat(jobs()).last().asString().startsWith(job + " RUNNING ");
        trap = null;
        armed.killed.countDown();
    }

    private void startApp() throws IOException {
        // 테스트 클래스는 뺀다. 넣으면 앱이 테스트 설정(@TestConfiguration)까지 읽는다.
        String classpath = Stream.of(System.getProperty("java.class.path").split(File.pathSeparator))
                .filter(entry -> !Path.of(entry).endsWith(Path.of("java", "test"))
                        && !Path.of(entry).endsWith(Path.of("resources", "test")))
                .collect(Collectors.joining(File.pathSeparator));
        String api = "https://127.0.0.1:" + kubernetes.getAddress().getPort();
        Path resources = Path.of("src/test/resources").toAbsolutePath();
        List<String> arguments = new ArrayList<>(List.of(
                "-Xmx256m",
                "-XX:+UseSerialGC",
                "-XX:TieredStopAtLevel=1",
                "-Dfile.encoding=UTF-8",
                "-Dstdout.encoding=UTF-8",
                "-cp",
                classpath,
                ControlPlaneApplication.class.getName()));
        Map.ofEntries(
                        Map.entry("server.port", "0"),
                        Map.entry("server.address", "127.0.0.1"),
                        Map.entry("spring.datasource.url", postgres.getJdbcUrl()),
                        Map.entry("spring.datasource.username", postgres.getUsername()),
                        Map.entry("spring.datasource.password", postgres.getPassword()),
                        Map.entry("spring.datasource.hikari.maximum-pool-size", "4"),
                        Map.entry("spring.ssl.bundle.pem.kubernetes.truststore.certificate", "base64:" + ca),
                        Map.entry("defenseloop.response.poll-interval", "100ms"),
                        Map.entry("defenseloop.response.confirm-interval", "100ms"),
                        Map.entry("defenseloop.response.lease", "2s"),
                        Map.entry(
                                "defenseloop.response.request-set",
                                resources
                                        .resolve("small-request-set/manifest.json")
                                        .toUri()
                                        .toString()),
                        Map.entry(
                                "defenseloop.response.normal-request-rules." + ASSET,
                                resources
                                        .resolve("normal-request-rules.json")
                                        .toUri()
                                        .toString()),
                        Map.entry("defenseloop.execution.coraza.asset-id", ASSET),
                        Map.entry("defenseloop.execution.coraza.kubernetes-url", api),
                        Map.entry("defenseloop.execution.coraza.ssl-bundle", "kubernetes"),
                        Map.entry("defenseloop.execution.coraza.token", "test-token"),
                        Map.entry("defenseloop.execution.coraza.namespace", "lab"),
                        Map.entry("defenseloop.execution.coraza.config-map", "coraza-policy"),
                        Map.entry(
                                "defenseloop.execution.coraza.waf-url",
                                waf.url().toString()),
                        Map.entry("defenseloop.waflog.coraza.asset-id", ASSET),
                        Map.entry("defenseloop.waflog.coraza.kubernetes-url", api),
                        Map.entry("defenseloop.waflog.coraza.ssl-bundle", "kubernetes"),
                        Map.entry("defenseloop.waflog.coraza.token", "test-token"),
                        Map.entry("defenseloop.waflog.coraza.namespace", "lab"),
                        Map.entry("defenseloop.waflog.coraza.pod-label", "app=coraza"),
                        Map.entry("defenseloop.waflog.coraza.container", "coraza"))
                .forEach((name, value) -> arguments.add("--" + name + "=" + value));
        // Windows의 명령줄 길이 제한에 걸리지 않게 파일로 넘긴다.
        Path file = Files.write(
                dir.resolve("arguments"),
                arguments.stream()
                        .map(argument -> '"' + argument.replace("\\", "\\\\") + '"')
                        .toList());
        app = new ProcessBuilder(
                        Path.of(System.getProperty("java.home"), "bin", "java").toString(), "@" + file)
                .redirectErrorStream(true)
                .redirectOutput(output(++starts).toFile())
                .start();
    }

    private Path output(int start) {
        return dir.resolve("app-" + start + ".log");
    }

    private void await(String what, BooleanSupplier done) throws Exception {
        long deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
        while (!done.getAsBoolean()) {
            if (System.nanoTime() > deadline || !app.isAlive()) {
                String log = Files.readString(output(starts));
                throw new AssertionError("%s: 되지 않음. 사건 %s, 작업 %s, 프로세스 %d번째의 출력:%n%s"
                        .formatted(what, state(), jobs(), starts, log.substring(Math.max(0, log.length() - 5_000))));
            }
            Thread.sleep(50);
        }
    }

    // ---- 대역

    /** @return 여기서 죽기로 했으면, 죽은 뒤에 true */
    private boolean diedAt(Point point) {
        Trap armed = trap;
        if (armed == null || armed.point != point) {
            return false;
        }
        armed.reached.countDown();
        try {
            return armed.killed.await(60, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return true;
        }
    }

    private void kubernetesApi(HttpExchange exchange) throws IOException {
        try (exchange) {
            String path = exchange.getRequestURI().getPath();
            byte[] body = exchange.getRequestBody().readAllBytes();
            if (path.equals(CONFIG_MAP) && exchange.getRequestMethod().equals("PATCH")) {
                writePolicy(exchange, body);
            } else if (path.equals(CONFIG_MAP)) {
                if (!diedAt(Point.READING)) {
                    forward(exchange, body);
                }
            } else if (path.equals(PODS)) {
                answer(exchange, 200, """
                        {"items": [{"metadata": {"name": "coraza-0"}, "status": {"phase": "Running"}}]}""");
            } else if (path.equals(PODS + "/coraza-0/log")) {
                if (!diedAt(Point.READING_LOG)) {
                    answer(exchange, 200, waf.log());
                }
            } else {
                answer(exchange, 404, "");
            }
        }
    }

    private void writePolicy(HttpExchange exchange, byte[] body) throws IOException {
        writes.add(new String(body, StandardCharsets.UTF_8));
        if (diedAt(Point.WRITE_NOT_DONE)) {
            return;
        }
        Trap armed = trap;
        if (armed != null && armed.point == Point.RESULT_NOT_COMMITTED) {
            answerWithoutLettingTheResultCommit(exchange, body);
            return;
        }
        String answer = configMapAnswer(exchange, body);
        if (!diedAt(Point.WRITE_DONE)) {
            answer(exchange, 200, answer);
        }
    }

    /** 사건 행을 먼저 잠그고 답한다. 프로세스는 결과를 반영하려다 이 잠금을 기다린다. 그때 죽는다. */
    private void answerWithoutLettingTheResultCommit(HttpExchange exchange, byte[] body) throws IOException {
        try (Connection connection =
                DriverManager.getConnection(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())) {
            connection.setAutoCommit(false);
            try (var lock = connection.prepareStatement("SELECT id FROM incident WHERE id = ? FOR UPDATE")) {
                lock.setObject(1, incident);
                lock.execute();
            }
            answer(exchange, 200, configMapAnswer(exchange, body));
            while (jdbc.sql("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'")
                            .query(Integer.class)
                            .single()
                    == 0) {
                Thread.sleep(20);
            }
            diedAt(Point.RESULT_NOT_COMMITTED);
            connection.rollback();
        } catch (SQLException e) {
            throw new IOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void forward(HttpExchange exchange, byte[] body) throws IOException {
        answer(exchange, 200, configMapAnswer(exchange, body));
    }

    private String configMapAnswer(HttpExchange exchange, byte[] body) {
        return configMap
                .client()
                .method(HttpMethod.valueOf(exchange.getRequestMethod()))
                .uri(CONFIG_MAP)
                .contentType(MediaType.APPLICATION_JSON)
                .body(body)
                .retrieve()
                .body(String.class);
    }

    private static void answer(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        exchange.getResponseBody().write(bytes);
    }

    /** 정상 요청 benign-0001에 941110이 걸린다. 그래서 정책을 바꾸면 재검증이 되돌린다. */
    private List<String> rulesOf(String requestId) {
        if (requestId.equals("attack-0001") && diedAt(Point.SENDING)) {
            return null;
        }
        return switch (requestId) {
            case "benign-0001" -> List.of("941110");
            case "attack-0001" -> List.of("941100", "941110");
            default -> List.of();
        };
    }

    private Set<String> blockedRules() {
        return BLOCKED.matcher(policy).results().map(match -> match.group(1)).collect(Collectors.toSet());
    }

    private static String sha256(String text) {
        try {
            return HexFormat.of()
                    .formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- 준비와 확인

    /** 통과한 요청에 941100과 941110이 걸린 사건의 대응안. */
    private void propose() {
        jdbc.sql("INSERT INTO asset (id, kind, name, environment) VALUES (?, 'WAF_WEB_ACL', 'waf', 'LOCAL')")
                .param(ASSET)
                .update();
        incident = jdbc.sql("INSERT INTO incident (dedup_key, title, state, target_asset_id)"
                        + " VALUES ('kill-test', 'test', 'PROPOSED', ?) RETURNING id")
                .param(ASSET)
                .query(UUID.class)
                .single();
        UUID plan = jdbc.sql("INSERT INTO analysis_result (incident_id, raw, target_asset_id, received_at, analyzer)"
                        + " VALUES (?, ?, ?, now(), 'RULES') RETURNING id")
                .params(incident, """
                        {"incidentId": "%s", "incidentType": "WAF_MISS", "riskLevel": "HIGH", "uncertainty": "LOW",
                         "templateId": "waf-rule-block-v1", "impactScope": [],
                         "findings": [{"field": "a", "value": "b", "evidenceIds": ["ev"]}]}""".formatted(incident), ASSET)
                .query(UUID.class)
                .single();
        jdbc.sql("UPDATE incident SET analysis_result_id = ? WHERE id = ?")
                .params(plan, incident)
                .update();
        attachWafEvent();
        enqueue("PLAN");
    }

    private void attachWafEvent() {
        long event = jdbc.sql("""
                        INSERT INTO waf_event (source, source_event_id, occurred_at, action, matched_rules)
                        VALUES ('CORAZA_AUDIT_JSON', 'kill-test', now(), 'ALLOW',
                                '[{"ruleId": "941100"}, {"ruleId": "941110"}]')
                        RETURNING id
                        """).query(Long.class).single();
        jdbc.sql("INSERT INTO evidence (id, source, source_ref, content, content_sha256, collected_at, waf_event_id)"
                        + " VALUES ('ev-waf', 'WAF_LOG', 'test', '', repeat('0', 64), now(), ?)")
                .param(event)
                .update();
        jdbc.sql("INSERT INTO incident_evidence (incident_id, evidence_id) VALUES (?, 'ev-waf')")
                .param(incident)
                .update();
    }

    private void approve() {
        jdbc.sql("UPDATE incident SET state = 'APPROVED' WHERE id = ?")
                .param(incident)
                .update();
        enqueue("APPLY");
    }

    private void enqueue(String kind) {
        jdbc.sql("INSERT INTO job (kind, incident_id, payload)"
                        + " SELECT ?, id, jsonb_build_object('planId', analysis_result_id) FROM incident WHERE id = ?")
                .params(kind, incident)
                .update();
    }

    private String state() {
        return jdbc.sql("SELECT state FROM incident").query(String.class).single();
    }

    private List<String> jobs() {
        return jdbc.sql("SELECT kind || ' ' || state || ' ' || attempt FROM job ORDER BY created_at")
                .query(String.class)
                .list();
    }
}
