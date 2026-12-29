package io.github.gumwoo.defenseloop.waflog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.LoopbackServer;
import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ssl.DefaultSslBundleRegistry;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Import;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

/** Pod 목록과 로그 주소만 있는 Kubernetes API 서버 흉내에서 로그를 가져온다. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest
class CorazaPodLogsTest {

    private static final String PODS = "/api/v1/namespaces/lab/pods";

    private final List<String> requested = new CopyOnWriteArrayList<>();
    private final Map<String, String> logs = new ConcurrentHashMap<>();
    private final List<String> pods = new ArrayList<>();
    private HttpServer api;

    @Autowired
    WafLogIngest ingest;

    @Autowired
    RequestRules requestRules;

    @BeforeEach
    void start() {
        api = LoopbackServer.start(exchange -> {
            String path = exchange.getRequestURI().getPath();
            requested.add(exchange.getRequestURI().toString());
            String body = path.equals(PODS)
                    ? "{\"items\": [" + String.join(",", pods) + "]}"
                    : logs.get(path.substring(PODS.length() + 1).replace("/log", ""));
            byte[] bytes = (body == null ? "no such pod" : body).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(body == null ? 404 : 200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
    }

    @AfterEach
    void stop() {
        api.stop(0);
    }

    @Test
    void storesTheLogOfEveryRunningPod() {
        String first = testId();
        String second = testId();
        pod("coraza-a", "Running", "시작 메시지\n" + line(first, "942100"));
        pod("coraza-b", "Running", line(second, "941100") + "\n" + line(second, "941110") + "\n");
        pod("coraza-c", "Pending", null);

        source().collect(Duration.ofSeconds(90));
        source().collect(Duration.ofSeconds(90));

        assertThat(requestRules.byTestId(List.of(first, second, testId())))
                .isEqualTo(Map.of(
                        first, List.of(new RequestRules.Request("ALLOW", null, Set.of("942100"))),
                        second,
                                List.of(
                                        new RequestRules.Request("ALLOW", null, Set.of("941100")),
                                        new RequestRules.Request("ALLOW", null, Set.of("941110")))));
        assertThat(requested)
                .startsWith(
                        PODS + "?labelSelector=app%3Dcoraza",
                        PODS + "/coraza-a/log?container=coraza&sinceSeconds=91",
                        PODS + "/coraza-b/log?container=coraza&sinceSeconds=91");
    }

    /** 저장이 오래 걸려도 클라이언트의 시간 제한에 끊기지 않는다. */
    @Test
    void storingMayTakeLongerThanTheReadTimeout() throws IOException {
        pod("coraza-a", "Running", "줄\n".repeat(50_000));
        JdkClientHttpRequestFactory requests = new JdkClientHttpRequestFactory();
        requests.setReadTimeout(Duration.ofSeconds(1));
        RestClient client = RestClient.builder()
                .baseUrl("http://localhost:" + api.getAddress().getPort())
                .requestFactory(requests)
                .build();
        AtomicLong stored = new AtomicLong();
        WafLogIngest slow = mock();
        when(slow.ingest(any(), any())).then(call -> {
            BufferedReader lines = call.getArgument(1);
            lines.readLine();
            Thread.sleep(1_500);
            stored.set(1 + lines.lines().count());
            return null;
        });

        new CorazaPodLogs("asset-coraza", client, "lab", "app=coraza", "coraza", slow).collect(Duration.ofSeconds(1));

        assertThat(stored).hasValue(50_000);
    }

    /** 오류 응답의 본문을 로그로 읽으면 로그가 없는 것과 가져오지 못한 것을 가릴 수 없다. */
    @Test
    void failedLogRequestIsNotAnEmptyLog() {
        pod("coraza-a", "Running", null);

        assertThatThrownBy(() -> source().collect(Duration.ofSeconds(1))).hasStackTraceContaining("404");
    }

    @Test
    void thereIsNoSourceWithoutTheSetting() {
        new ApplicationContextRunner()
                .withUserConfiguration(CorazaPodLogsConfiguration.class)
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(WafLogSource.class));
    }

    @Test
    void doesNotStartWithoutTheAccountKey() {
        String prefix = "defenseloop.waflog.coraza.";
        new ApplicationContextRunner()
                .withUserConfiguration(CorazaPodLogsConfiguration.class)
                .withBean(WafLogIngest.class, () -> ingest)
                .withBean(SslBundles.class, () -> new DefaultSslBundleRegistry("kubernetes", SslBundle.of(null)))
                .withPropertyValues(
                        prefix + "asset-id=asset-coraza",
                        prefix + "kubernetes-url=https://127.0.0.1:1",
                        prefix + "ssl-bundle=kubernetes",
                        prefix + "token=test-token",
                        prefix + "namespace=lab",
                        prefix + "pod-label=app=coraza",
                        prefix + "container=coraza")
                .run(context -> assertThat(context)
                        .getFailure()
                        .hasStackTraceContaining("defenseloop.waflog.account.key is required"));
    }

    private WafLogSource source() {
        RestClient client =
                RestClient.create("http://localhost:" + api.getAddress().getPort());
        return new CorazaPodLogs("asset-coraza", client, "lab", "app=coraza", "coraza", ingest);
    }

    /** @param log null이면 로그 요청이 실패한다 */
    private void pod(String name, String phase, String log) {
        pods.add("{\"metadata\": {\"name\": \"%s\"}, \"status\": {\"phase\": \"%s\"}}".formatted(name, phase));
        if (log != null) {
            logs.put(name, log);
        }
    }

    private static String testId() {
        return "pod-logs-" + UUID.randomUUID();
    }

    private static String line(String testId, String ruleId) {
        return """
                {"transaction": {"id": "%s", "unix_timestamp": 1, "is_interrupted": false, \
                "request": {"headers": {"x-defenseloop-test-id": ["%s"]}}}, \
                "messages": [{"error_message": "[id \\"%s\\"]"}]}""".formatted(UUID.randomUUID(), testId, ruleId);
    }
}
