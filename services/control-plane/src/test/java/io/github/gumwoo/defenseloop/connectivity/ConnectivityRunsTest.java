package io.github.gumwoo.defenseloop.connectivity;

import static io.github.gumwoo.defenseloop.FakeProbes.OPEN;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.FakeProbes;
import io.github.gumwoo.defenseloop.LoopbackServer;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Check;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Result;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.simple.JdbcClient;

/** 프로브의 답에서 열림, 막힘, 모름을 정하는 규칙. 저장은 NetworkWatchTest가 본다. */
@ExtendWith(OutputCaptureExtension.class)
class ConnectivityRunsTest {

    private final FakeProbes probes = new FakeProbes();

    @AfterEach
    void stop() {
        probes.close();
    }

    @Test
    void probesThatFollowTheMatrixHaveNoViolation() throws Exception {
        ConnectivityRun run = shop().run();

        assertThat(run.matrixSha256()).isEqualTo(NetworkMatrixTest.shipped().sha256());
        assertThat(run.checks())
                .containsExactly(
                        new Check(
                                "ledger-to-orders",
                                "ledger",
                                "orders",
                                8080,
                                false,
                                Result.BLOCKED,
                                List.of("TIMEOUT", "TIMEOUT", "TIMEOUT")),
                        new Check(
                                "orders-to-ledger", "orders", "ledger", 5432, true, Result.OPEN, List.of("CONNECTED")),
                        new Check(
                                "web-to-ledger",
                                "web",
                                "ledger",
                                5432,
                                false,
                                Result.BLOCKED,
                                List.of("TIMEOUT", "TIMEOUT", "TIMEOUT")),
                        new Check("web-to-orders", "web", "orders", 8080, true, Result.OPEN, List.of("CONNECTED")));
        assertThat(run.checks()).noneMatch(Check::violation);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            CONNECTED | OPEN
            TIMEOUT CONNECTED | OPEN
            REFUSED UNRESOLVED CONNECTED | OPEN
            TIMEOUT TIMEOUT TIMEOUT | BLOCKED
            TIMEOUT TIMEOUT | UNKNOWN
            TIMEOUT TIMEOUT REFUSED | UNKNOWN
            REFUSED REFUSED REFUSED | UNKNOWN
            UNRESOLVED UNRESOLVED UNRESOLVED | UNKNOWN
            ERROR ERROR ERROR | UNKNOWN
            """)
    void onlyThreeTimeoutsMeanBlocked(String attempts, Result result) throws Exception {
        probes.answer("web", "ledger:5432", "{\"attempts\": [\"%s\"]}".formatted(attempts.replace(" ", "\", \"")));

        Check check = webToLedger();

        assertThat(check.result()).isEqualTo(result);
        assertThat(check.attempts()).containsExactly(attempts.split(" "));
        assertThat(check.violation()).isEqualTo(result == Result.OPEN);
    }

    /** 연결할 Pod가 없어도 시간 초과로 보일 수 있다. 죽은 서비스를 막힌 것으로 세지 않는다. */
    @Test
    void timeoutsToAServiceThatDoesNotAnswerAreUnknown() throws Exception {
        probes.kill("ledger");

        Map<String, Result> results = results(shop().run());

        assertThat(results)
                .containsEntry("web-to-ledger", Result.UNKNOWN)
                .containsEntry("ledger-to-orders", Result.UNKNOWN) // 죽은 프로브는 시험을 시켜도 답하지 않는다.
                .containsEntry("web-to-orders", Result.OPEN);
    }

    /** 시도하는 9초 동안 죽어 있다가 마지막에 살아난 서비스를 막힌 것으로 세면, 재검증이 멀쩡한 정책을 되돌리거나 막지 못한 위반을 해결로 끝낸다. */
    @Test
    void timeoutsToAServiceThatCameBackMeanwhileAreUnknown() throws Exception {
        probes.killUntilTried("ledger", "web", "ledger:5432");
        assertThat(webToLedger().result()).isEqualTo(Result.UNKNOWN);

        assertThat(webToLedger().result()).isEqualTo(Result.BLOCKED);
    }

    @Test
    void tellsWhatTheMatrixAllowsIntoAService() {
        assertThat(shop().allowedTo("ledger")).contains(new ConnectivityRuns.Allowed(5432, Set.of("orders")));
        assertThat(shop().allowedTo("orders")).contains(new ConnectivityRuns.Allowed(8080, Set.of("web")));
        assertThat(shop().allowedTo("web")).isEmpty();
        assertThat(shop().matrixSha256()).isEqualTo(NetworkMatrixTest.shipped().sha256());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "",
                "null",
                "{}",
                "[\"CONNECTED\"]",
                "{\"attempts\": []}",
                "{\"attempts\": \"CONNECTED\"}",
                "{\"attempts\": [\"connected\"]}",
                "{\"attempts\": [0]}",
                "{\"attempts\": [null]}",
                "{\"attempts\": [\"CONNECTED\", \"OK\"]}",
                "{\"attempts\": [\"TIMEOUT\", \"TIMEOUT\", \"TIMEOUT\", \"CONNECTED\"]}",
            })
    void anyOtherAnswerIsUnknown(String body) throws Exception {
        probes.answer("web", "ledger:5432", body);

        assertThat(webToLedger()).returns(Result.UNKNOWN, Check::result).returns(List.of(), Check::attempts);
    }

    /** Pod가 없거나, 답하는 도중에 죽었을 때. 하나 때문에 나머지 시험까지 버리지 않는다. */
    @Test
    void probeThatCannotBeReachedIsUnknown() throws Exception {
        HttpServer dying = LoopbackServer.start(exchange -> {
            exchange.sendResponseHeaders(200, 100);
            exchange.getResponseBody().write('{');
            exchange.close();
        });
        try {
            Map<String, URI> broken = new HashMap<>(settings());
            broken.put(
                    "web", URI.create("http://127.0.0.1:" + dying.getAddress().getPort()));
            broken.put("orders", URI.create("http://127.0.0.1:" + freePort()));

            assertThat(results(runs(NetworkMatrixTest.shipped(), broken).run()))
                    .containsEntry("web-to-ledger", Result.UNKNOWN)
                    .containsEntry("orders-to-ledger", Result.UNKNOWN)
                    .containsEntry("ledger-to-orders", Result.UNKNOWN);
        } finally {
            dying.stop(0);
        }
    }

    /** 뚫린 프로브가 헤더를 이상하게 보내도 다른 프로브의 시험은 끝까지 한다. 보낸 값은 로그에 남기지 않는다. */
    @ParameterizedTest
    @ValueSource(strings = {"evil", "99999999999999999999"})
    void oneMalformedAnswerDoesNotStopTheOthers(String length, CapturedOutput output) throws Exception {
        // 뒤에 적은 것이 먼저 닫힌다. 소켓이 닫혀야 받는 스레드가 끝난다.
        try (ExecutorService threads = Executors.newVirtualThreadPerTaskExecutor();
                ServerSocket hostile = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            threads.submit(() -> {
                while (true) {
                    try (Socket socket = hostile.accept()) {
                        socket.getInputStream().read(new byte[1024]);
                        socket.getOutputStream()
                                .write(("HTTP/1.1 200 OK\r\nContent-Length: " + length + "\r\n\r\n" + OPEN)
                                        .getBytes(StandardCharsets.UTF_8));
                    }
                }
            });
            Map<String, URI> broken = new HashMap<>(settings());
            broken.put("web", URI.create("http://127.0.0.1:" + hostile.getLocalPort()));
            probes.answer("ledger", "orders:8080", OPEN);

            assertThat(results(runs(NetworkMatrixTest.shipped(), broken).run()))
                    .containsEntry("web-to-ledger", Result.UNKNOWN)
                    .containsEntry("web-to-orders", Result.UNKNOWN)
                    .containsEntry("ledger-to-orders", Result.OPEN);
        }
        assertThat(output).doesNotContain("For input string");
    }

    @Test
    void hugeAnswerIsCutOff() throws Exception {
        probes.answer("web", "ledger:5432", OPEN + " ".repeat(ProbeClient.MAX_BYTES - OPEN.length()));
        assertThat(webToLedger().result()).isEqualTo(Result.OPEN);

        probes.answer("web", "ledger:5432", OPEN + " ".repeat(ProbeClient.MAX_BYTES - OPEN.length() + 1));
        assertThat(webToLedger().result()).isEqualTo(Result.UNKNOWN);
    }

    /** 답을 조금씩 보내며 끄는 프로브 하나를 끝까지 기다리면 시험 전체가 멈춘다. 제한이 없으면 여기서는 2초 뒤에 답이 끝나 살아 있는 것으로 읽는다. */
    @Test
    void answerThatDragsOnIsCutOff() {
        HttpServer slow = LoopbackServer.start(exchange -> {
            try (exchange) {
                exchange.sendResponseHeaders(200, 0);
                for (int i = 0; i < 20; i++) {
                    exchange.getResponseBody().write(' ');
                    exchange.getResponseBody().flush();
                    LockSupport.parkNanos(Duration.ofMillis(100).toNanos());
                }
            }
        });
        try {
            URI url = URI.create("http://127.0.0.1:" + slow.getAddress().getPort());
            assertThat(new ProbeClient(Map.of("web", url), Duration.ofMillis(500)).answers("web"))
                    .isFalse();
            assertThat(new ProbeClient(Map.of("web", url)).answers("web")).isTrue();
        } finally {
            slow.stop(0);
        }
    }

    /** 다른 곳으로 보내는 답을 따라가면, 뚫린 프로브가 로그 수집기를 시켜 다른 곳을 부르게 할 수 있다. */
    @Test
    void redirectsAreNotFollowed() throws Exception {
        HttpServer redirecting = LoopbackServer.start(exchange -> {
            exchange.getResponseHeaders()
                    .add(
                            "Location",
                            settings()
                                    .get("web")
                                    .resolve("/connect?to=orders:8080")
                                    .toString());
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        try {
            Map<String, URI> moved = new HashMap<>(settings());
            moved.put(
                    "web",
                    URI.create("http://127.0.0.1:" + redirecting.getAddress().getPort()));
            assertThat(results(runs(NetworkMatrixTest.shipped(), moved).run()))
                    .containsEntry("web-to-orders", Result.UNKNOWN);
        } finally {
            redirecting.stop(0);
        }
    }

    /** 막힌 통신 하나가 9초 걸린다. 차례로 시험하면 통신 수만큼 늘어난다. */
    @Test
    void connectionsAreTriedAtTheSameTime() throws Exception {
        var together = new CyclicBarrier(4);
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        try (var threads = Executors.newVirtualThreadPerTaskExecutor()) {
            server.setExecutor(threads);
            server.createContext("/", exchange -> {
                try (exchange) {
                    together.await(10, TimeUnit.SECONDS);
                    exchange.sendResponseHeaders(200, OPEN.length());
                    exchange.getResponseBody().write(OPEN.getBytes(StandardCharsets.UTF_8));
                } catch (Exception e) {
                    throw new IOException(e);
                }
            });
            server.start();
            URI url = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
            assertThat(results(runs(NetworkMatrixTest.shipped(), Map.of("web", url, "orders", url, "ledger", url))
                                    .run())
                            .values())
                    .containsOnly(Result.OPEN);
        } finally {
            server.stop(0);
        }
    }

    /** 실제 프로브(deploy/base/shop/probe.py)와 주소, 답의 형식이 맞는지. 시간 초과는 정책이 없으면 만들 수 없어 여기서 보지 않는다. */
    @Test
    void understandsTheRealProbe() throws Exception {
        int control = freePort();
        int service = freePort();
        String python = System.getProperty("os.name").startsWith("Windows") ? "python" : "python3";
        Process probe = new ProcessBuilder(
                        python,
                        "-I",
                        "-B",
                        "probe.py",
                        "--control=" + control,
                        "--listen=" + service,
                        "--target=localhost:" + service)
                .directory(Path.of("../../deploy/base/shop").toFile())
                .redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .start();
        try {
            URI url = URI.create("http://127.0.0.1:" + control);
            ProbeClient client = new ProbeClient(Map.of("web", url, "localhost", url));
            long deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
            while (!client.answers("web")) {
                assertThat(probe.isAlive()).isTrue();
                assertThat(System.nanoTime()).isLessThan(deadline);
                Thread.sleep(100);
            }
            NetworkMatrix matrix =
                    NetworkMatrixTest.read(NetworkMatrixTest.check("web-to-it", "web", "localhost", service, 1));
            assertThat(runs(matrix, Map.of("web", url, "localhost", url)).run().checks())
                    .singleElement()
                    .returns(true, Check::violation)
                    .returns(List.of("CONNECTED"), Check::attempts);
        } finally {
            probe.destroyForcibly().waitFor();
        }
    }

    private static int freePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        }
    }

    private Check webToLedger() throws InterruptedException {
        return shop().run().checks().stream()
                .filter(check -> check.name().equals("web-to-ledger"))
                .findFirst()
                .orElseThrow();
    }

    private ConnectivityRuns shop() {
        return runs(NetworkMatrixTest.shipped(), settings());
    }

    private Map<String, URI> settings() {
        return probes.settings().entrySet().stream()
                .collect(Collectors.toMap(
                        it -> it.getKey().substring("defenseloop.connectivity.probes.".length()),
                        it -> URI.create(it.getValue())));
    }

    private static Map<String, Result> results(ConnectivityRun run) {
        return run.checks().stream().collect(Collectors.toMap(Check::name, Check::result));
    }

    private static ConnectivityRuns runs(NetworkMatrix matrix, Map<String, URI> probes) {
        JdbcClient clock = mock(RETURNS_DEEP_STUBS);
        when(clock.sql(anyString()).query(eq(OffsetDateTime.class)).single()).thenReturn(OffsetDateTime.now());
        return new ConnectivityRuns("asset-shop", matrix, new ProbeClient(probes), clock);
    }
}
