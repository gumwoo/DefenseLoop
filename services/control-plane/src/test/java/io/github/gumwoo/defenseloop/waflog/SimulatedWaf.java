package io.github.gumwoo.defenseloop.waflog;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.LoopbackServer;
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
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import tools.jackson.databind.json.JsonMapper;

/**
 * 재검증 요청을 받는 WAF 흉내. 시험 ID마다 정해 둔 규칙이 걸리고, 그 가운데 차단인 것이 있으면 403, 없으면 200을 주고 Coraza 감사 로그를 남긴다.
 *
 * <p>실제 Coraza처럼, 막힌 요청의 기록에는 처음 막은 규칙까지만 남는다.
 */
public final class SimulatedWaf implements AutoCloseable {

    /** 시험 ID 앞에 붙는 UUID와 하이픈의 길이. */
    private static final int PREFIX = 37;

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final HttpServer server;
    private final Function<String, List<String>> rulesOf;
    private final Supplier<Set<String>> blockedRules;
    private final List<String> log = new CopyOnWriteArrayList<>();

    /**
     * @param rulesOf 세트 안의 시험 ID에 걸리는 규칙. null을 돌려주면 로그도 응답도 없이 끊는다
     * @param blockedRules 지금 차단인 규칙
     */
    public SimulatedWaf(Function<String, List<String>> rulesOf, Supplier<Set<String>> blockedRules) {
        this.rulesOf = rulesOf;
        this.blockedRules = blockedRules;
        server = LoopbackServer.start(this::handle);
    }

    public URI url() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    /** 지금까지 남긴 로그를 모두 넣는다. */
    public WafLogSource logs(String assetId, WafLogIngest ingest) {
        return new WafLogSource() {
            @Override
            public String assetId() {
                return assetId;
            }

            @Override
            public void collect(Duration period) {
                try {
                    ingest.ingest(
                            WafLogFormat.CORAZA_AUDIT_JSON,
                            new BufferedReader(new StringReader(String.join("\n", log))));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
        };
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            exchange.getRequestBody().readAllBytes();
            String testId = exchange.getRequestHeaders().getFirst("X-DefenseLoop-Test-Id");
            List<String> rules = rulesOf.apply(testId.substring(PREFIX));
            if (rules == null) {
                return;
            }
            boolean blocked = rules.stream().anyMatch(blockedRules.get()::contains);
            log.add(auditLog(exchange, testId, rules, blocked));
            exchange.sendResponseHeaders(blocked ? 403 : 200, -1);
        }
    }

    private String auditLog(HttpExchange exchange, String testId, List<String> rules, boolean blocked) {
        List<Map<String, String>> messages = new ArrayList<>();
        for (String rule : rules) {
            boolean stops = blockedRules.get().contains(rule);
            messages.add(Map.of(
                    "error_message",
                    "[client \"192.0.2.1\"] Coraza: %s. [id \"%s\"]"
                            .formatted(stops ? "Access denied (phase 2)" : "Warning", rule)));
            if (stops) {
                break;
            }
        }
        return JSON.writeValueAsString(Map.of(
                "transaction",
                Map.of(
                        "id",
                        UUID.randomUUID().toString(),
                        "unix_timestamp",
                        System.currentTimeMillis() * 1_000_000,
                        "is_interrupted",
                        blocked,
                        "request",
                        Map.of(
                                "method",
                                exchange.getRequestMethod(),
                                "uri",
                                exchange.getRequestURI().toString(),
                                "headers",
                                exchange.getRequestHeaders().entrySet().stream()
                                        .collect(Collectors.toMap(
                                                header -> header.getKey().toLowerCase(), Map.Entry::getValue)))),
                "messages",
                messages));
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
