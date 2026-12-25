package io.github.gumwoo.defenseloop;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.stream.Collectors;

/** 서비스마다 하나씩 떠 있는 프로브의 대역. 처음에는 policies/network-matrix.yaml대로 답한다. */
public final class FakeProbes implements AutoCloseable {

    public static final String OPEN = "{\"attempts\": [\"CONNECTED\"]}";
    public static final String TIMED_OUT = "{\"attempts\": [\"TIMEOUT\", \"TIMEOUT\", \"TIMEOUT\"]}";
    public static final String REFUSED = "{\"attempts\": [\"REFUSED\", \"REFUSED\", \"REFUSED\"]}";

    private final Map<String, HttpServer> servers = new TreeMap<>();
    private final Map<String, Deque<String>> answers = new ConcurrentHashMap<>();
    private final Set<String> dead = ConcurrentHashMap.newKeySet();
    private final Map<String, String> reviving = new ConcurrentHashMap<>();

    public FakeProbes() {
        for (String service : List.of("web", "orders", "ledger")) {
            servers.put(service, LoopbackServer.start(exchange -> answer(service, exchange)));
        }
        reset();
    }

    public void reset() {
        dead.clear();
        reviving.clear();
        answers.clear();
        answer("web", "orders:8080", OPEN);
        answer("web", "ledger:5432", TIMED_OUT);
        answer("orders", "ledger:5432", OPEN);
        answer("ledger", "orders:8080", TIMED_OUT);
    }

    /** source의 프로브가 target에 연결해 보고 돌려줄 답. 여럿이면 차례로 주고, 마지막 것은 계속 준다. */
    public void answer(String source, String target, String... bodies) {
        answers.put(source + " " + target, new ConcurrentLinkedDeque<>(List.of(bodies)));
    }

    private String connect(String connection) {
        String revived = reviving.remove(connection);
        if (revived != null) {
            dead.remove(revived);
        }
        Deque<String> left = answers.get(connection);
        if (left == null) {
            return null;
        }
        return left.size() == 1 ? left.peek() : left.poll();
    }

    /** 이 서비스의 프로브가 503으로 답한다. */
    public void kill(String service) {
        dead.add(service);
    }

    /** 이 서비스의 프로브가 503으로 답하다가, source가 target에 연결해 보는 사이에 살아난다. */
    public void killUntilTried(String service, String source, String target) {
        dead.add(service);
        reviving.put(source + " " + target, service);
    }

    /** defenseloop.connectivity.probes.* 설정. */
    public Map<String, String> settings() {
        return servers.entrySet().stream()
                .collect(Collectors.toMap(
                        it -> "defenseloop.connectivity.probes." + it.getKey(),
                        it -> "http://127.0.0.1:" + it.getValue().getAddress().getPort()));
    }

    @Override
    public void close() {
        servers.values().forEach(server -> server.stop(0));
    }

    private void answer(String service, HttpExchange exchange) throws IOException {
        try (exchange) {
            String query = exchange.getRequestURI().getQuery();
            String body = switch (exchange.getRequestURI().getPath()) {
                case "/health" -> "{}";
                case "/connect" -> connect(service + " " + query.substring("to=".length()));
                default -> null;
            };
            byte[] bytes = (body == null ? "{}" : body).getBytes(StandardCharsets.UTF_8);
            int status = dead.contains(service) ? 503 : body == null ? 404 : 200;
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
        }
    }
}
