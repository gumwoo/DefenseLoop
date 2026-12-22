package io.github.gumwoo.defenseloop.execution;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Consumer;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * ConfigMap lab/coraza-policy 하나만 있는 Kubernetes API 서버 흉내. 조회와 merge patch만 받는다.
 *
 * <p>낡은 resourceVersion에 409, 맞는 값에 200을 주는 것은 kind의 실제 API 서버에서 dry-run으로 확인한 동작이다.
 */
public final class ConfigMapApi implements AutoCloseable {

    private static final String PATH = "/api/v1/namespaces/lab/configmaps/coraza-policy";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final HttpServer server;
    private final Consumer<Map<String, String>> onChange;
    private Map<String, String> data = Map.of();
    private int version = 1;
    private int patchFailure;

    public ConfigMapApi(Consumer<Map<String, String>> onChange) {
        this.onChange = onChange;
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        server.createContext("/", this::handle);
        server.start();
    }

    public RestClient client() {
        return RestClient.create("http://localhost:" + server.getAddress().getPort());
    }

    /** 실행기가 아닌 누군가가 ConfigMap을 바꾼다. */
    synchronized void replace(Map<String, String> newData) {
        data = newData;
        version++;
        onChange.accept(data);
    }

    /** 앞으로 오는 PATCH를 이 상태 코드로 거절한다. */
    synchronized void failPatchWith(int status) {
        patchFailure = status;
    }

    synchronized Map<String, String> data() {
        return data;
    }

    private synchronized void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            if (!exchange.getRequestURI().getPath().equals(PATH)) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            if (exchange.getRequestMethod().equals("PATCH")) {
                if (patchFailure != 0) {
                    exchange.sendResponseHeaders(patchFailure, -1);
                    return;
                }
                JsonNode patch = JSON.readTree(exchange.getRequestBody());
                if (!patch.path("metadata").path("resourceVersion").asString().equals(String.valueOf(version))) {
                    exchange.sendResponseHeaders(409, -1);
                    return;
                }
                Map<String, String> patched = new LinkedHashMap<>(data);
                patch.path("data").properties().forEach(file -> {
                    if (file.getValue().isNull()) {
                        patched.remove(file.getKey());
                    } else {
                        patched.put(file.getKey(), file.getValue().asString());
                    }
                });
                replace(patched);
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("metadata", Map.of("name", "coraza-policy", "resourceVersion", String.valueOf(version)));
            if (!data.isEmpty()) { // API 서버는 빈 data를 응답에 넣지 않는다.
                body.put("data", data);
            }
            byte[] json = JSON.writeValueAsBytes(body);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, json.length);
            exchange.getResponseBody().write(json);
        }
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
