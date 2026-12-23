package io.github.gumwoo.defenseloop.collector;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.LoopbackServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.zip.GZIPOutputStream;

/** 소스들의 흉내. 경로(쿼리 포함)마다 정한 응답을 준다. 정하지 않은 경로는 404다. */
final class FakeSources implements AutoCloseable {

    private record Response(int status, byte[] body) {}

    /** 받은 요청의 경로(쿼리 포함). */
    final List<String> requested = new CopyOnWriteArrayList<>();

    private final Map<String, Response> responses = new ConcurrentHashMap<>();
    private final HttpServer server = LoopbackServer.start(this::answer);

    private void answer(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().toString();
        requested.add(path);
        Response response = responses.getOrDefault(path, new Response(404, new byte[] {'?'}));
        exchange.sendResponseHeaders(response.status(), response.body().length);
        exchange.getResponseBody().write(response.body());
        exchange.close();
    }

    URI uri(String path) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path);
    }

    void put(String path, String body) {
        put(path, 200, body.getBytes(StandardCharsets.UTF_8));
    }

    void put(String path, int status, byte[] body) {
        responses.put(path, new Response(status, body));
    }

    @Override
    public void close() {
        server.stop(0);
    }

    static String fixture(String name) {
        try (InputStream in = FakeSources.class.getResourceAsStream("/collector/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static byte[] gzip(String text) {
        ByteArrayOutputStream packed = new ByteArrayOutputStream();
        try (GZIPOutputStream out = new GZIPOutputStream(packed)) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return packed.toByteArray();
    }
}
