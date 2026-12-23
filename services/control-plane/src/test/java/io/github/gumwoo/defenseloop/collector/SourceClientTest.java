package io.github.gumwoo.defenseloop.collector;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.LoopbackServer;
import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SourceClientTest {

    private HttpServer server;

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    private URI serve(HttpHandler handler) {
        server = LoopbackServer.start(handler);
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/feed");
    }

    @Test
    void sendsAGenericUserAgent() {
        AtomicReference<String> userAgent = new AtomicReference<>();
        URI uri = serve(exchange -> {
            userAgent.set(exchange.getRequestHeaders().getFirst("User-Agent"));
            exchange.sendResponseHeaders(200, 2);
            exchange.getResponseBody().write("ok".getBytes());
            exchange.close();
        });

        assertThat(SourceClient.create().get(uri)).asString().isEqualTo("ok");
        assertThat(userAgent.get()).isEqualTo("vulnerability-feed-collector");
    }

    @ParameterizedTest
    @ValueSource(ints = {403, 429, 500, 503})
    void refusalMeansTheSourceIsUnavailable(int status) {
        URI uri = serve(exchange -> {
            exchange.sendResponseHeaders(status, -1);
            exchange.close();
        });

        assertThatThrownBy(() -> SourceClient.create().get(uri))
                .isInstanceOf(SourceException.Unavailable.class)
                .hasMessage("HTTP " + status);
    }

    @Test
    void missingRecordIsNotAnOutage() {
        URI uri = serve(exchange -> {
            exchange.sendResponseHeaders(404, -1);
            exchange.close();
        });

        assertThatThrownBy(() -> SourceClient.create().get(uri))
                .isExactlyInstanceOf(SourceException.class)
                .hasMessage("HTTP 404");
    }

    @Test
    void unreachableSourceIsUnavailable() {
        URI uri = serve(exchange -> {});
        server.stop(0);

        assertThatThrownBy(() -> SourceClient.create().get(uri)).isInstanceOf(SourceException.Unavailable.class);
    }

    /** 길이를 알리지 않고 끝없이 보내도 한도에서 멈춘다. 받기 시간 제한(10초)까지 가지 않는다. */
    @Test
    @Timeout(5)
    void bodyLargerThanTheLimitIsRejected() {
        URI uri = serve(exchange -> {
            exchange.sendResponseHeaders(200, 0);
            byte[] chunk = new byte[1024];
            while (true) {
                exchange.getResponseBody().write(chunk);
            }
        });

        assertThatThrownBy(() ->
                        SourceClient.limitedTo(Duration.ofSeconds(10), 10_000).get(uri))
                .isInstanceOf(SourceException.class)
                .hasMessageContaining("10000바이트보다 큼");
    }

    /** 헤더만 보내고 본문을 주지 않는 서버를 기다리다 수집 스레드가 멈추면 안 된다. */
    @Test
    @Timeout(20)
    void bodyThatNeverComesTimesOut() {
        CountDownLatch done = new CountDownLatch(1);
        URI uri = serve(exchange -> {
            exchange.sendResponseHeaders(200, 10);
            exchange.getResponseBody().write('{');
            exchange.getResponseBody().flush();
            try {
                done.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });

        try {
            assertThatThrownBy(() ->
                            SourceClient.limitedTo(Duration.ofSeconds(1), 100).get(uri))
                    .isInstanceOf(SourceException.Unavailable.class);
        } finally {
            done.countDown();
        }
    }

    @Test
    void redirectIsFollowedOnlyWhenAskedAndTheKeyIsNotSentOn() {
        AtomicReference<String> keyAtTarget = new AtomicReference<>("not called");
        URI uri = serve(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/feed")) {
                exchange.getResponseHeaders().add("Location", "/dated");
                exchange.sendResponseHeaders(302, -1);
            } else {
                keyAtTarget.set(exchange.getRequestHeaders().getFirst("apiKey"));
                exchange.sendResponseHeaders(200, 2);
                exchange.getResponseBody().write("ok".getBytes());
            }
            exchange.close();
        });

        assertThatThrownBy(() -> SourceClient.withHeaders(Map.of("apiKey", "k")).get(uri))
                .isInstanceOf(SourceException.class)
                .hasMessage("HTTP 302");
        assertThat(keyAtTarget.get()).isEqualTo("not called");
        assertThat(SourceClient.followingRedirects().get(uri)).asString().isEqualTo("ok");
        SourceClient.withHeaders(Map.of("apiKey", "k")).get(uri.resolve("/dated"));
        assertThat(keyAtTarget.get()).isEqualTo("k");
    }
}
